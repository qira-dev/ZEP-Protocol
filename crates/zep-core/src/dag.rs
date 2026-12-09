#![forbid(unsafe_code)]

use crate::CapRegistry;
use std::collections::{HashMap, VecDeque};
use zep_wire::{ErrorCode, ExecDagRequest, ResultPayload, MAX_FRAME_PAYLOAD};

pub const MAX_DAG_STEPS: usize = 64;
pub const DEFAULT_MAX_DAG_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_DAG_DEDUP_ENTRIES: usize = 256;
pub const MAX_DAG_DEDUP_BYTES: usize = 32 * 1024 * 1024;
pub const MAX_RESOLVED_ARG_BYTES: usize = MAX_FRAME_PAYLOAD as usize;
const PREV_TOKEN: &[u8] = b"$PREV";

type DedupKey = (u128, [u8; 32]);

/// Structured partial-failure report returned by [`DagRunner::execute_detailed`] when a step
/// fails mid-pipeline, preserving the exact failing step index and all prior completed outputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagPartialFailure {
    pub failed_step_index: usize,
    pub error_code: ErrorCode,
    pub message: String,
    pub completed_outputs: Vec<Vec<u8>>,
}

/// Bounded server-side `EXEC_DAG` pipeline runner with:
/// - BLAKE3 schema-hash pin verification per step
/// - `$PREV` output-to-input piping across steps in 1 round-trip (with expansion cap)
/// - Post-`$PREV`-expansion authorization/approval gate hook
/// - Hard step-count and output-byte limits
/// - Bounded, content-hashed `idempotency_key` deduplication cache.
#[derive(Debug)]
pub struct DagRunner {
    max_output_bytes: usize,
    dedup_cache: HashMap<DedupKey, ResultPayload>,
    dedup_order: VecDeque<DedupKey>,
    dedup_bytes: usize,
}

impl Default for DagRunner {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_DAG_OUTPUT_BYTES)
    }
}

fn hash_dag_steps(dag: &ExecDagRequest) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ZEP-DAG-V1");
    h.update(&(dag.steps.len() as u64).to_le_bytes());
    for step in &dag.steps {
        h.update(&step.cap_id.to_le_bytes());
        h.update(&step.schema_blake3);
        h.update(&(step.arg.len() as u64).to_le_bytes());
        h.update(&step.arg);
    }
    *h.finalize().as_bytes()
}

impl DagRunner {
    pub fn new(max_output_bytes: usize) -> Self {
        Self {
            max_output_bytes,
            dedup_cache: HashMap::new(),
            dedup_order: VecDeque::new(),
            dedup_bytes: 0,
        }
    }

    pub fn execute<F>(
        &mut self,
        dag: &ExecDagRequest,
        registry: &CapRegistry,
        exec_step: F,
    ) -> Result<ResultPayload, (ErrorCode, String)>
    where
        F: FnMut(u32, &[u8]) -> Result<Vec<u8>, String>,
    {
        self.execute_with_gate(dag, registry, |_, _, _| Ok(()), exec_step)
    }

    /// Executes a DAG while invoking `gate(step_idx, cap_id, resolved_arg)` on the
    /// **post-`$PREV`-expanded** argument immediately before each step executes.
    pub fn execute_with_gate<G, F>(
        &mut self,
        dag: &ExecDagRequest,
        registry: &CapRegistry,
        gate: G,
        exec_step: F,
    ) -> Result<ResultPayload, (ErrorCode, String)>
    where
        G: FnMut(usize, u32, &[u8]) -> Result<(), (ErrorCode, String)>,
        F: FnMut(u32, &[u8]) -> Result<Vec<u8>, String>,
    {
        self.execute_detailed(dag, registry, gate, exec_step)
            .map_err(|f| (f.error_code, f.message))
    }

    /// Executes a DAG and returns a structured [`DagPartialFailure`] carrying `failed_step_index`
    /// and all `completed_outputs` if any step fails mid-pipeline.
    pub fn execute_detailed<G, F>(
        &mut self,
        dag: &ExecDagRequest,
        registry: &CapRegistry,
        mut gate: G,
        mut exec_step: F,
    ) -> Result<ResultPayload, DagPartialFailure>
    where
        G: FnMut(usize, u32, &[u8]) -> Result<(), (ErrorCode, String)>,
        F: FnMut(u32, &[u8]) -> Result<Vec<u8>, String>,
    {
        // Always validate step count & schema pins BEFORE checking dedup_cache so a drifted
        // pin or malformed retry can never bypass verification via a cached response.
        if dag.steps.is_empty() || dag.steps.len() > MAX_DAG_STEPS {
            return Err(DagPartialFailure {
                failed_step_index: 0,
                error_code: ErrorCode::DecodeError,
                message: format!(
                    "dag step count {} out of bounds (1..={MAX_DAG_STEPS})",
                    dag.steps.len()
                ),
                completed_outputs: Vec::new(),
            });
        }
        for (idx, step) in dag.steps.iter().enumerate() {
            if let Err(code) = registry.verify_pin(step.cap_id, &step.schema_blake3) {
                return Err(DagPartialFailure {
                    failed_step_index: idx,
                    error_code: code,
                    message: format!("step {idx} schema pin mismatch"),
                    completed_outputs: Vec::new(),
                });
            }
        }

        let cache_key = if dag.idempotency_key != 0 {
            let key = (dag.idempotency_key, hash_dag_steps(dag));
            if let Some(cached) = self.dedup_cache.get(&key) {
                return Ok(cached.clone());
            }
            Some(key)
        } else {
            None
        };

        let mut combined = Vec::new();
        let mut prev_out: Vec<u8> = Vec::new();
        let mut completed_outputs: Vec<Vec<u8>> = Vec::new();

        for (idx, step) in dag.steps.iter().enumerate() {
            let resolved_arg = substitute_refs(
                &step.arg,
                &prev_out,
                &completed_outputs,
                MAX_RESOLVED_ARG_BYTES,
            )
            .map_err(|(code, msg)| DagPartialFailure {
                failed_step_index: idx,
                error_code: code,
                message: msg,
                completed_outputs: completed_outputs.clone(),
            })?;
            gate(idx, step.cap_id, &resolved_arg).map_err(|(code, msg)| DagPartialFailure {
                failed_step_index: idx,
                error_code: code,
                message: msg,
                completed_outputs: completed_outputs.clone(),
            })?;
            let out = exec_step(step.cap_id, &resolved_arg).map_err(|msg| DagPartialFailure {
                failed_step_index: idx,
                error_code: ErrorCode::ExecFailed,
                message: format!("step {idx} failed: {msg}"),
                completed_outputs: completed_outputs.clone(),
            })?;

            let out_len_u32 = u32::try_from(out.len()).map_err(|_| DagPartialFailure {
                failed_step_index: idx,
                error_code: ErrorCode::PayloadTooLarge,
                message: "dag step output exceeds u32::MAX".to_owned(),
                completed_outputs: completed_outputs.clone(),
            })?;
            if combined.len().saturating_add(4 + out.len()) > self.max_output_bytes {
                return Err(DagPartialFailure {
                    failed_step_index: idx,
                    error_code: ErrorCode::PayloadTooLarge,
                    message: format!("dag output exceeded {} bytes", self.max_output_bytes),
                    completed_outputs: completed_outputs.clone(),
                });
            }
            combined.extend_from_slice(&out_len_u32.to_le_bytes());
            combined.extend_from_slice(&out);
            completed_outputs.push(out.clone());
            prev_out = out;
        }

        let result = ResultPayload {
            status: 0,
            body: combined,
        };
        if let Some(key) = cache_key {
            self.insert_cache(key, result.clone());
        }
        Ok(result)
    }

    fn insert_cache(&mut self, key: DedupKey, val: ResultPayload) {
        let entry_bytes = val.body.len();
        if entry_bytes > MAX_DAG_DEDUP_BYTES {
            return;
        }
        while !self.dedup_order.is_empty()
            && (self.dedup_cache.len() >= MAX_DAG_DEDUP_ENTRIES
                || self.dedup_bytes.saturating_add(entry_bytes) > MAX_DAG_DEDUP_BYTES)
        {
            if let Some(oldest) = self.dedup_order.pop_front() {
                if let Some(removed) = self.dedup_cache.remove(&oldest) {
                    self.dedup_bytes = self.dedup_bytes.saturating_sub(removed.body.len());
                }
            }
        }
        self.dedup_bytes = self.dedup_bytes.saturating_add(entry_bytes);
        self.dedup_cache.insert(key, val);
        self.dedup_order.push_back(key);
    }
}

const STEP_PREFIX: &[u8] = b"$STEP[";

fn substitute_refs(
    arg: &[u8],
    prev: &[u8],
    completed: &[Vec<u8>],
    max_bytes: usize,
) -> Result<Vec<u8>, (ErrorCode, String)> {
    if arg == PREV_TOKEN {
        if prev.len() > max_bytes {
            return Err((
                ErrorCode::PayloadTooLarge,
                format!("$PREV expansion exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(prev.to_vec());
    }
    if arg.len() < PREV_TOKEN.len() {
        if arg.len() > max_bytes {
            return Err((
                ErrorCode::PayloadTooLarge,
                format!("step arg exceeds {max_bytes} bytes"),
            ));
        }
        return Ok(arg.to_vec());
    }
    let mut out = Vec::with_capacity(arg.len().min(max_bytes));
    let mut i = 0;
    while i < arg.len() {
        if i + PREV_TOKEN.len() <= arg.len() && &arg[i..i + PREV_TOKEN.len()] == PREV_TOKEN {
            let next_len = out.len().checked_add(prev.len()).ok_or_else(|| {
                (
                    ErrorCode::PayloadTooLarge,
                    "$PREV expansion overflow".to_owned(),
                )
            })?;
            if next_len > max_bytes {
                return Err((
                    ErrorCode::PayloadTooLarge,
                    format!("$PREV expansion exceeded {max_bytes} bytes"),
                ));
            }
            out.extend_from_slice(prev);
            i += PREV_TOKEN.len();
        } else if i + STEP_PREFIX.len() <= arg.len()
            && &arg[i..i + STEP_PREFIX.len()] == STEP_PREFIX
        {
            let rest = &arg[i + STEP_PREFIX.len()..];
            let Some(close) = rest.iter().position(|&b| b == b']') else {
                return Err((
                    ErrorCode::DecodeError,
                    "unterminated $STEP[i] reference".to_owned(),
                ));
            };
            let idx_str = std::str::from_utf8(&rest[..close]).map_err(|_| {
                (
                    ErrorCode::DecodeError,
                    "invalid UTF-8 in $STEP[i] reference".to_owned(),
                )
            })?;
            let step_idx: usize = idx_str.parse().map_err(|_| {
                (
                    ErrorCode::DecodeError,
                    format!("invalid $STEP[{idx_str}] index"),
                )
            })?;
            let step_out = completed.get(step_idx).ok_or_else(|| {
                (
                    ErrorCode::DecodeError,
                    format!("$STEP[{step_idx}] references uncompleted step"),
                )
            })?;
            let next_len = out.len().checked_add(step_out.len()).ok_or_else(|| {
                (
                    ErrorCode::PayloadTooLarge,
                    "$STEP expansion overflow".to_owned(),
                )
            })?;
            if next_len > max_bytes {
                return Err((
                    ErrorCode::PayloadTooLarge,
                    format!("$STEP[{step_idx}] expansion exceeded {max_bytes} bytes"),
                ));
            }
            out.extend_from_slice(step_out);
            i += STEP_PREFIX.len() + close + 1;
        } else {
            if out.len() >= max_bytes {
                return Err((
                    ErrorCode::PayloadTooLarge,
                    format!("$PREV expansion exceeded {max_bytes} bytes"),
                ));
            }
            out.push(arg[i]);
            i += 1;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zep_wire::DagStep;

    #[test]
    fn dag_runner_pipes_prev_and_deduplicates_by_idempotency_key() {
        let mut reg = CapRegistry::new();
        let h1 = reg.register(1, "upper", "str", b"s1".to_vec());
        let h2 = reg.register(2, "prefix", "str", b"s2".to_vec());

        let mut runner = DagRunner::default();
        let dag = ExecDagRequest {
            idempotency_key: 999,
            steps: vec![
                DagStep {
                    cap_id: 1,
                    schema_blake3: h1,
                    arg: b"hello".to_vec(),
                },
                DagStep {
                    cap_id: 2,
                    schema_blake3: h2,
                    arg: b"OUT:$PREV".to_vec(),
                },
            ],
        };

        let mut exec_calls = 0usize;
        let res1 = runner
            .execute(&dag, &reg, |cap, arg| {
                exec_calls += 1;
                match cap {
                    1 => Ok(String::from_utf8_lossy(arg).to_uppercase().into_bytes()),
                    2 => Ok(arg.to_vec()),
                    _ => Err("unknown".into()),
                }
            })
            .unwrap();
        assert_eq!(exec_calls, 2);

        // Retry with same idempotency_key returns cached result with 0 extra executions!
        let res2 = runner
            .execute(&dag, &reg, |_, _| {
                exec_calls += 1;
                Ok(Vec::new())
            })
            .unwrap();
        assert_eq!(exec_calls, 2);
        assert_eq!(res1, res2);
        assert!(res1.body.windows(9).any(|w| w == b"OUT:HELLO"));
    }

    #[test]
    fn audit_regression_prev_expansion_bomb_and_cross_dag_dedup() {
        let mut reg = CapRegistry::new();
        let h1 = reg.register(1, "gen", "t", b"s1".to_vec());
        let h2 = reg.register(2, "sink", "t", b"s2".to_vec());
        let mut runner = DagRunner::default();

        // 1) Cross-DAG dedup key collision must NOT return cached output from a different DAG.
        let dag_a = ExecDagRequest {
            idempotency_key: 42,
            steps: vec![DagStep {
                cap_id: 1,
                schema_blake3: h1,
                arg: b"alpha".to_vec(),
            }],
        };
        let dag_b = ExecDagRequest {
            idempotency_key: 42,
            steps: vec![DagStep {
                cap_id: 1,
                schema_blake3: h1,
                arg: b"beta".to_vec(),
            }],
        };
        let ra = runner.execute(&dag_a, &reg, |_, a| Ok(a.to_vec())).unwrap();
        let rb = runner.execute(&dag_b, &reg, |_, a| Ok(a.to_vec())).unwrap();
        assert_ne!(ra.body, rb.body);

        // 2) $PREV amplification bomb exceeding MAX_RESOLVED_ARG_BYTES must fail cleanly.
        let bomb_arg = b"$PREV".repeat(100);
        let bomb_dag = ExecDagRequest {
            idempotency_key: 43,
            steps: vec![
                DagStep {
                    cap_id: 1,
                    schema_blake3: h1,
                    arg: b"x".to_vec(),
                },
                DagStep {
                    cap_id: 2,
                    schema_blake3: h2,
                    arg: bomb_arg,
                },
            ],
        };
        let err = runner
            .execute(&bomb_dag, &reg, |cap, _| {
                if cap == 1 {
                    Ok(vec![b'A'; 512 * 1024]) // 512 KiB * 100 = 50 MiB > 16 MiB cap
                } else {
                    Ok(vec![])
                }
            })
            .unwrap_err();
        assert_eq!(err.0, ErrorCode::PayloadTooLarge);

        // 3) execute_with_gate observes post-$PREV-expanded bytes.
        let mut seen_resolved = Vec::new();
        let gated_dag = ExecDagRequest {
            idempotency_key: 0,
            steps: vec![
                DagStep {
                    cap_id: 1,
                    schema_blake3: h1,
                    arg: b"secret".to_vec(),
                },
                DagStep {
                    cap_id: 2,
                    schema_blake3: h2,
                    arg: b"RUN:$PREV".to_vec(),
                },
            ],
        };
        runner
            .execute_with_gate(
                &gated_dag,
                &reg,
                |idx, _, arg| {
                    if idx == 1 {
                        seen_resolved = arg.to_vec();
                    }
                    Ok(())
                },
                |_, a| Ok(a.to_vec()),
            )
            .unwrap();
        assert_eq!(seen_resolved, b"RUN:secret");
    }

    #[test]
    fn execute_detailed_returns_partial_failure_with_completed_outputs() {
        let mut reg = CapRegistry::new();
        let h1 = reg.register(1, "ok", "test", b"s1".to_vec());
        let h2 = reg.register(2, "fail", "test", b"s2".to_vec());
        let mut runner = DagRunner::default();
        let dag = ExecDagRequest {
            idempotency_key: 0,
            steps: vec![
                DagStep {
                    cap_id: 1,
                    schema_blake3: h1,
                    arg: b"first".to_vec(),
                },
                DagStep {
                    cap_id: 2,
                    schema_blake3: h2,
                    arg: b"$PREV".to_vec(),
                },
            ],
        };
        let err = runner
            .execute_detailed(
                &dag,
                &reg,
                |_, _, _| Ok(()),
                |cid, arg| match cid {
                    1 => Ok(arg.to_vec()),
                    _ => Err("boom".into()),
                },
            )
            .unwrap_err();
        assert_eq!(err.failed_step_index, 1);
        assert_eq!(err.error_code, ErrorCode::ExecFailed);
        assert_eq!(err.completed_outputs, vec![b"first".to_vec()]);
    }
}
