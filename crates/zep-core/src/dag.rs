#![forbid(unsafe_code)]

use crate::CapRegistry;
use std::collections::HashMap;
use zep_wire::{ErrorCode, ExecDagRequest, ResultPayload};

pub const MAX_DAG_STEPS: usize = 64;
pub const DEFAULT_MAX_DAG_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const PREV_TOKEN: &[u8] = b"$PREV";

/// Bounded server-side `EXEC_DAG` pipeline runner with:
/// - BLAKE3 schema-hash pin verification per step
/// - `$PREV` output-to-input piping across steps in 1 round-trip
/// - Hard step-count and output-byte limits
/// - `idempotency_key` deduplication cache.
#[derive(Debug)]
pub struct DagRunner {
    max_output_bytes: usize,
    dedup_cache: HashMap<u128, ResultPayload>,
}

impl Default for DagRunner {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_DAG_OUTPUT_BYTES)
    }
}

impl DagRunner {
    pub fn new(max_output_bytes: usize) -> Self {
        Self {
            max_output_bytes,
            dedup_cache: HashMap::new(),
        }
    }

    pub fn execute<F>(
        &mut self,
        dag: &ExecDagRequest,
        registry: &CapRegistry,
        mut exec_step: F,
    ) -> Result<ResultPayload, (ErrorCode, String)>
    where
        F: FnMut(u32, &[u8]) -> Result<Vec<u8>, String>,
    {
        if let Some(cached) = self.dedup_cache.get(&dag.idempotency_key) {
            return Ok(cached.clone());
        }
        if dag.steps.is_empty() || dag.steps.len() > MAX_DAG_STEPS {
            return Err((
                ErrorCode::DecodeError,
                format!(
                    "dag step count {} out of bounds (1..={MAX_DAG_STEPS})",
                    dag.steps.len()
                ),
            ));
        }

        let mut combined = Vec::new();
        let mut prev_out: Vec<u8> = Vec::new();

        for (idx, step) in dag.steps.iter().enumerate() {
            if let Err(code) = registry.verify_pin(step.cap_id, &step.schema_blake3) {
                return Err((code, format!("step {idx} schema pin mismatch")));
            }
            let resolved_arg = substitute_prev(&step.arg, &prev_out);
            let out = exec_step(step.cap_id, &resolved_arg)
                .map_err(|msg| (ErrorCode::ExecFailed, format!("step {idx} failed: {msg}")))?;

            if combined.len().saturating_add(4 + out.len()) > self.max_output_bytes {
                return Err((
                    ErrorCode::PayloadTooLarge,
                    format!("dag output exceeded {} bytes", self.max_output_bytes),
                ));
            }
            combined.extend_from_slice(&(out.len() as u32).to_le_bytes());
            combined.extend_from_slice(&out);
            prev_out = out;
        }

        let result = ResultPayload {
            status: 0,
            body: combined,
        };
        self.dedup_cache.insert(dag.idempotency_key, result.clone());
        Ok(result)
    }
}

fn substitute_prev(arg: &[u8], prev: &[u8]) -> Vec<u8> {
    if arg == PREV_TOKEN {
        return prev.to_vec();
    }
    if arg.len() < PREV_TOKEN.len() {
        return arg.to_vec();
    }
    let mut out = Vec::with_capacity(arg.len());
    let mut i = 0;
    while i < arg.len() {
        if i + PREV_TOKEN.len() <= arg.len() && &arg[i..i + PREV_TOKEN.len()] == PREV_TOKEN {
            out.extend_from_slice(prev);
            i += PREV_TOKEN.len();
        } else {
            out.push(arg[i]);
            i += 1;
        }
    }
    out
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
}
