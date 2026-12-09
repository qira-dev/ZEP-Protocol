#![forbid(unsafe_code)]

//! Declarative Local Policy-as-Code Engine (`PolicyEngine`).
//!
//! Evaluates fine-grained rules (`Allow`, `RequireApproval`, `Deny`) over `(subject_pubkey_hex,
//! cap_id, target_path)` with strict deterministic precedence:
//! `Deny` > `RequireApproval` > `Allow` > `default_decision` (fail-closed `Deny` by default).
//!
//! Zero external dependencies; supports a clean line-oriented `ZEP-POLICY-V1` text format so
//! organizations can version-control local policies without needing an external HTTP policy server.

use crate::SecError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    RequireApproval,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub name: String,
    pub decision: PolicyDecision,
    /// Exact lowercase 64-char hex pubkey or `"*"` for any subject.
    pub subject_pattern: String,
    /// Specific capability ID or `None` for any capability.
    pub cap_id: Option<u32>,
    /// Optional path prefix/glob (`*` suffix supported) or `None` for any path.
    pub path_pattern: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct PolicyRequest<'a> {
    pub subject_pubkey_hex: &'a str,
    pub cap_id: u32,
    pub target_path: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    default_decision: PolicyDecision,
    rules: Vec<PolicyRule>,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new(PolicyDecision::Deny)
    }
}

impl PolicyEngine {
    pub fn new(default_decision: PolicyDecision) -> Self {
        Self {
            default_decision,
            rules: Vec::new(),
        }
    }

    pub fn add_rule(&mut self, rule: PolicyRule) {
        self.rules.push(rule);
    }

    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    /// Evaluates all matching rules with strict precedence:
    /// `Deny` > `RequireApproval` > `Allow` > `default_decision`.
    /// Non-normalizable target paths (containing `..` or `\0`) fail closed to `Deny`.
    pub fn evaluate(&self, req: &PolicyRequest<'_>) -> PolicyDecision {
        if let Some(p) = req.target_path {
            if normalize_policy_path(p).is_none() {
                return PolicyDecision::Deny;
            }
        }
        let mut saw_approval = false;
        let mut saw_allow = false;

        for r in &self.rules {
            if !rule_matches(r, req) {
                continue;
            }
            match r.decision {
                PolicyDecision::Deny => return PolicyDecision::Deny,
                PolicyDecision::RequireApproval => saw_approval = true,
                PolicyDecision::Allow => saw_allow = true,
            }
        }

        if saw_approval {
            PolicyDecision::RequireApproval
        } else if saw_allow {
            PolicyDecision::Allow
        } else {
            self.default_decision
        }
    }

    /// Parses a `ZEP-POLICY-V1` declarative text policy:
    /// ```text
    /// # comment
    /// default deny
    /// rule allow_read allow subject=* cap=3 path=/workspace/*
    /// rule gate_shell require_approval subject=* cap=8
    /// rule block_etc deny subject=* cap=* path=/etc/*
    /// ```
    pub fn parse_dsl(text: &str) -> Result<Self, SecError> {
        let mut engine = Self::new(PolicyDecision::Deny);
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let tokens: Vec<&str> = line.split_whitespace().collect();
            match tokens.first().copied() {
                Some("default") if tokens.len() == 2 => {
                    engine.default_decision = parse_decision(tokens[1])?;
                }
                Some("rule") if tokens.len() >= 3 => {
                    let name = tokens[1].to_owned();
                    let decision = parse_decision(tokens[2])?;
                    let mut subject_pattern = "*".to_owned();
                    let mut cap_id = None;
                    let mut path_pattern = None;
                    for kv in &tokens[3..] {
                        let Some((k, v)) = kv.split_once('=') else {
                            return Err(SecError::InvalidTokenFormat("invalid policy kv"));
                        };
                        match k {
                            "subject" => subject_pattern = v.to_ascii_lowercase(),
                            "cap" => {
                                cap_id = if v == "*" {
                                    None
                                } else {
                                    Some(v.parse::<u32>().map_err(|_| {
                                        SecError::InvalidTokenFormat("invalid policy cap_id")
                                    })?)
                                };
                            }
                            "path" => {
                                path_pattern = if v == "*" { None } else { Some(v.to_owned()) };
                            }
                            _ => {
                                return Err(SecError::InvalidTokenFormat("unknown policy key"));
                            }
                        }
                    }
                    engine.add_rule(PolicyRule {
                        name,
                        decision,
                        subject_pattern,
                        cap_id,
                        path_pattern,
                    });
                }
                _ => {
                    return Err(SecError::InvalidTokenFormat("malformed policy directive"));
                }
            }
        }
        Ok(engine)
    }
}

fn parse_decision(s: &str) -> Result<PolicyDecision, SecError> {
    match s {
        "allow" => Ok(PolicyDecision::Allow),
        "require_approval" => Ok(PolicyDecision::RequireApproval),
        "deny" => Ok(PolicyDecision::Deny),
        _ => Err(SecError::InvalidTokenFormat("invalid policy decision")),
    }
}

/// Lexically normalizes a policy path: rejects NUL bytes and `..` traversal components,
/// strips Windows extended-length prefixes (`\\?\`, `\\.\`), collapses `//` and `/./`,
/// and ASCII-lowercases on case-insensitive filesystems (macOS/Windows).
fn normalize_policy_path(raw: &str) -> Option<String> {
    if raw.contains('\0') {
        return None;
    }
    let replaced = raw.replace('\\', "/");
    let trimmed = replaced
        .strip_prefix("//?/")
        .or_else(|| replaced.strip_prefix("//./"))
        .unwrap_or(&replaced);
    let is_abs = trimmed.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        parts.push(seg);
    }
    let mut out = String::with_capacity(trimmed.len());
    if is_abs {
        out.push('/');
    }
    out.push_str(&parts.join("/"));
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let out = out.to_ascii_lowercase();
    Some(out)
}

fn rule_matches(rule: &PolicyRule, req: &PolicyRequest<'_>) -> bool {
    if rule.subject_pattern != "*"
        && !rule
            .subject_pattern
            .eq_ignore_ascii_case(req.subject_pubkey_hex)
    {
        return false;
    }
    if let Some(cid) = rule.cap_id {
        if cid != req.cap_id {
            return false;
        }
    }
    if let Some(ref pat) = rule.path_pattern {
        let Some(actual) = req.target_path else {
            return false;
        };
        let Some(norm_actual) = normalize_policy_path(actual) else {
            return false;
        };
        if let Some(raw_prefix) = pat.strip_suffix('*') {
            let Some(mut norm_prefix) = normalize_policy_path(raw_prefix) else {
                return false;
            };
            let pat_had_slash = raw_prefix.ends_with('/') || raw_prefix.ends_with('\\');
            if pat_had_slash && !norm_prefix.ends_with('/') {
                norm_prefix.push('/');
            }
            if !norm_actual.starts_with(&norm_prefix) {
                return false;
            }
        } else {
            let Some(norm_pat) = normalize_policy_path(pat) else {
                return false;
            };
            if norm_actual != norm_pat {
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_dsl_enforces_deny_over_approval_over_allow() {
        let dsl = r#"
            # Local ZEP policy
            default deny
            rule read_ws allow subject=* cap=3 path=/workspace/*
            rule gate_shell require_approval subject=* cap=8
            rule block_secrets deny subject=* cap=3 path=/workspace/secrets/*
        "#;
        let engine = PolicyEngine::parse_dsl(dsl).unwrap();

        // Allowed workspace read
        assert_eq!(
            engine.evaluate(&PolicyRequest {
                subject_pubkey_hex: "aa",
                cap_id: 3,
                target_path: Some("/workspace/src/main.rs"),
            }),
            PolicyDecision::Allow
        );

        // Deny overrides Allow for /workspace/secrets/*
        assert_eq!(
            engine.evaluate(&PolicyRequest {
                subject_pubkey_hex: "aa",
                cap_id: 3,
                target_path: Some("/workspace/secrets/key.txt"),
            }),
            PolicyDecision::Deny
        );

        // Shell requires approval
        assert_eq!(
            engine.evaluate(&PolicyRequest {
                subject_pubkey_hex: "aa",
                cap_id: 8,
                target_path: None,
            }),
            PolicyDecision::RequireApproval
        );

        // Unmatched capability falls back to default deny
        assert_eq!(
            engine.evaluate(&PolicyRequest {
                subject_pubkey_hex: "aa",
                cap_id: 6,
                target_path: Some("/workspace/a.txt"),
            }),
            PolicyDecision::Deny
        );
    }
}
