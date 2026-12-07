#![forbid(unsafe_code)]

use serde_json::Value;
use zep_core::CapRegistry;

#[derive(Debug, Clone)]
pub struct ImportSummary {
    pub imported_count: usize,
    pub raw_json_bytes: usize,
    pub zep_index_bytes: usize,
}

/// Outbound adapter: imports a legacy MCP `tools/list` JSON (`{"tools":[...]}` or `[...]`)
/// into a native ZEP `CapRegistry` with deterministic `BLAKE3` schema-hash pins.
pub fn import_mcp_tools_json(
    raw_json: &str,
    registry: &mut CapRegistry,
    start_cap_id: u32,
) -> Result<ImportSummary, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid MCP JSON: {e}"))?;
    let tools = val
        .get("result")
        .and_then(|r| r.get("tools"))
        .or_else(|| val.get("tools"))
        .or_else(|| if val.is_array() { Some(&val) } else { None })
        .and_then(Value::as_array)
        .ok_or_else(|| "expected MCP tools array".to_owned())?;

    let mut next_id = start_cap_id;
    let mut imported = 0usize;
    for t in tools {
        let Some(name) = t.get("name").and_then(Value::as_str) else {
            continue;
        };
        let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
        let tags = infer_tags(name, desc, "mcp");
        // Store the tool's `inputSchema` JSON Schema directly when present (falling back to full
        // tool object only when `inputSchema` is absent).
        let schema_val = t.get("inputSchema").unwrap_or(t);
        let schema_bytes = serde_json::to_vec(schema_val).map_err(|e| e.to_string())?;
        registry.register(next_id, name, tags, schema_bytes);
        next_id += 1;
        imported += 1;
    }

    let zep_index_bytes = registry.index_payload().encode().len();
    Ok(ImportSummary {
        imported_count: imported,
        raw_json_bytes: raw_json.len(),
        zep_index_bytes,
    })
}

/// Outbound adapter: imports a UTCP manual JSON (`{"manual_version":..., "tools":[...]}`)
/// into a native ZEP `CapRegistry` with deterministic `BLAKE3` schema-hash pins.
pub fn import_utcp_manifest_json(
    raw_json: &str,
    registry: &mut CapRegistry,
    start_cap_id: u32,
) -> Result<ImportSummary, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid UTCP JSON: {e}"))?;
    let tools = val
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| "expected UTCP tools array".to_owned())?;

    let mut next_id = start_cap_id;
    let mut imported = 0usize;
    for t in tools {
        let Some(name) = t.get("name").and_then(Value::as_str) else {
            continue;
        };
        let desc = t.get("description").and_then(Value::as_str).unwrap_or("");
        let explicit_tags: Vec<&str> = t
            .get("tags")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let tags = if explicit_tags.is_empty() {
            infer_tags(name, desc, "utcp")
        } else {
            format!("utcp,{}", explicit_tags.join(","))
        };
        let schema_bytes = serde_json::to_vec(t).map_err(|e| e.to_string())?;
        registry.register(next_id, name, tags, schema_bytes);
        next_id += 1;
        imported += 1;
    }

    let zep_index_bytes = registry.index_payload().encode().len();
    Ok(ImportSummary {
        imported_count: imported,
        raw_json_bytes: raw_json.len(),
        zep_index_bytes,
    })
}

fn infer_tags(name: &str, desc: &str, origin: &str) -> String {
    let lower = format!("{name} {desc}").to_ascii_lowercase();
    let mut tags = vec![origin];
    if lower.contains("read") || lower.contains("file") || lower.contains("list") {
        tags.push("fs");
    }
    if lower.contains("search") || lower.contains("grep") {
        tags.push("search");
    }
    if lower.contains("http") || lower.contains("api") || lower.contains("fetch") {
        tags.push("net");
    }
    tags.join(",")
}
