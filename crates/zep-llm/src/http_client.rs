#![forbid(unsafe_code)]

//! Minimal pure-Rust async HTTP/HTTPS JSON driver talking natively to Gemini API, Anthropic
//! Messages API, and OpenAI / Ollama / vLLM Chat Completions API without heavy HTTP crates.

use crate::agent::{LlmDriver, LlmToolCall, LlmTurnResponse};
use crate::projection::LlmProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone)]
pub struct LiveProviderConfig {
    pub provider: LlmProvider,
    pub model: String,
    pub api_key: String,
    /// Optional custom base URL (e.g. `http://127.0.0.1:11434` for local Ollama).
    pub base_url: Option<String>,
}

struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    path: String,
    headers: Vec<(String, String)>,
}

pub struct LiveProviderDriver {
    cfg: LiveProviderConfig,
}

impl LiveProviderDriver {
    pub fn new(cfg: LiveProviderConfig) -> Self {
        Self { cfg }
    }

    fn endpoint(&self) -> Result<ParsedEndpoint, String> {
        match self.cfg.provider {
            LlmProvider::Gemini => {
                let base = self
                    .cfg
                    .base_url
                    .as_deref()
                    .unwrap_or("https://generativelanguage.googleapis.com");
                let (use_tls, host, port, prefix) = parse_url(base)?;
                let path = format!("{prefix}/v1beta/models/{}:generateContent", self.cfg.model);
                Ok(ParsedEndpoint {
                    use_tls,
                    host,
                    port,
                    path,
                    headers: vec![("x-goog-api-key".into(), self.cfg.api_key.clone())],
                })
            }
            LlmProvider::Anthropic => {
                let base = self
                    .cfg
                    .base_url
                    .as_deref()
                    .unwrap_or("https://api.anthropic.com");
                let (use_tls, host, port, prefix) = parse_url(base)?;
                let path = format!("{prefix}/v1/messages");
                Ok(ParsedEndpoint {
                    use_tls,
                    host,
                    port,
                    path,
                    headers: vec![
                        ("x-api-key".into(), self.cfg.api_key.clone()),
                        ("anthropic-version".into(), "2023-06-01".into()),
                    ],
                })
            }
            LlmProvider::OpenAi => {
                let base = self
                    .cfg
                    .base_url
                    .as_deref()
                    .unwrap_or("https://api.openai.com");
                let (use_tls, host, port, prefix) = parse_url(base)?;
                let path = format!("{prefix}/v1/chat/completions");
                let mut headers = Vec::new();
                if !self.cfg.api_key.is_empty() {
                    headers.push((
                        "Authorization".into(),
                        format!("Bearer {}", self.cfg.api_key),
                    ));
                }
                Ok(ParsedEndpoint {
                    use_tls,
                    host,
                    port,
                    path,
                    headers,
                })
            }
        }
    }

    fn build_request_body(
        &self,
        system_prompt: &str,
        tools_json: &Value,
        messages: &[Value],
    ) -> Value {
        match self.cfg.provider {
            LlmProvider::Gemini => json!({
                "systemInstruction": { "parts": [{ "text": system_prompt }] },
                "contents": messages,
                "tools": tools_json
            }),
            LlmProvider::Anthropic => json!({
                "model": self.cfg.model,
                "max_tokens": 2048,
                "system": system_prompt,
                "tools": tools_json,
                "messages": messages
            }),
            LlmProvider::OpenAi => {
                let mut all = vec![json!({ "role": "system", "content": system_prompt })];
                all.extend_from_slice(messages);
                json!({
                    "model": self.cfg.model,
                    "messages": all,
                    "tools": tools_json
                })
            }
        }
    }

    fn parse_response(&self, body: &Value) -> Result<LlmTurnResponse, String> {
        match self.cfg.provider {
            LlmProvider::Gemini => {
                let parts = body["candidates"][0]["content"]["parts"]
                    .as_array()
                    .ok_or_else(|| format!("unexpected Gemini response: {body}"))?;
                let mut texts = Vec::new();
                let mut calls = Vec::new();
                for (i, p) in parts.iter().enumerate() {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        texts.push(t.to_owned());
                    }
                    if let Some(fc) = p.get("functionCall") {
                        let name = fc["name"].as_str().unwrap_or("").to_owned();
                        let args = fc.get("args").cloned().unwrap_or_else(|| json!({}));
                        calls.push(LlmToolCall {
                            id: format!("gem_call_{i}"),
                            name,
                            arguments: args,
                        });
                    }
                }
                Ok(LlmTurnResponse {
                    text: if texts.is_empty() {
                        None
                    } else {
                        Some(texts.join("\n"))
                    },
                    tool_calls: calls,
                })
            }
            LlmProvider::Anthropic => {
                let content = body["content"]
                    .as_array()
                    .ok_or_else(|| format!("unexpected Anthropic response: {body}"))?;
                let mut texts = Vec::new();
                let mut calls = Vec::new();
                for block in content {
                    match block["type"].as_str() {
                        Some("text") => {
                            if let Some(t) = block["text"].as_str() {
                                texts.push(t.to_owned());
                            }
                        }
                        Some("tool_use") => {
                            calls.push(LlmToolCall {
                                id: block["id"].as_str().unwrap_or("anth_call").to_owned(),
                                name: block["name"].as_str().unwrap_or("").to_owned(),
                                arguments: block.get("input").cloned().unwrap_or_else(|| json!({})),
                            });
                        }
                        _ => {}
                    }
                }
                Ok(LlmTurnResponse {
                    text: if texts.is_empty() {
                        None
                    } else {
                        Some(texts.join("\n"))
                    },
                    tool_calls: calls,
                })
            }
            LlmProvider::OpenAi => {
                let msg = &body["choices"][0]["message"];
                let text = msg
                    .get("content")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let mut calls = Vec::new();
                if let Some(arr) = msg.get("tool_calls").and_then(Value::as_array) {
                    for tc in arr {
                        let id = tc["id"].as_str().unwrap_or("oai_call").to_owned();
                        let name = tc["function"]["name"].as_str().unwrap_or("").to_owned();
                        let raw_args = tc["function"]["arguments"].as_str().unwrap_or("{}");
                        let arguments: Value =
                            serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}));
                        calls.push(LlmToolCall {
                            id,
                            name,
                            arguments,
                        });
                    }
                }
                Ok(LlmTurnResponse {
                    text,
                    tool_calls: calls,
                })
            }
        }
    }
}

impl LlmDriver for LiveProviderDriver {
    fn provider(&self) -> LlmProvider {
        self.cfg.provider
    }

    fn complete<'a>(
        &'a mut self,
        system_prompt: &'a str,
        tools_json: &'a Value,
        messages: &'a [Value],
    ) -> Pin<Box<dyn Future<Output = Result<LlmTurnResponse, String>> + Send + 'a>> {
        Box::pin(async move {
            let ParsedEndpoint {
                use_tls,
                host,
                port,
                path,
                headers,
            } = self.endpoint()?;
            let req_body = self.build_request_body(system_prompt, tools_json, messages);
            let body_bytes =
                serde_json::to_vec(&req_body).map_err(|e| format!("encode request: {e}"))?;
            let resp_val =
                http_post_json(use_tls, &host, port, &path, &headers, &body_bytes).await?;
            self.parse_response(&resp_val)
        })
    }
}

fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {url}"));
    };
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/')),
        None => (rest, ""),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_owned(),
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {url}"))?,
        ),
        None => (host_port.to_owned(), if tls { 443 } else { 80 }),
    };
    Ok((tls, host, port, path.to_owned()))
}

async fn http_post_json(
    use_tls: bool,
    host: &str,
    port: u16,
    path: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) -> Result<Value, String> {
    let tcp = TcpStream::connect((host, port))
        .await
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");

    let resp_bytes = if use_tls {
        zep_net::tls::ensure_crypto_provider();
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let cfg = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| format!("invalid TLS host: {host}"))?;
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        exchange_http(tls_stream, req.as_bytes(), body).await?
    } else {
        exchange_http(tcp, req.as_bytes(), body).await?
    };

    serde_json::from_slice(&resp_bytes).map_err(|e| {
        format!(
            "invalid JSON response ({e}): {}",
            String::from_utf8_lossy(&resp_bytes)
        )
    })
}

async fn exchange_http<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    head: &[u8],
    body: &[u8],
) -> Result<Vec<u8>, String> {
    stream
        .write_all(head)
        .await
        .map_err(|e| format!("http write head: {e}"))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| format!("http write body: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("http flush: {e}"))?;

    let mut rdr = BufReader::new(stream);
    let mut status_line = String::new();
    rdr.read_line(&mut status_line)
        .await
        .map_err(|e| format!("http read status: {e}"))?;
    let status_ok = status_line.contains(" 200 ") || status_line.contains(" 201 ");

    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = rdr
            .read_line(&mut line)
            .await
            .map_err(|e| format!("http read header: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                content_len = vl.parse().ok();
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let out = if chunked {
        let mut decoded = Vec::new();
        loop {
            let mut sz_line = String::new();
            rdr.read_line(&mut sz_line)
                .await
                .map_err(|e| format!("read chunk size: {e}"))?;
            let sz_hex = sz_line.trim().split(';').next().unwrap_or("0");
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| format!("bad chunk size '{sz_hex}'"))?;
            if sz == 0 {
                break;
            }
            let start = decoded.len();
            decoded.resize(start + sz, 0);
            rdr.read_exact(&mut decoded[start..])
                .await
                .map_err(|e| format!("read chunk body: {e}"))?;
            let mut crlf = [0u8; 2];
            let _ = rdr.read_exact(&mut crlf).await;
        }
        decoded
    } else if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        rdr.read_exact(&mut buf)
            .await
            .map_err(|e| format!("read http body: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        rdr.read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read http eof body: {e}"))?;
        buf
    };

    if !status_ok {
        return Err(format!(
            "LLM HTTP error {}: {}",
            status_line.trim(),
            String::from_utf8_lossy(&out)
        ));
    }
    Ok(out)
}
