#![forbid(unsafe_code)]

//! Minimal pure-Rust async HTTP/HTTPS JSON driver talking natively to Gemini API, Anthropic
//! Messages API, and OpenAI / Ollama / vLLM Chat Completions API without heavy HTTP crates.

use crate::agent::{LlmDriver, LlmToolCall, LlmTurnResponse};
use crate::projection::LlmProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde_json::{json, Value};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_HTTP_HEADERS_BYTES: usize = 64 * 1024;
const MAX_HTTP_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct LiveProviderConfig {
    pub provider: LlmProvider,
    pub model: String,
    pub api_key: String,
    /// Optional custom base URL (e.g. `http://127.0.0.1:11434` for local Ollama).
    pub base_url: Option<String>,
}

impl fmt::Debug for LiveProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveProviderConfig")
            .field("provider", &self.provider)
            .field("model", &self.model)
            .field(
                "api_key",
                &if self.api_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("base_url", &self.base_url)
            .finish()
    }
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

fn validate_header_token(label: &str, value: &str) -> Result<(), String> {
    if value.contains('\r') || value.contains('\n') || value.contains('\0') {
        return Err(format!("invalid control character (CR/LF/NUL) in {label}"));
    }
    Ok(())
}

impl LiveProviderDriver {
    pub fn new(cfg: LiveProviderConfig) -> Self {
        Self { cfg }
    }

    fn endpoint(&self) -> Result<ParsedEndpoint, String> {
        validate_header_token("model", &self.cfg.model)?;
        validate_header_token("api_key", &self.cfg.api_key)?;
        if self.cfg.provider == LlmProvider::Gemini
            && (self.cfg.model.chars().any(char::is_whitespace)
                || self.cfg.model.contains('/')
                || self.cfg.model.contains('?')
                || self.cfg.model.contains('#'))
        {
            return Err(format!(
                "invalid Gemini model path segment: {}",
                self.cfg.model
            ));
        }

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

    pub fn parse_response(&self, body: &Value) -> Result<LlmTurnResponse, String> {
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
                for (i, block) in content.iter().enumerate() {
                    match block["type"].as_str() {
                        Some("text") => {
                            if let Some(t) = block["text"].as_str() {
                                texts.push(t.to_owned());
                            }
                        }
                        Some("tool_use") => {
                            let id = block["id"]
                                .as_str()
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| format!("anth_call_{i}"));
                            calls.push(LlmToolCall {
                                id,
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
                    for (i, tc) in arr.iter().enumerate() {
                        let id = tc["id"]
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("oai_call_{i}"));
                        let name = tc["function"]["name"].as_str().unwrap_or("").to_owned();
                        // Support both OpenAI JSON-encoded string arguments AND Ollama inline object arguments!
                        let arguments: Value = match &tc["function"]["arguments"] {
                            Value::String(raw_args) => {
                                serde_json::from_str(raw_args).unwrap_or_else(|_| json!({}))
                            }
                            Value::Object(obj) => Value::Object(obj.clone()),
                            _ => json!({}),
                        };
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

/// Parses `http://` or `https://` URLs including IPv6 bracketed hosts (`http://[::1]:11434`).
pub(crate) fn parse_url(url: &str) -> Result<(bool, String, u16, String), String> {
    if url.contains('\r') || url.contains('\n') || url.contains('\0') {
        return Err("URL contains illegal control characters".into());
    }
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
    if host_port.is_empty() || host_port.chars().any(char::is_whitespace) {
        return Err(format!("invalid host in URL: {url}"));
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
        let close = after_open
            .find(']')
            .ok_or_else(|| format!("unclosed IPv6 host in URL: {url}"))?;
        let h = &after_open[..close];
        let rem = &after_open[close + 1..];
        let p = if rem.is_empty() {
            default_port
        } else if let Some(port_str) = rem.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid IPv6 port in URL: {url}"))?
        } else {
            return Err(format!("invalid IPv6 host/port in URL: {url}"));
        };
        (h.to_owned(), p)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (
                h.to_owned(),
                p.parse::<u16>()
                    .map_err(|_| format!("invalid port in URL: {url}"))?,
            ),
            None => (host_port.to_owned(), default_port),
        }
    };
    Ok((tls, host, port, path.to_owned()))
}

fn format_host_header(host: &str, port: u16, use_tls: bool) -> String {
    let default_port = if use_tls { 443 } else { 80 };
    let formatted_host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == default_port {
        formatted_host
    } else {
        format!("{formatted_host}:{port}")
    }
}

async fn http_post_json(
    use_tls: bool,
    host: &str,
    port: u16,
    path: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
) -> Result<Value, String> {
    validate_header_token("host", host)?;
    validate_header_token("path", path)?;
    for (k, v) in extra_headers {
        validate_header_token("header name", k)?;
        validate_header_token("header value", v)?;
    }

    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("connect {host}:{port} timed out"))?
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = tcp.set_nodelay(true);

    let host_hdr = format_host_header(host, port, use_tls);
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nAccept: application/json\r\nConnection: close\r\nContent-Length: {}\r\n",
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
        let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_owned())?
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        tokio::time::timeout(
            REQUEST_TIMEOUT,
            exchange_http(tls_stream, req.as_bytes(), body),
        )
        .await
        .map_err(|_| "LLM HTTP request timed out".to_owned())??
    } else {
        tokio::time::timeout(REQUEST_TIMEOUT, exchange_http(tcp, req.as_bytes(), body))
            .await
            .map_err(|_| "LLM HTTP request timed out".to_owned())??
    };

    serde_json::from_slice(&resp_bytes).map_err(|e| {
        format!(
            "invalid JSON response ({e}): {}",
            String::from_utf8_lossy(&resp_bytes)
        )
    })
}

async fn read_bounded_line<S: AsyncRead + Unpin>(
    rdr: &mut BufReader<S>,
    max_len: usize,
) -> Result<String, String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = rdr
            .read(&mut byte)
            .await
            .map_err(|e| format!("http read line: {e}"))?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
        if buf.len() > max_len {
            return Err(format!("HTTP header line exceeded {max_len} bytes"));
        }
    }
    String::from_utf8(buf).map_err(|_| "HTTP header line was not valid UTF-8".to_owned())
}

fn parse_http_status_code(status_line: &str) -> Option<u16> {
    let mut parts = status_line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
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
    let status_line = read_bounded_line(&mut rdr, 4096).await?;
    let status_code = parse_http_status_code(&status_line)
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?;
    let status_ok = status_code == 200 || status_code == 201;

    let mut total_hdr_bytes = status_line.len();
    let mut chunked = false;
    let mut content_len: Option<usize> = None;
    loop {
        let line = read_bounded_line(&mut rdr, 8192).await?;
        total_hdr_bytes = total_hdr_bytes.saturating_add(line.len());
        if total_hdr_bytes > MAX_HTTP_HEADERS_BYTES {
            return Err("HTTP response headers exceeded 64 KiB".to_owned());
        }
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vl = v.trim();
            if kl == "content-length" {
                let len = vl
                    .parse::<usize>()
                    .map_err(|_| format!("invalid Content-Length '{vl}'"))?;
                if len > MAX_HTTP_RESPONSE_BYTES {
                    return Err(format!(
                        "HTTP Content-Length {len} exceeds {MAX_HTTP_RESPONSE_BYTES} byte cap"
                    ));
                }
                content_len = Some(len);
            } else if kl == "transfer-encoding" && vl.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let out = if chunked {
        let mut decoded = Vec::new();
        loop {
            let sz_line = read_bounded_line(&mut rdr, 1024).await?;
            if sz_line.is_empty() {
                return Err("unexpected EOF reading chunk size".to_owned());
            }
            let sz_hex = sz_line.trim().split(';').next().unwrap_or("0");
            let sz = usize::from_str_radix(sz_hex, 16)
                .map_err(|_| format!("bad chunk size '{sz_hex}'"))?;
            if sz == 0 {
                break;
            }
            let next_len = decoded
                .len()
                .checked_add(sz)
                .ok_or_else(|| "chunked response length overflow".to_owned())?;
            if next_len > MAX_HTTP_RESPONSE_BYTES {
                return Err(format!(
                    "chunked HTTP response exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
                ));
            }
            let start = decoded.len();
            decoded.resize(next_len, 0);
            rdr.read_exact(&mut decoded[start..])
                .await
                .map_err(|e| format!("read chunk body: {e}"))?;
            let mut crlf = [0u8; 2];
            rdr.read_exact(&mut crlf)
                .await
                .map_err(|e| format!("read chunk CRLF: {e}"))?;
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
        let mut limited = rdr.take((MAX_HTTP_RESPONSE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("read http eof body: {e}"))?;
        if buf.len() > MAX_HTTP_RESPONSE_BYTES {
            return Err(format!(
                "HTTP response body exceeded {MAX_HTTP_RESPONSE_BYTES} bytes"
            ));
        }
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
