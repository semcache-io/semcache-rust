#![allow(dead_code)]

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Parsed HTTP/1.1 request received by [`MockServer`].
#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl RecordedRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn json_body(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).expect("request body should be valid JSON")
    }
}

/// Response returned by a [`MockServer`] handler.
#[derive(Debug, Clone)]
pub enum MockAction {
    Response {
        status: u16,
        reason: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Drops the TCP connection immediately without writing an HTTP response (simulates reset).
    DropConnection,
    /// Writes HTTP response headers with a non-zero Content-Length, then stalls sending the body.
    StallBody { status: u16, delay: Duration },
}

impl MockAction {
    pub fn json(status: u16, value: &impl serde::Serialize) -> Self {
        let body = serde_json::to_vec(value).expect("serialize mock JSON response");
        let content_type = if status >= 400 {
            "application/problem+json"
        } else {
            "application/json"
        };
        Self::Response {
            status,
            reason: status_reason(status),
            headers: vec![("Content-Type".to_owned(), content_type.to_owned())],
            body,
        }
    }

    pub fn json_with_headers(
        status: u16,
        value: &impl serde::Serialize,
        extra_headers: Vec<(&str, String)>,
    ) -> Self {
        let mut action = Self::json(status, value);
        if let Self::Response { headers, .. } = &mut action {
            for (k, v) in extra_headers {
                headers.push((k.to_owned(), v));
            }
        }
        action
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self::Response {
            status,
            reason: status_reason(status),
            headers: vec![("Location".to_owned(), location.to_owned())],
            body: Vec::new(),
        }
    }
}

const fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        409 => "Conflict",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

type BoxFuture = Pin<Box<dyn Future<Output = MockAction> + Send>>;
type HandlerFn = Arc<dyn Fn(RecordedRequest) -> BoxFuture + Send + Sync>;

/// Lightweight local ephemeral HTTP/1.1 test server bound to `127.0.0.1:0`.
pub struct MockServer {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl MockServer {
    pub async fn start<F, Fut>(handler: F) -> Self
    where
        F: Fn(RecordedRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = MockAction> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ephemeral mock listener");
        let addr = listener.local_addr().expect("mock local_addr");
        let handler: HandlerFn = Arc::new(move |req| Box::pin(handler(req)));

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    handle_connection(stream, handler).await;
                });
            }
        });

        Self { addr, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn handle_connection(mut stream: TcpStream, handler: HandlerFn) {
    let Ok(Some(req)) =
        tokio::time::timeout(Duration::from_secs(5), read_http_request(&mut stream))
            .await
            .unwrap_or(Ok(None))
    else {
        return;
    };

    match handler(req).await {
        MockAction::DropConnection => {
            drop(stream);
        }
        MockAction::StallBody { status, delay } => {
            let reason = status_reason(status);
            let raw = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(raw.as_bytes()).await;
            let _ = stream.flush().await;
            tokio::time::sleep(delay).await;
            drop(stream);
        }
        MockAction::Response {
            status,
            reason,
            headers,
            body,
        } => {
            let mut raw = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                body.len()
            );
            for (k, v) in headers {
                raw.push_str(&format!("{k}: {v}\r\n"));
            }
            raw.push_str("\r\n");
            let _ = stream.write_all(raw.as_bytes()).await;
            if !body.is_empty() {
                let _ = stream.write_all(&body).await;
            }
            let _ = stream.shutdown().await;
        }
    }
}

async fn read_http_request(stream: &mut TcpStream) -> std::io::Result<Option<RecordedRequest>> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("").to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let body_start = header_end + 4;
    while buf.len() < body_start + content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }

    let end = (body_start + content_length).min(buf.len());
    let body = buf[body_start..end].to_vec();

    Ok(Some(RecordedRequest {
        method,
        path,
        headers,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}
