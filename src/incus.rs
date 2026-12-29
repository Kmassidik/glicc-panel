use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use serde_json::Value;
use tokio::net::UnixStream;

#[derive(Clone)]
pub struct IncusClient {
    socket_path: String,
}

impl IncusClient {
    pub fn new(socket_path: String) -> Self {
        Self { socket_path }
    }

    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, String> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|e| format!("Incus socket unavailable ({}): {e}", self.socket_path))?;

        let io = TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| format!("Incus handshake error: {e}"))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        let payload = match body {
            Some(v) => Bytes::from(serde_json::to_vec(&v).map_err(|e| e.to_string())?),
            None => Bytes::new(),
        };

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("Host", "localhost");

        if !payload.is_empty() {
            builder = builder.header("Content-Type", "application/json");
        }

        let req = builder
            .body(Full::new(payload))
            .map_err(|e| format!("Build request error: {e}"))?;

        let res = sender
            .send_request(req)
            .await
            .map_err(|e| format!("Incus request error: {e}"))?;

        let status = res.status();
        let bytes = res
            .into_body()
            .collect()
            .await
            .map_err(|e| format!("Incus read body error: {e}"))?
            .to_bytes();

        let json: Value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| serde_json::json!({ "raw": String::from_utf8_lossy(&bytes) }));

        if !status.is_success() {
            let msg = json
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("Incus API error");
            return Err(format!("{status}: {msg}"));
        }

        Ok(json)
    }

    pub async fn get(&self, path: &str) -> Result<Value, String> {
        self.request(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        self.request(Method::POST, path, Some(body)).await
    }

    pub async fn put(&self, path: &str, body: Value) -> Result<Value, String> {
        self.request(Method::PUT, path, Some(body)).await
    }

    pub async fn delete(&self, path: &str) -> Result<Value, String> {
        self.request(Method::DELETE, path, None).await
    }
}
