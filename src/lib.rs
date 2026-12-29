pub mod auth;
pub mod db;
pub mod incus;

use auth::{constant_time_eq, extract_cookie, sign_session, verify_session, SESSION_COOKIE};
use axum::extract::ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use db::Database;
use futures_util::{SinkExt, StreamExt};
use incus::IncusClient;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::UnixStream;
use tokio_tungstenite::tungstenite::Message as TungMsg;

const INDEX_HTML: &str = include_str!("../static/index.html");
const LOGIN_HTML: &str = include_str!("../static/login.html");
const CONSOLE_HTML: &str = include_str!("../static/console.html");

const LOGIN_MAX_FAILS: usize = 8;
const LOGIN_WINDOW_SECS: u64 = 60;

#[derive(Clone, Default)]
pub struct LoginLimiter {
    fails: Arc<Mutex<Vec<u64>>>,
}

impl LoginLimiter {
    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn is_blocked(&self) -> bool {
        let now = Self::now_secs();
        let Ok(mut list) = self.fails.lock() else {
            return false;
        };
        list.retain(|&t| now.saturating_sub(t) < LOGIN_WINDOW_SECS);
        list.len() >= LOGIN_MAX_FAILS
    }

    pub fn record_fail(&self) {
        let now = Self::now_secs();
        if let Ok(mut list) = self.fails.lock() {
            list.retain(|&t| now.saturating_sub(t) < LOGIN_WINDOW_SECS);
            list.push(now);
        }
    }

    pub fn reset(&self) {
        if let Ok(mut list) = self.fails.lock() {
            list.clear();
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub admin_user: String,
    pub admin_password: String,
    pub session_secret: String,
    pub incus: IncusClient,
    pub db: Database,
    pub limiter: LoginLimiter,
}

impl AppState {
    pub fn record_audit(&self, action: &str, target: &str) {
        self.db.record(&self.admin_user, action, target);
    }
}

fn valid_instance_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && name.len() <= 63
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-')
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct CreateInstanceReq {
    name: String,
    image: String,
    #[serde(default = "default_cpu")]
    cpu: u32,
    #[serde(default = "default_mem")]
    memory_gib: u64,
    #[serde(default = "default_disk")]
    disk_gib: u64,
    #[serde(default = "default_type")]
    instance_type: String,
    #[serde(default)]
    pool: Option<String>,
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    autostart: bool,
    #[serde(default = "default_true")]
    start: bool,
    #[serde(default)]
    ssh_key: Option<String>,
}

fn default_cpu() -> u32 {
    2
}

fn default_mem() -> u64 {
    2
}

fn default_disk() -> u64 {
    20
}

fn default_true() -> bool {
    true
}

fn default_type() -> String {
    "container".to_string()
}

#[derive(Deserialize)]
struct SnapshotCreateReq {
    name: String,
}

#[derive(Deserialize)]
struct PullImageReq {
    alias: String,
}

#[derive(Deserialize)]
struct CreateVolumeReq {
    name: String,
    #[serde(default = "default_vol_size")]
    size_gib: u64,
}

fn default_vol_size() -> u64 {
    10
}

fn valid_image_alias(alias: &str) -> bool {
    !alias.is_empty()
        && alias.len() <= 64
        && !alias.contains("..")
        && alias
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_'))
}

#[derive(Deserialize)]
struct StateActionReq {
    action: String,
}

fn is_authenticated(headers: &HeaderMap, state: &AppState) -> bool {
    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok());
    let Some(token) = extract_cookie(cookie_header, SESSION_COOKIE) else {
        return false;
    };
    verify_session(&token, &state.admin_user, &state.session_secret)
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn map_incus_err(err: String) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        Json(json!({ "error": err })),
    )
        .into_response()
}

async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    res
}

#[derive(Deserialize)]
struct ExecQuery {
    #[serde(default)]
    shell: Option<String>,
}

pub fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/", get(index_page))
        .route("/instances", get(index_page))
        .route("/images", get(index_page))
        .route("/storage", get(index_page))
        .route("/networks", get(index_page))
        .route("/operations", get(index_page))
        .route("/host", get(index_page))
        .route("/console/{name}", get(console_page))
        .route("/ws/exec/{name}", get(exec_ws))
        .route("/api/audit", get(list_audit))
        .route("/api/instances", get(list_instances).post(create_instance))
        .route("/api/instances/{name}/state", post(instance_state))
        .route("/api/instances/{name}/snapshots", get(list_snapshots).post(create_snapshot))
        .route("/api/instances/{name}/snapshots/{snap}", delete(delete_snapshot))
        .route("/api/instances/{name}", delete(delete_instance))
        .route("/api/images", get(list_images))
        .route("/api/images/pull", post(pull_image))
        .route("/api/images/{fingerprint}", delete(delete_image))
        .route("/api/storage", get(list_storage))
        .route("/api/storage/{pool}/volumes", get(list_volumes).post(create_volume))
        .route("/api/storage/{pool}/volumes/{vol}", delete(delete_volume))
        .route("/api/networks", get(list_networks))
        .route("/api/operations", get(list_operations))
        .route("/api/host", get(host_info))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

async fn health() -> impl IntoResponse {
    Json(json!({ "ok": true, "service": "glicc-panel" }))
}

async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if is_authenticated(&headers, &state) {
        return Redirect::to("/").into_response();
    }
    Html(LOGIN_HTML).into_response()
}

async fn login_submit(
    State(state): State<AppState>,
    Form(form): Form<LoginForm>,
) -> Response {
    if state.limiter.is_blocked() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Html(LOGIN_HTML.replace(
                "<!--ERROR-->",
                "<p class=\"bg-sun/60 px-4 py-3 text-sm font-medium\">Too many attempts. Try again in a minute.</p>",
            )),
        )
            .into_response();
    }

    let user_ok = constant_time_eq(form.username.as_bytes(), state.admin_user.as_bytes());
    let pass_ok = constant_time_eq(form.password.as_bytes(), state.admin_password.as_bytes());

    if !user_ok || !pass_ok {
        state.limiter.record_fail();
        state.record_audit("auth.failed", &form.username);
        return (
            StatusCode::UNAUTHORIZED,
            Html(LOGIN_HTML.replace(
                "<!--ERROR-->",
                "<p class=\"bg-sun/60 px-4 py-3 text-sm font-medium\">Invalid username or password.</p>",
            )),
        )
            .into_response();
    }

    state.limiter.reset();
    state.record_audit("auth.login", &form.username);
    let token = sign_session(&state.admin_user, &state.session_secret);
    let cookie = format!("{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=604800");
    (
        StatusCode::SEE_OTHER,
        [(header::SET_COOKIE, cookie), (header::LOCATION, "/".to_string())],
    )
        .into_response()
}

async fn logout() -> Response {
    let cookie = format!("{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0");
    (
        StatusCode::SEE_OTHER,
        [(header::SET_COOKIE, cookie), (header::LOCATION, "/login".to_string())],
    )
        .into_response()
}

async fn index_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return Redirect::to("/login").into_response();
    }
    Html(INDEX_HTML).into_response()
}

async fn console_page(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return Redirect::to("/login").into_response();
    }
    if !valid_instance_name(&name) {
        return (StatusCode::BAD_REQUEST, "Invalid instance name").into_response();
    }
    state.record_audit("console.open", &name);
    let html = CONSOLE_HTML
        .replace("__INSTANCE__", &name)
        .replace("__USER__", &state.admin_user);
    Html(html).into_response()
}

async fn exec_ws(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<ExecQuery>,
    ws: WebSocketUpgrade,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance name" })),
        )
            .into_response();
    }
    let shell = match q.shell.as_deref() {
        Some("/bin/sh") => "/bin/sh",
        _ => "/bin/bash",
    }
    .to_string();

    state.record_audit("console.exec", &name);
    ws.on_upgrade(move |socket| handle_exec_ws(socket, state, name, shell))
}

async fn handle_exec_ws(mut client_ws: WebSocket, state: AppState, name: String, shell: String) {
    let exec_body = json!({
        "command": [shell],
        "environment": {
            "HOME": "/root",
            "TERM": "xterm-256color",
            "USER": "root"
        },
        "wait-for-websocket": true,
        "interactive": true,
        "width": 100,
        "height": 30
    });

    let path = format!("/1.0/instances/{name}/exec");
    let resp = match state.incus.post(&path, exec_body).await {
        Ok(v) => v,
        Err(e) => {
            let _ = client_ws
                .send(AxumWsMsg::Text(format!("\r\n[error] {e}\r\n").into()))
                .await;
            return;
        }
    };

    let op = resp
        .get("operation")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let secret = resp
        .pointer("/metadata/metadata/fds/0")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let control_secret = resp
        .pointer("/metadata/metadata/fds/control")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if op.is_empty() || secret.is_empty() {
        let _ = client_ws
            .send(AxumWsMsg::Text(
                "\r\n[error] missing exec operation/secret from Incus\r\n".into(),
            ))
            .await;
        return;
    }

    // Open Incus control WebSocket first so interactive PTY starts cleanly.
    let _control_guard = if !control_secret.is_empty() {
        if let Ok(ctrl_unix) = UnixStream::connect(state.incus.socket_path()).await {
            let ctrl_url = format!("ws://localhost{op}/websocket?secret={control_secret}");
            tokio_tungstenite::client_async(&ctrl_url, ctrl_unix).await.ok()
        } else {
            None
        }
    } else {
        None
    };

    let unix = match UnixStream::connect(state.incus.socket_path()).await {
        Ok(s) => s,
        Err(e) => {
            let _ = client_ws
                .send(AxumWsMsg::Text(
                    format!("\r\n[error] socket connect failed: {e}\r\n").into(),
                ))
                .await;
            return;
        }
    };

    let ws_url = format!("ws://localhost{op}/websocket?secret={secret}");
    let (incus_ws, _) = match tokio_tungstenite::client_async(&ws_url, unix).await {
        Ok(pair) => pair,
        Err(e) => {
            let _ = client_ws
                .send(AxumWsMsg::Text(
                    format!("\r\n[error] Incus WS handshake failed: {e}\r\n").into(),
                ))
                .await;
            return;
        }
    };

    let (mut cli_tx, mut cli_rx) = client_ws.split();
    let (mut inc_tx, mut inc_rx) = incus_ws.split();

    let c2i = tokio::spawn(async move {
        while let Some(Ok(msg)) = cli_rx.next().await {
            match msg {
                AxumWsMsg::Text(t) => {
                    if inc_tx.send(TungMsg::Binary(t.as_bytes().to_vec().into())).await.is_err() {
                        break;
                    }
                }
                AxumWsMsg::Binary(b) => {
                    if inc_tx.send(TungMsg::Binary(b)).await.is_err() {
                        break;
                    }
                }
                AxumWsMsg::Close(_) => break,
                _ => {}
            }
        }
    });

    let i2c = tokio::spawn(async move {
        while let Some(Ok(msg)) = inc_rx.next().await {
            match msg {
                TungMsg::Binary(b) => {
                    if cli_tx.send(AxumWsMsg::Binary(b)).await.is_err() {
                        break;
                    }
                }
                TungMsg::Text(t) => {
                    if cli_tx.send(AxumWsMsg::Text(t.to_string().into())).await.is_err() {
                        break;
                    }
                }
                TungMsg::Close(_) => break,
                _ => {}
            }
        }
    });

    tokio::select! {
        _ = c2i => {},
        _ = i2c => {},
    }
}

async fn list_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let entries = state.db.recent(100);
    Json(json!({ "entries": entries })).into_response()
}

async fn list_instances(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    match state.incus.get("/1.0/instances?recursion=2").await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn create_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateInstanceReq>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&req.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance name" })),
        )
            .into_response();
    }
    if !["container", "virtual-machine"].contains(&req.instance_type.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance type" })),
        )
            .into_response();
    }
    if req.cpu == 0 || req.cpu > 64 || req.memory_gib == 0 || req.memory_gib > 256 || req.disk_gib == 0 || req.disk_gib > 4000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "resource limits out of range" })),
        )
            .into_response();
    }

    let mut config = serde_json::Map::new();
    config.insert("limits.cpu".into(), json!(req.cpu.to_string()));
    config.insert("limits.memory".into(), json!(format!("{}GiB", req.memory_gib)));
    if req.autostart {
        config.insert("boot.autostart".into(), json!("true"));
    }
    if let Some(key) = req.ssh_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let user_data = format!("#cloud-config\nssh_authorized_keys:\n  - {key}\n");
        config.insert("cloud-init.user-data".into(), json!(user_data));
    }

    let mut devices = serde_json::Map::new();
    let pool_name = req
        .pool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && valid_instance_name(s))
        .unwrap_or("default");
    devices.insert(
        "root".into(),
        json!({
            "type": "disk",
            "path": "/",
            "pool": pool_name,
            "size": format!("{}GiB", req.disk_gib)
        }),
    );
    if let Some(net) = req
        .network
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && valid_instance_name(s))
    {
        devices.insert(
            "eth0".into(),
            json!({
                "type": "nic",
                "nictype": "bridged",
                "parent": net
            }),
        );
    }

    let body = json!({
        "name": req.name,
        "type": req.instance_type,
        "start": req.start,
        "config": Value::Object(config),
        "devices": Value::Object(devices),
        "source": {
            "type": "image",
            "alias": req.image
        }
    });
    match state.incus.post("/1.0/instances", body).await {
        Ok(val) => {
            state.record_audit("instance.create", &req.name);
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn list_snapshots(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/instances/{name}/snapshots?recursion=1");
    match state.incus.get(&path).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn create_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<SnapshotCreateReq>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) || !valid_instance_name(&req.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/instances/{name}/snapshots");
    match state.incus.post(&path, json!({ "name": req.name })).await {
        Ok(val) => {
            state.record_audit("snapshot.create", &format!("{name}/{}", req.name));
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn delete_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((name, snap)): Path<(String, String)>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) || !valid_instance_name(&snap) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/instances/{name}/snapshots/{snap}");
    match state.incus.delete(&path).await {
        Ok(val) => {
            state.record_audit("snapshot.delete", &format!("{name}/{snap}"));
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn instance_state(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(req): Json<StateActionReq>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance name" })),
        )
            .into_response();
    }
    if !["start", "stop", "restart", "freeze", "unfreeze"].contains(&req.action.as_str()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid action" })),
        )
            .into_response();
    }
    let path = format!("/1.0/instances/{name}/state");
    let body = json!({ "action": req.action, "timeout": 30 });
    match state.incus.put(&path, body).await {
        Ok(val) => {
            state.record_audit(&format!("instance.{}", req.action), &name);
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn delete_instance(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid instance name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/instances/{name}");
    match state.incus.delete(&path).await {
        Ok(val) => {
            state.record_audit("instance.delete", &name);
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn list_images(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    match state.incus.get("/1.0/images?recursion=1").await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn pull_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PullImageReq>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let alias = req.alias.trim();
    if !valid_image_alias(alias) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid image alias" })),
        )
            .into_response();
    }
    let body = json!({
        "auto_update": true,
        "source": {
            "type": "image",
            "mode": "pull",
            "server": "https://images.linuxcontainers.org",
            "protocol": "simplestreams",
            "alias": alias
        }
    });
    match state.incus.post("/1.0/images", body).await {
        Ok(val) => {
            state.record_audit("image.pull", alias);
            (StatusCode::ACCEPTED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn list_volumes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pool): Path<String>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&pool) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid pool name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/storage-pools/{pool}/volumes/custom?recursion=1");
    match state.incus.get(&path).await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn create_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(pool): Path<String>,
    Json(req): Json<CreateVolumeReq>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&pool) || !valid_instance_name(&req.name) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid name" })),
        )
            .into_response();
    }
    if req.size_gib == 0 || req.size_gib > 4000 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid volume size" })),
        )
            .into_response();
    }
    let path = format!("/1.0/storage-pools/{pool}/volumes/custom");
    let body = json!({
        "name": req.name,
        "type": "custom",
        "config": { "size": format!("{}GiB", req.size_gib) }
    });
    match state.incus.post(&path, body).await {
        Ok(val) => {
            state.record_audit("volume.create", &format!("{pool}/{}", req.name));
            (StatusCode::CREATED, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn delete_volume(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((pool, vol)): Path<(String, String)>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    if !valid_instance_name(&pool) || !valid_instance_name(&vol) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid name" })),
        )
            .into_response();
    }
    let path = format!("/1.0/storage-pools/{pool}/volumes/custom/{vol}");
    match state.incus.delete(&path).await {
        Ok(val) => {
            state.record_audit("volume.delete", &format!("{pool}/{vol}"));
            (StatusCode::OK, Json(val)).into_response()
        }
        Err(e) => map_incus_err(e),
    }
}

async fn delete_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(fp): Path<String>,
) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let path = format!("/1.0/images/{fp}");
    match state.incus.delete(&path).await {
        Ok(val) => (StatusCode::ACCEPTED, Json(val)).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn list_storage(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let pools = state.incus.get("/1.0/storage-pools?recursion=1").await;
    match pools {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn list_networks(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    match state.incus.get("/1.0/networks?recursion=1").await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn list_operations(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    match state.incus.get("/1.0/operations?recursion=1").await {
        Ok(val) => Json(val).into_response(),
        Err(e) => map_incus_err(e),
    }
}

async fn host_info(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let server = state.incus.get("/1.0").await;
    let resources = state.incus.get("/1.0/resources").await;
    let certs = state.incus.get("/1.0/certificates?recursion=1").await;
    match (server, resources, certs) {
        (Ok(s), Ok(r), Ok(c)) => Json(json!({
            "server": s.get("metadata").cloned().unwrap_or(Value::Null),
            "resources": r.get("metadata").cloned().unwrap_or(Value::Null),
            "certificates": c.get("metadata").cloned().unwrap_or(Value::Null),
        }))
        .into_response(),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => map_incus_err(e),
    }
}
