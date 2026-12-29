pub mod auth;
pub mod incus;

use auth::{constant_time_eq, extract_cookie, sign_session, verify_session, SESSION_COOKIE};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{delete, get, post};
use axum::{Form, Json, Router};
use incus::IncusClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const INDEX_HTML: &str = include_str!("../static/index.html");
const LOGIN_HTML: &str = include_str!("../static/login.html");
const CONSOLE_HTML: &str = include_str!("../static/console.html");

#[derive(Clone, Serialize)]
pub struct AuditEntry {
    pub ts: u64,
    pub user: String,
    pub action: String,
    pub target: String,
}

#[derive(Clone)]
pub struct AppState {
    pub admin_user: String,
    pub admin_password: String,
    pub session_secret: String,
    pub incus: IncusClient,
    pub audit: Arc<Mutex<VecDeque<AuditEntry>>>,
}

impl AppState {
    pub fn record_audit(&self, action: &str, target: &str) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut log) = self.audit.lock() {
            log.push_front(AuditEntry {
                ts,
                user: self.admin_user.clone(),
                action: action.to_string(),
                target: target.to_string(),
            });
            log.truncate(100);
        }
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
    #[serde(default = "default_mem")]
    memory_gib: u64,
    #[serde(default = "default_type")]
    instance_type: String,
}

fn default_mem() -> u64 {
    2
}

fn default_type() -> String {
    "container".to_string()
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

pub fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/api/health", get(health))
        .route("/login", get(login_page).post(login_submit))
        .route("/logout", post(logout))
        .route("/", get(index_page))
        .route("/console/{name}", get(console_page))
        .route("/api/audit", get(list_audit))
        .route("/api/instances", get(list_instances).post(create_instance))
        .route("/api/instances/{name}/state", post(instance_state))
        .route("/api/instances/{name}", delete(delete_instance))
        .route("/api/images", get(list_images))
        .route("/api/images/{fingerprint}", delete(delete_image))
        .route("/api/storage", get(list_storage))
        .route("/api/networks", get(list_networks))
        .route("/api/operations", get(list_operations))
        .route("/api/host", get(host_info))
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
    let user_ok = constant_time_eq(form.username.as_bytes(), state.admin_user.as_bytes());
    let pass_ok = constant_time_eq(form.password.as_bytes(), state.admin_password.as_bytes());

    if !user_ok || !pass_ok {
        return (
            StatusCode::UNAUTHORIZED,
            Html(LOGIN_HTML.replace(
                "<!--ERROR-->",
                "<p class=\"bg-sun/60 px-4 py-3 text-sm font-medium\">Invalid username or password.</p>",
            )),
        )
            .into_response();
    }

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

async fn list_audit(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if !is_authenticated(&headers, &state) {
        return unauthorized();
    }
    let entries: Vec<AuditEntry> = state
        .audit
        .lock()
        .map(|l| l.iter().cloned().collect())
        .unwrap_or_default();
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
    let body = json!({
        "name": req.name,
        "type": req.instance_type,
        "config": {
            "limits.memory": format!("{}GiB", req.memory_gib)
        },
        "source": {
            "type": "image",
            "alias": req.image
        }
    });
    match state.incus.post("/1.0/instances", body).await {
        Ok(val) => (StatusCode::ACCEPTED, Json(val)).into_response(),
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
        Ok(val) => (StatusCode::ACCEPTED, Json(val)).into_response(),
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
    let path = format!("/1.0/instances/{name}");
    match state.incus.delete(&path).await {
        Ok(val) => (StatusCode::ACCEPTED, Json(val)).into_response(),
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
