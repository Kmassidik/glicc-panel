use glicc_panel::db::Database;
use glicc_panel::incus::IncusClient;
use glicc_panel::{build_app, AppState};
use reqwest::redirect::Policy;
use tokio::net::TcpListener;

async fn spawn_test_app() -> String {
    let state = AppState {
        admin_user: "kur".to_string(),
        admin_password: "test-secret-password".to_string(),
        session_secret: "0123456789abcdef0123456789abcdef".to_string(),
        incus: IncusClient::new("/nonexistent/incus.socket".to_string()),
        db: Database::open(":memory:").unwrap(),
        limiter: Default::default(),
    };
    let app = build_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn login_client(base: &str) -> reqwest::Client {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();
    let res = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "test-secret-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 303);
    client
}

#[tokio::test]
async fn health_is_public() {
    let base = spawn_test_app().await;
    let res = reqwest::get(format!("{base}/api/health")).await.unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(res.headers().get("x-content-type-options").unwrap(), "nosniff");
    assert_eq!(res.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(res.headers().get("referrer-policy").unwrap(), "same-origin");
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["ok"], true);
}

#[tokio::test]
async fn unauthenticated_redirects_and_api_returns_401() {
    let base = spawn_test_app().await;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .build()
        .unwrap();

    for path in ["/", "/console/box-1"] {
        let res = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(res.status(), 303);
        assert_eq!(res.headers().get("location").unwrap(), "/login");
    }

    for path in [
        "/api/instances",
        "/api/images",
        "/api/storage",
        "/api/networks",
        "/api/operations",
        "/api/host",
        "/api/audit",
    ] {
        let res = client.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(res.status(), 401, "expected 401 for {path}");
    }
}

#[tokio::test]
async fn login_flow_and_logout() {
    let base = spawn_test_app().await;
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();

    let bad = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "wrong")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    let good = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "test-secret-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 303);
    let set_cookie = good.headers().get("set-cookie").unwrap().to_str().unwrap();
    assert!(set_cookie.contains("HttpOnly"));

    let root = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(root.status(), 200);
    assert!(root.text().await.unwrap().contains("glicc-panel"));

    let api = client
        .get(format!("{base}/api/instances"))
        .send()
        .await
        .unwrap();
    assert_eq!(api.status(), 502); // passes auth guard; no socket in test

    let out = client.post(format!("{base}/logout")).send().await.unwrap();
    assert_eq!(out.status(), 303);
    assert_eq!(
        client
            .get(format!("{base}/api/instances"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn console_validation_and_sqlite_audit_log() {
    let base = spawn_test_app().await;
    let client = login_client(&base).await;

    let bad = client
        .get(format!("{base}/console/bad_name!"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);

    let ok = client
        .get(format!("{base}/console/demo-box-01"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let html = ok.text().await.unwrap();
    assert!(html.contains("demo-box-01"));

    let audit: serde_json::Value = client
        .get(format!("{base}/api/audit"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entries = audit["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["action"] == "console.open" && e["target"] == "demo-box-01"));
    assert!(entries.iter().any(|e| e["action"] == "auth.login"));
}

#[tokio::test]
async fn invalid_instance_payloads_rejected_before_incus() {
    let base = spawn_test_app().await;
    let client = login_client(&base).await;

    let bad_create = client
        .post(format!("{base}/api/instances"))
        .json(&serde_json::json!({ "name": "-invalid", "image": "debian/12" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_create.status(), 400);

    let bad_state = client
        .post(format!("{base}/api/instances/demo-box/state"))
        .json(&serde_json::json!({ "action": "destroy-everything" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_state.status(), 400);

    let bad_del = client
        .delete(format!("{base}/api/instances/bad$name"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status(), 400);
}

#[tokio::test]
async fn login_rate_limit_triggers_429() {
    let base = spawn_test_app().await;
    let client = reqwest::Client::new();

    for _ in 0..8 {
        let res = client
            .post(format!("{base}/login"))
            .form(&[("username", "kur"), ("password", "wrong")])
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 401);
    }

    let blocked = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "wrong")])
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), 429);
}
