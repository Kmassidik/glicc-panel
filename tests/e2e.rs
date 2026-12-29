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
    };
    let app = build_app(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn health_is_public() {
    let base = spawn_test_app().await;
    let res = reqwest::get(format!("{base}/api/health")).await.unwrap();
    assert_eq!(res.status(), 200);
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

    let root = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(root.status(), 303);
    assert_eq!(root.headers().get("location").unwrap(), "/login");

    let api = client
        .get(format!("{base}/api/instances"))
        .send()
        .await
        .unwrap();
    assert_eq!(api.status(), 401);
}

#[tokio::test]
async fn login_flow_and_logout() {
    let base = spawn_test_app().await;
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(Policy::none())
        .build()
        .unwrap();

    // Bad password rejected
    let bad = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "wrong")])
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    // Good password sets cookie & redirects to /
    let good = client
        .post(format!("{base}/login"))
        .form(&[("username", "kur"), ("password", "test-secret-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(good.status(), 303);
    assert_eq!(good.headers().get("location").unwrap(), "/");
    let set_cookie = good
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("HttpOnly"));

    // Authenticated / serves dashboard
    let root = client.get(format!("{base}/")).send().await.unwrap();
    assert_eq!(root.status(), 200);
    let html = root.text().await.unwrap();
    assert!(html.contains("glicc-panel"));

    // Authenticated /api/instances passes auth guard (502 only because no mock socket in unit test)
    let api = client
        .get(format!("{base}/api/instances"))
        .send()
        .await
        .unwrap();
    assert_ne!(api.status(), 401);
    assert_eq!(api.status(), 502);

    // Logout clears cookie
    let out = client.post(format!("{base}/logout")).send().await.unwrap();
    assert_eq!(out.status(), 303);
    assert_eq!(out.headers().get("location").unwrap(), "/login");

    // Subsequent API call is 401 again
    let api_after = client
        .get(format!("{base}/api/instances"))
        .send()
        .await
        .unwrap();
    assert_eq!(api_after.status(), 401);
}
