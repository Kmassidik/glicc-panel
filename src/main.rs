use glicc_panel::db::Database;
use glicc_panel::incus::IncusClient;
use glicc_panel::{build_app, AppState};
use std::env;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    let _ = dotenvy::dotenv();

    let bind_addr: SocketAddr = env::var("BIND_ADDR")
        .unwrap_or_else(|_| "127.0.0.1:5000".to_string())
        .parse()
        .expect("BIND_ADDR must be a valid host:port");

    let incus_socket = env::var("INCUS_SOCKET")
        .unwrap_or_else(|_| "/var/lib/incus/unix.socket".to_string());

    let admin_user = env::var("ADMIN_USER").unwrap_or_else(|_| "admin".to_string());
    let admin_password = env::var("ADMIN_PASSWORD")
        .expect("ADMIN_PASSWORD must be set in environment or .env");
    let session_secret = env::var("SESSION_SECRET")
        .expect("SESSION_SECRET must be set in environment or .env");

    let db_path = env::var("DB_PATH").unwrap_or_else(|_| "./data/glicc-panel.db".to_string());
    let db = Database::open(&db_path).expect("failed to open SQLite database");

    let state = AppState {
        admin_user,
        admin_password,
        session_secret,
        incus: IncusClient::new(incus_socket.clone()),
        db,
        limiter: Default::default(),
    };

    let app = build_app(state);
    println!("glicc-panel listening on http://{bind_addr} (incus: {incus_socket})");

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind address");
    axum::serve(listener, app).await.expect("server error");
}
