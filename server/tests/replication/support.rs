use std::net::SocketAddr;

use axum::Router;
use tokio::{net::TcpListener, task::JoinHandle};
use vault_core::EntryFields;

pub const LOCAL_PASSWORD: &str = "replication test local passphrase";
pub const SECRET: &str = "replication test entry secret";
pub const TITLE: &str = "replication test private title";
pub const USERNAME: &str = "replication test private username";

pub fn fields(password: &str) -> EntryFields {
    EntryFields {
        title: TITLE.into(),
        username: USERNAME.into(),
        password: password.into(),
    }
}

pub struct Server {
    pub addr: SocketAddr,
    task: JoinHandle<()>,
}

impl Server {
    pub async fn start(app: Router, address: Option<SocketAddr>) -> Self {
        let listener = TcpListener::bind(address.unwrap_or_else(|| "127.0.0.1:0".parse().unwrap()))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self { addr, task }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub async fn stop(self) {
        self.task.abort();
        let _ = self.task.await;
    }
}
