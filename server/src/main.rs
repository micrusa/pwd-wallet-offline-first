use std::{net::SocketAddr, path::PathBuf};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::var_os("PWDWALLET_DB")
        .map(PathBuf::from)
        .unwrap_or_else(|| "server.sqlite".into());
    let address: SocketAddr = std::env::var("PWDWALLET_BIND")
        .unwrap_or_else(|_| "127.0.0.1:3000".into())
        .parse()?;
    let app = pwdwallet_server::app(&path).await?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    eprintln!(
        "Password Wallet server listening on {}",
        listener.local_addr()?
    );
    axum::serve(listener, app).await?;
    Ok(())
}
