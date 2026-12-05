use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    extract::Request,
    http::StatusCode,
    middleware::{self, Next},
    response::IntoResponse,
};
use tempfile::tempdir;
use tokio::sync::Notify;
use vault_core::{Error, VaultStore};

use super::support::{LOCAL_PASSWORD, SECRET, Server, fields};

#[tokio::test]
async fn lost_response_retries_safely_and_preserves_new_local_edit() {
    let dir = tempdir().unwrap();
    let drop_response = Arc::new(AtomicBool::new(false));
    let committed = Arc::new(Notify::new());
    let edited = Arc::new(Notify::new());
    let app = pwdwallet_server::app(&dir.path().join("server.sqlite"))
        .await
        .unwrap();
    let app = app.layer(middleware::from_fn({
        let drop_response = drop_response.clone();
        let committed = committed.clone();
        let edited = edited.clone();
        move |request: Request, next: Next| {
            let drop = request.uri().path().ends_with("/sync")
                && drop_response.swap(false, Ordering::SeqCst);
            let committed = committed.clone();
            let edited = edited.clone();
            async move {
                let response = next.run(request).await;
                if drop && response.status() == StatusCode::OK {
                    committed.notify_one();
                    edited.notified().await;
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }
                response
            }
        }
    }));
    let server = Server::start(app, None).await;
    let a_path = dir.path().join("a.sqlite");
    let a = VaultStore::open(&a_path).await.unwrap();
    let va = a.create(LOCAL_PASSWORD).await.unwrap();
    let shares = va.recovery_shares(2, 3).await.unwrap();
    va.enable_sync(&server.url()).await.unwrap();
    let id = va.add(&fields(SECRET)).await.unwrap();

    drop_response.store(true, Ordering::SeqCst);
    let (result, ()) = tokio::join!(va.sync(), async {
        committed.notified().await;
        va.update(&id, &fields("edit while request was in flight"))
            .await
            .unwrap();
        edited.notify_one();
    });
    assert!(matches!(result, Err(Error::ServerStatus(503))));
    drop(va);
    drop(a);

    // Reopen A and sync again: the newer in-flight edit must be pushed cleanly.
    let a = VaultStore::open(&a_path).await.unwrap();
    let va = a.unlock(LOCAL_PASSWORD).await.unwrap();
    let state = va.sync().await.unwrap();
    assert_eq!(state.pending, 0);

    let b = VaultStore::open(&dir.path().join("b.sqlite"))
        .await
        .unwrap();
    let vb = b
        .recover(&[&shares[0], &shares[1]], "device-b", Some(&server.url()))
        .await
        .unwrap();
    va.approve_device(vb.current_device_id()).await.unwrap();
    vb.sync().await.unwrap();

    assert_eq!(
        vb.get(&id).await.unwrap().password,
        "edit while request was in flight"
    );
    server.stop().await;
}

#[tokio::test]
async fn recovery_retry_preserves_registered_device_identity() {
    let dir = tempdir().unwrap();
    let drop_response = Arc::new(AtomicBool::new(false));

    let app = pwdwallet_server::app(&dir.path().join("server.sqlite"))
        .await
        .unwrap();

    let app = app.layer(middleware::from_fn({
        let drop_response = drop_response.clone();

        move |request: Request, next: Next| {
            let drop =
                request.uri().path() == "/v1/vault" && drop_response.swap(false, Ordering::SeqCst);

            async move {
                let response = next.run(request).await;

                if drop && response.status() == StatusCode::OK {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                }

                response
            }
        }
    }));

    let server = Server::start(app, None).await;

    let a = VaultStore::open(&dir.path().join("a.sqlite"))
        .await
        .unwrap();

    let va = a.create(LOCAL_PASSWORD).await.unwrap();
    va.enable_sync(&server.url()).await.unwrap();

    let entry = va.add(&fields(SECRET)).await.unwrap();
    va.sync().await.unwrap();

    let shares = va.recovery_shares(2, 3).await.unwrap();

    let b_path = dir.path().join("b.sqlite");
    let b = VaultStore::open(&b_path).await.unwrap();

    drop_response.store(true, Ordering::SeqCst);

    let result = b
        .recover(&[&shares[0], &shares[1]], "device-b", Some(&server.url()))
        .await;

    assert!(matches!(result, Err(Error::ServerStatus(503))));
    assert!(b.exists().await.unwrap());

    drop(b);

    let devices = va.list_devices().await.unwrap();
    assert_eq!(devices.len(), 2);

    let registered_id = devices
        .iter()
        .find(|d| d.client_id != va.current_device_id())
        .unwrap()
        .client_id
        .clone();

    // Reopen the local vault after the failed response.
    let b = VaultStore::open(&b_path).await.unwrap();
    let vb = b.unlock("device-b").await.unwrap();

    assert_eq!(vb.current_device_id(), registered_id.as_str());

    assert!(matches!(vb.sync().await, Err(Error::DevicePending)));

    // Retrying must not create another device.
    assert_eq!(va.list_devices().await.unwrap().len(), 2);

    va.approve_device(vb.current_device_id()).await.unwrap();

    vb.sync().await.unwrap();

    assert_eq!(vb.get(&entry).await.unwrap().password, SECRET);

    server.stop().await;
}
