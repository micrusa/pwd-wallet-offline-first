use tempfile::tempdir;
use vault_core::{Error, VaultStore};

use super::support::{LOCAL_PASSWORD, SECRET, Server, TITLE, USERNAME, fields};

#[tokio::test]
async fn single_vault_server_rejects_second_vault_and_persists_encrypted_copy() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("server.sqlite");
    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), None).await;

    let a = VaultStore::open(&dir.path().join("a.sqlite"))
        .await
        .unwrap();
    let va = a.create(LOCAL_PASSWORD).await.unwrap();
    let entry = va.add(&fields(SECRET)).await.unwrap();
    let shares = va.recovery_shares(2, 3).await.unwrap();
    va.enable_sync(&server.url()).await.unwrap();
    let state = va.sync().await.unwrap();
    assert_eq!(state.pending, 0);

    // A different vault cannot register on the same single-vault server.
    let other = VaultStore::open(&dir.path().join("other.sqlite"))
        .await
        .unwrap();
    let other_vault = other.create(LOCAL_PASSWORD).await.unwrap();
    assert!(matches!(
        other_vault.enable_sync(&server.url()).await,
        Err(Error::RegistrationConflict)
    ));

    let address = server.addr;
    server.stop().await;

    // Server database must never contain plaintext.
    for name in ["server.sqlite", "server.sqlite-wal", "server.sqlite-shm"] {
        let Ok(bytes) = std::fs::read(dir.path().join(name)) else {
            continue;
        };
        for plaintext in [LOCAL_PASSWORD, TITLE, USERNAME, SECRET] {
            assert!(
                !bytes
                    .windows(plaintext.len())
                    .any(|window| window == plaintext.as_bytes())
            );
        }
    }

    // Restart server and restore onto a fresh device using Shamir shares and a brand-new local password.
    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), Some(address)).await;
    let b = VaultStore::open(&dir.path().join("b.sqlite"))
        .await
        .unwrap();
    let vb = b
        .recover(
            &[&shares[0], &shares[1]],
            "different local password on device B",
            Some(&server.url()),
        )
        .await
        .unwrap();
    va.approve_device(vb.current_device_id()).await.unwrap();
    vb.sync().await.unwrap();
    assert_eq!(vb.get(&entry).await.unwrap().password, SECRET);
    assert!(
        b.unlock("different local password on device B")
            .await
            .is_ok()
    );

    // Delete local vault and restore again cleanly.
    drop(vb);
    b.delete_local().await.unwrap();
    assert!(!b.exists().await.unwrap());
    let vb2 = b
        .recover(
            &[&shares[1], &shares[2]],
            "third password",
            Some(&server.url()),
        )
        .await
        .unwrap();
    va.approve_device(vb2.current_device_id()).await.unwrap();
    vb2.sync().await.unwrap();
    assert_eq!(vb2.get(&entry).await.unwrap().password, SECRET);

    server.stop().await;
}
