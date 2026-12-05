use std::time::Duration;

use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use tempfile::tempdir;
use vault_core::{Error, VaultStore};

use super::support::{LOCAL_PASSWORD, SECRET, Server, fields};

#[tokio::test]
async fn per_client_queue_and_last_write_wins_converge_offline_edits() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("server.sqlite");
    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), None).await;
    let address = server.addr;

    let a = VaultStore::open(&dir.path().join("a.sqlite"))
        .await
        .unwrap();
    let va = a.create(LOCAL_PASSWORD).await.unwrap();
    let shares = va.recovery_shares(2, 3).await.unwrap();
    va.enable_sync(&server.url()).await.unwrap();
    let original = va.add(&fields(SECRET)).await.unwrap();
    va.sync().await.unwrap();

    let b_path = dir.path().join("b.sqlite");
    let b = VaultStore::open(&b_path).await.unwrap();
    let vb = b
        .recover(
            &[&shares[0], &shares[1]],
            "device-b-local",
            Some(&server.url()),
        )
        .await
        .unwrap();

    assert!(matches!(vb.sync().await, Err(Error::DevicePending)));
    va.approve_device(vb.current_device_id()).await.unwrap();
    vb.sync().await.unwrap();

    // Go offline.
    server.stop().await;

    let only_a = va.add(&fields("offline entry on A")).await.unwrap();
    let only_b = vb.add(&fields("offline entry on B")).await.unwrap();

    // A modifies first, B modifies later -> B's modification must prevail (LWW).
    va.update(&original, &fields("A edit (older)"))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(15)).await;
    vb.update(&original, &fields("B edit (newer)"))
        .await
        .unwrap();

    assert!(matches!(vb.sync().await, Err(Error::Network)));
    drop(vb);
    drop(b);

    // Reopen B from disk and bring server back online.
    let b = VaultStore::open(&b_path).await.unwrap();
    let vb = b.unlock("device-b-local").await.unwrap();
    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), Some(address)).await;

    // A pushes first; server enqueues A's edits for B.
    va.sync().await.unwrap();
    // B pushes its newer edit (wins LWW and enqueues for A) and pulls only_a.
    vb.sync().await.unwrap();
    // A pulls only_b and B's winning edit.
    va.sync().await.unwrap();

    assert_eq!(
        vb.get(&only_a).await.unwrap().password,
        "offline entry on A"
    );
    assert_eq!(
        va.get(&only_b).await.unwrap().password,
        "offline entry on B"
    );
    assert_eq!(va.get(&original).await.unwrap().password, "B edit (newer)");
    assert_eq!(vb.get(&original).await.unwrap().password, "B edit (newer)");

    // Per-client queues should now be empty after acknowledgements.
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    let queued: i64 = db
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT count(*) AS c FROM client_queue".to_string(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "c")
        .unwrap();
    assert_eq!(queued, 0);
    db.close().await.unwrap();

    // Delete on A later than edit on B -> delete prevails.
    tokio::time::sleep(Duration::from_millis(15)).await;
    va.delete(&original).await.unwrap();
    va.sync().await.unwrap();
    vb.sync().await.unwrap();
    assert!(matches!(va.get(&original).await, Err(Error::EntryMissing)));
    assert!(matches!(vb.get(&original).await, Err(Error::EntryMissing)));

    server.stop().await;
}
