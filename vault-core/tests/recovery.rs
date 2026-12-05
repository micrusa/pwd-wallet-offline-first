#![cfg(feature = "sync")]

use tempfile::tempdir;
use vault_core::{EntryFields, Error, VaultStore};
use zeroize::Zeroizing;

#[tokio::test]
async fn offline_recovery_supports_custom_threshold_and_keeps_entries() {
    let temp = tempdir().unwrap();
    let path = temp.path().join("vault.sqlite");
    let store = VaultStore::open(&path).await.unwrap();
    let vault = store.create("old local password").await.unwrap();

    assert!(matches!(
        vault.recovery_shares(1, 3).await,
        Err(Error::InvalidShareParams)
    ));
    assert!(matches!(
        vault.recovery_shares(4, 3).await,
        Err(Error::InvalidShareParams)
    ));

    let shares = Zeroizing::new(vault.recovery_shares(3, 5).await.unwrap());
    assert_eq!(shares.len(), 5);
    let other_set = Zeroizing::new(vault.recovery_shares(3, 5).await.unwrap());
    let id = vault
        .add(&EntryFields {
            title: "Entry".into(),
            username: "user".into(),
            password: "stored secret".into(),
        })
        .await
        .unwrap();
    drop(vault);
    store.close().await.unwrap();

    let store = VaultStore::open(&path).await.unwrap();
    // Too few shares, duplicate shares, or shares from different sets must fail.
    for attempt in [
        vec![&*shares[0], &*shares[1]],
        vec![&*shares[0], &*shares[0], &*shares[2]],
        vec![&*shares[0], &*shares[1], &*other_set[2]],
        vec![&*shares[0], &*shares[1], ""],
    ] {
        assert!(matches!(
            store.recover(&attempt, "new local password", None).await,
            Err(Error::InvalidShares)
        ));
    }
    assert!(store.unlock("old local password").await.is_ok());

    let recovered = store
        .recover(
            &[&shares[4], &shares[0], &shares[2]],
            "new local password",
            None,
        )
        .await
        .unwrap();
    assert_eq!(recovered.get(&id).await.unwrap().password, "stored secret");
    assert!(matches!(
        store.unlock("old local password").await,
        Err(Error::UnlockFailed)
    ));
    assert!(store.unlock("new local password").await.is_ok());
}
