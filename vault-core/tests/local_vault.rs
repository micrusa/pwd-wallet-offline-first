use sea_orm::{ConnectionTrait, DbBackend, Statement};
use tempfile::tempdir;
use vault_core::{EntryFields, Error, VaultStore};

const LOCAL_PASSWORD: &str = "an integration test local passphrase";
const TITLE: &str = "an integration test entry title";
const USERNAME: &str = "an integration test entry username";
const PASSWORD: &str = "an integration test entry password";

fn fields(password: &str) -> EntryFields {
    EntryFields {
        title: TITLE.into(),
        username: USERNAME.into(),
        password: password.into(),
    }
}

#[tokio::test]
async fn encrypted_entries_survive_restart_and_support_crud() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault #1.sqlite");
    let id = {
        let store = VaultStore::open(&path).await.unwrap();
        assert!(!store.exists().await.unwrap());
        assert!(matches!(
            store.unlock(LOCAL_PASSWORD).await,
            Err(Error::NotInitialized)
        ));
        assert!(matches!(
            store.create("").await,
            Err(Error::EmptyLocalPassword)
        ));
        let vault = store.create(LOCAL_PASSWORD).await.unwrap();
        assert!(store.exists().await.unwrap());
        assert!(vault.list().await.unwrap().is_empty());
        assert!(matches!(
            vault.add(&fields("")).await,
            Err(Error::InvalidEntry)
        ));
        vault.add(&fields(PASSWORD)).await.unwrap()
    };

    let store = VaultStore::open(&path).await.unwrap();
    assert!(matches!(
        store.unlock("wrong password").await,
        Err(Error::UnlockFailed)
    ));
    assert!(matches!(
        store.create(LOCAL_PASSWORD).await,
        Err(Error::AlreadyExists)
    ));
    let vault = store.unlock(LOCAL_PASSWORD).await.unwrap();
    let entries = vault.list().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, id);
    assert_eq!(entries[0].title, TITLE);
    assert_eq!(entries[0].username, USERNAME);
    assert_eq!(vault.get(&id).await.unwrap().password, PASSWORD);
    vault
        .update(&id, &fields("  replacement password  "))
        .await
        .unwrap();
    assert_eq!(
        vault.get(&id).await.unwrap().password,
        "  replacement password  "
    );

    for file in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        for plaintext in [
            LOCAL_PASSWORD,
            TITLE,
            USERNAME,
            PASSWORD,
            "replacement password",
        ] {
            assert!(
                !bytes
                    .windows(plaintext.len())
                    .any(|bytes| bytes == plaintext.as_bytes())
            );
        }
    }

    vault.delete(&id).await.unwrap();
    assert!(vault.list().await.unwrap().is_empty());
    assert!(matches!(vault.get(&id).await, Err(Error::EntryMissing)));
    assert!(matches!(
        vault.update(&id, &fields(PASSWORD)).await,
        Err(Error::EntryMissing)
    ));
}

#[tokio::test]
async fn vault_rejects_tampered_and_moved_ciphertext() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.sqlite");
    let store = VaultStore::open(&path).await.unwrap();
    let vault = store.create(LOCAL_PASSWORD).await.unwrap();
    let first = vault.add(&fields(PASSWORD)).await.unwrap();
    let second = vault.add(&fields(PASSWORD)).await.unwrap();
    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap(),
    );

    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE entries SET envelope = (SELECT envelope FROM entries WHERE id = ?) WHERE id = ?",
        [first.as_str().into(), second.as_str().into()],
    ))
    .await
    .unwrap();
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE entries SET envelope = zeroblob(length(envelope)) WHERE id = ?",
        [first.as_str().into()],
    ))
    .await
    .unwrap();

    assert!(matches!(vault.get(&first).await, Err(Error::Crypto)));
    assert!(matches!(vault.get(&second).await, Err(Error::Crypto)));
}
