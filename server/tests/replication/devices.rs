use axum::http::StatusCode;
use ed25519_dalek::{Signer, SigningKey};
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use tempfile::tempdir;
use vault_core::protocol::{
    Challenge, Ciphertext, DeviceAccessAction, DeviceAccessRequest, DeviceApprovalRequest,
    DeviceListReply, DeviceListRequest, DeviceRegistrationRequest, DeviceRenameRequest,
    DeviceStatus, EntryUpdate, SyncRequest, device_access_message, device_approval_message,
    device_list_message, device_registration_message, device_rename_message, sync_message,
};

use super::support::Server;

const VAULT_ID: &str = "49535d04-c9f5-4e30-afe5-ebd5a87b4b5c";
const CLIENT_A: &str = "11111111-1111-4111-8111-111111111111";
const CLIENT_B: &str = "22222222-2222-4222-8222-222222222222";
const ENTRY_ID: &str = "33333333-3333-4333-8333-333333333333";

async fn challenge(client: &reqwest::Client, server: &Server) -> [u8; 32] {
    let reply: Challenge = client
        .post(format!("{}/v1/challenge", server.url()))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    reply.nonce
}

fn device_b_signer() -> SigningKey {
    SigningKey::from_bytes(&[8; 32])
}

async fn register(client: &reqwest::Client, server: &Server, signer: &SigningKey, client_id: &str) {
    let account = SigningKey::from_bytes(&[9; 32]);
    let account_public_key = account.verifying_key().to_bytes();

    let device_signer = if client_id == CLIENT_B {
        device_b_signer()
    } else {
        signer.clone()
    };

    let device_public_key = device_signer.verifying_key().to_bytes();

    let nonce = challenge(client, server).await;
    let allow_create = true;

    let message = device_registration_message(
        VAULT_ID,
        client_id,
        &account_public_key,
        &device_public_key,
        &nonce,
        allow_create,
    )
    .unwrap();

    let registration = DeviceRegistrationRequest {
        vault_id: VAULT_ID.into(),
        client_id: client_id.into(),
        account_public_key,
        device_public_key,
        nonce,
        allow_create,
        account_signature: account.sign(&message).to_vec(),
        device_signature: device_signer.sign(&message).to_vec(),
    };

    let response = client
        .post(format!("{}/v1/vault", server.url()))
        .json(&registration)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
}

async fn approve_b(client: &reqwest::Client, server: &Server, signer: &SigningKey) {
    let nonce = challenge(client, server).await;
    let target_public_key = device_b_signer().verifying_key().to_bytes();

    let message =
        device_approval_message(VAULT_ID, CLIENT_A, CLIENT_B, &target_public_key, &nonce).unwrap();

    let request = DeviceApprovalRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        target_public_key,
        nonce,
        signature: signer.sign(&message).to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/approve", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);
}

async fn list_devices(
    client: &reqwest::Client,
    server: &Server,
    signer: &SigningKey,
) -> DeviceListReply {
    let nonce = challenge(client, server).await;

    let request = DeviceListRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&device_list_message(VAULT_ID, CLIENT_A, &nonce).unwrap())
            .to_vec(),
    };

    client
        .post(format!("{}/v1/devices/list", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn devices_can_be_listed_renamed_and_removed() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("server.sqlite");

    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), None).await;

    let client = reqwest::Client::new();
    let signer = SigningKey::from_bytes(&[7; 32]);

    // Register two devices.
    register(&client, &server, &signer, CLIENT_A).await;
    register(&client, &server, &signer, CLIENT_B).await;
    approve_b(&client, &server, &signer).await;

    // Both devices must appear in the list.
    let reply = list_devices(&client, &server, &signer).await;

    assert_eq!(reply.devices.len(), 2);

    assert!(reply.devices.iter().any(|d| d.client_id == CLIENT_A));

    assert!(reply.devices.iter().any(|d| d.client_id == CLIENT_B));

    for device in &reply.devices {
        assert_eq!(device.device_name, "Unknown device");
        assert!(device.last_seen.is_some());
    }

    // Rename device B.
    let nonce = challenge(&client, &server).await;

    let rename = DeviceRenameRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        device_name: "Desktop PC".into(),
        nonce,
        signature: signer
            .sign(
                &device_rename_message(VAULT_ID, CLIENT_A, CLIENT_B, "Desktop PC", &nonce).unwrap(),
            )
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/rename", server.url()))
        .json(&rename)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let reply = list_devices(&client, &server, &signer).await;

    let device_b = reply
        .devices
        .iter()
        .find(|d| d.client_id == CLIENT_B)
        .unwrap();

    assert_eq!(device_b.device_name, "Desktop PC");

    // Registering again must preserve the device name.
    register(&client, &server, &signer, CLIENT_B).await;

    let reply = list_devices(&client, &server, &signer).await;

    assert!(
        reply
            .devices
            .iter()
            .any(|d| { d.client_id == CLIENT_B && d.device_name == "Desktop PC" })
    );

    // Create a pending update for device B.
    let updates = vec![EntryUpdate {
        version_vector: vault_core::version_vector::VersionVector(
            std::collections::BTreeMap::from([(CLIENT_A.to_string(), 1u64)]),
        ),
        id: ENTRY_ID.into(),
        updated_at: 1,
        updated_by: CLIENT_A.into(),
        value: Some(Ciphertext {
            format: 1,
            envelope: vec![42; 32],
        }),
    }];

    let nonce = challenge(&client, &server).await;

    let sync = SyncRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&sync_message(VAULT_ID, CLIENT_A, &nonce, &updates).unwrap())
            .to_vec(),
        updates,
    };

    let response = client
        .post(format!("{}/v1/sync", server.url()))
        .json(&sync)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Verify that device B has a pending queue entry.
    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap(),
    );

    let queued: i64 = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT count(*) AS c FROM client_queue
             WHERE client_id = ?",
            [CLIENT_B.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "c")
        .unwrap();

    assert_eq!(queued, 1);

    // Remove device B.
    let nonce = challenge(&client, &server).await;

    let target_public_key = device_b_signer().verifying_key().to_bytes();

    let remove = DeviceAccessRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        target_public_key,
        action: DeviceAccessAction::Remove,
        nonce,
        signature: signer
            .sign(
                &device_access_message(
                    VAULT_ID,
                    CLIENT_A,
                    CLIENT_B,
                    &target_public_key,
                    DeviceAccessAction::Remove,
                    &nonce,
                )
                .unwrap(),
            )
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/access", server.url()))
        .json(&remove)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Only device A must remain.
    let reply = list_devices(&client, &server, &signer).await;

    assert_eq!(reply.devices.len(), 2);
    assert!(
        reply
            .devices
            .iter()
            .any(|d| { d.client_id == CLIENT_B && d.status == DeviceStatus::Removed })
    );

    // Device B's pending queue must have been deleted.
    let queued: i64 = db
        .query_one(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "SELECT count(*) AS c FROM client_queue
             WHERE client_id = ?",
            [CLIENT_B.into()],
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "c")
        .unwrap();

    assert_eq!(queued, 0);

    // Removing a device must not delete vault entries.
    let entries: i64 = db
        .query_one(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT count(*) AS c FROM entries".to_string(),
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "c")
        .unwrap();

    assert_eq!(entries, 1);

    // Verify that an authenticated request updates last_seen.
    db.execute(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE clients SET last_seen = 1 WHERE client_id = ?",
        [CLIENT_A.into()],
    ))
    .await
    .unwrap();

    let reply = list_devices(&client, &server, &signer).await;

    assert!(
        reply
            .devices
            .iter()
            .find(|d| d.client_id == CLIENT_A)
            .unwrap()
            .last_seen
            .unwrap()
            > 1
    );

    db.close().await.unwrap();
    server.stop().await;
}

#[tokio::test]
async fn device_management_requires_valid_authentication() {
    let dir = tempdir().unwrap();

    let server = Server::start(
        pwdwallet_server::app(&dir.path().join("server.sqlite"))
            .await
            .unwrap(),
        None,
    )
    .await;

    let client = reqwest::Client::new();
    let signer = SigningKey::from_bytes(&[7; 32]);

    register(&client, &server, &signer, CLIENT_A).await;
    register(&client, &server, &signer, CLIENT_B).await;
    approve_b(&client, &server, &signer).await;

    // An invalid signature must be rejected.
    let nonce = challenge(&client, &server).await;

    let mut request = DeviceListRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: vec![0; 64],
    };

    let url = format!("{}/v1/devices/list", server.url());

    let response = client.post(&url).json(&request).send().await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A valid signature must succeed.
    request.signature = signer
        .sign(&device_list_message(VAULT_ID, CLIENT_A, &nonce).unwrap())
        .to_vec();

    let response = client.post(&url).json(&request).send().await.unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Reusing the same challenge must fail.
    let response = client.post(&url).json(&request).send().await.unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A modified device name must invalidate the signature.
    let nonce = challenge(&client, &server).await;

    let rename = DeviceRenameRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        device_name: "Modified name".into(),
        nonce,
        signature: signer
            .sign(
                &device_rename_message(VAULT_ID, CLIENT_A, CLIENT_B, "Original name", &nonce)
                    .unwrap(),
            )
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/rename", server.url()))
        .json(&rename)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);

    // A device must not remove itself.
    let nonce = challenge(&client, &server).await;

    let target_public_key = signer.verifying_key().to_bytes();

    let remove = DeviceAccessRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_A.into(),
        target_public_key,
        action: DeviceAccessAction::Remove,
        nonce,
        signature: signer
            .sign(
                &device_access_message(
                    VAULT_ID,
                    CLIENT_A,
                    CLIENT_A,
                    &target_public_key,
                    DeviceAccessAction::Remove,
                    &nonce,
                )
                .unwrap(),
            )
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/access", server.url()))
        .json(&remove)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // Both devices must still exist.
    let reply = list_devices(&client, &server, &signer).await;

    assert_eq!(reply.devices.len(), 2);

    server.stop().await;
}

#[tokio::test]
async fn removed_device_can_resynchronize_without_missing_updates() {
    use vault_core::protocol::SyncReply;

    let dir = tempdir().unwrap();
    let path = dir.path().join("server.sqlite");

    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), None).await;

    let client = reqwest::Client::new();
    let signer = SigningKey::from_bytes(&[7; 32]);

    const DELETED_ENTRY: &str = "44444444-4444-4444-8444-444444444444";

    const OFFLINE_ENTRY: &str = "55555555-5555-4555-8555-555555555555";

    // Register devices A and B.
    register(&client, &server, &signer, CLIENT_A).await;
    register(&client, &server, &signer, CLIENT_B).await;
    approve_b(&client, &server, &signer).await;

    // Create an initial entry.
    let updates = vec![EntryUpdate {
        version_vector: vault_core::version_vector::VersionVector(
            std::collections::BTreeMap::from([(CLIENT_A.to_string(), 1u64)]),
        ),
        id: DELETED_ENTRY.into(),
        updated_at: 1,
        updated_by: CLIENT_A.into(),
        value: Some(Ciphertext {
            format: 1,
            envelope: vec![42; 32],
        }),
    }];

    let nonce = challenge(&client, &server).await;

    let request = SyncRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&sync_message(VAULT_ID, CLIENT_A, &nonce, &updates).unwrap())
            .to_vec(),
        updates,
    };

    let response = client
        .post(format!("{}/v1/sync", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Remove device B.
    let nonce = challenge(&client, &server).await;

    let target_public_key = device_b_signer().verifying_key().to_bytes();

    let remove = DeviceAccessRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        target_public_key,
        action: DeviceAccessAction::Remove,
        nonce,
        signature: signer
            .sign(
                &device_access_message(
                    VAULT_ID,
                    CLIENT_A,
                    CLIENT_B,
                    &target_public_key,
                    DeviceAccessAction::Remove,
                    &nonce,
                )
                .unwrap(),
            )
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/access", server.url()))
        .json(&remove)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let reply = list_devices(&client, &server, &signer).await;
    assert_eq!(reply.devices.len(), 2);
    assert!(
        reply
            .devices
            .iter()
            .any(|d| { d.client_id == CLIENT_B && d.status == DeviceStatus::Removed })
    );

    // Device A creates a new entry and deletes the old entry
    // while device B is no longer registered.
    let updates = vec![
        EntryUpdate {
            version_vector: vault_core::version_vector::VersionVector(
                std::collections::BTreeMap::from([(CLIENT_A.to_string(), 1u64)]),
            ),
            id: ENTRY_ID.into(),
            updated_at: 2,
            updated_by: CLIENT_A.into(),
            value: Some(Ciphertext {
                format: 1,
                envelope: vec![43; 32],
            }),
        },
        EntryUpdate {
            version_vector: vault_core::version_vector::VersionVector(
                std::collections::BTreeMap::from([(CLIENT_A.to_string(), 2u64)]),
            ),
            id: DELETED_ENTRY.into(),
            updated_at: 3,
            updated_by: CLIENT_A.into(),
            value: None,
        },
    ];

    let nonce = challenge(&client, &server).await;

    let request = SyncRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&sync_message(VAULT_ID, CLIENT_A, &nonce, &updates).unwrap())
            .to_vec(),
        updates,
    };

    let response = client
        .post(format!("{}/v1/sync", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);

    // Device B re-registers and requires owner approval.
    register(&client, &server, &signer, CLIENT_B).await;

    let devices = list_devices(&client, &server, &signer).await;
    assert!(
        devices
            .devices
            .iter()
            .any(|d| { d.client_id == CLIENT_B && d.status == DeviceStatus::Pending })
    );

    approve_b(&client, &server, &signer).await;

    // Device B returns with its own offline update.
    let updates = vec![EntryUpdate {
        version_vector: vault_core::version_vector::VersionVector(
            std::collections::BTreeMap::from([(CLIENT_B.to_string(), 1u64)]),
        ),
        id: OFFLINE_ENTRY.into(),
        updated_at: 4,
        updated_by: CLIENT_B.into(),
        value: Some(Ciphertext {
            format: 1,
            envelope: vec![44; 32],
        }),
    }];

    let nonce = challenge(&client, &server).await;

    let request = SyncRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_B.into(),
        nonce,
        signature: device_b_signer()
            .sign(&sync_message(VAULT_ID, CLIENT_B, &nonce, &updates).unwrap())
            .to_vec(),
        updates,
    };

    let reply: SyncReply = client
        .post(format!("{}/v1/sync", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // B must receive the entry created during its absence.
    assert!(
        reply
            .updates
            .iter()
            .any(|update| { update.id == ENTRY_ID && update.value.is_some() })
    );

    // B must also receive the deletion tombstone.
    assert!(
        reply
            .updates
            .iter()
            .any(|update| { update.id == DELETED_ENTRY && update.value.is_none() })
    );

    // Device B must be registered again.
    let devices = list_devices(&client, &server, &signer).await;

    assert_eq!(devices.devices.len(), 2);

    assert!(
        devices
            .devices
            .iter()
            .any(|device| { device.client_id == CLIENT_B })
    );

    // Device A must receive B's offline update.
    let nonce = challenge(&client, &server).await;

    let request = SyncRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&sync_message(VAULT_ID, CLIENT_A, &nonce, &[]).unwrap())
            .to_vec(),
        updates: vec![],
    };

    let reply: SyncReply = client
        .post(format!("{}/v1/sync", server.url()))
        .json(&request)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    assert!(
        reply
            .updates
            .iter()
            .any(|update| { update.id == OFFLINE_ENTRY && update.value.is_some() })
    );

    server.stop().await;
}

#[tokio::test]
async fn vault_client_supports_device_management() {
    use super::support::{LOCAL_PASSWORD, SECRET, fields};
    use vault_core::{Error, VaultStore};

    let dir = tempdir().unwrap();
    let path = dir.path().join("server.sqlite");

    let server = Server::start(pwdwallet_server::app(&path).await.unwrap(), None).await;

    // Create the first local vault.
    let store_a = VaultStore::open(&dir.path().join("a.sqlite"))
        .await
        .unwrap();

    let vault_a = store_a.create(LOCAL_PASSWORD).await.unwrap();

    // Device management requires a configured sync server.
    assert!(matches!(
        vault_a.list_devices().await,
        Err(Error::SyncNotConfigured)
    ));

    // Enable synchronization.
    vault_a.enable_sync(&server.url()).await.unwrap();

    let id_a = vault_a.current_device_id().to_string();

    // Create and synchronize an encrypted entry.
    let original = vault_a.add(&fields(SECRET)).await.unwrap();

    vault_a.sync().await.unwrap();

    // Initially, only device A should exist.
    let devices = vault_a.list_devices().await.unwrap();

    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].client_id, id_a);
    assert!(devices[0].last_seen.is_some());

    // Rename the current device.
    vault_a.rename_device(&id_a, "MacBook").await.unwrap();

    let devices = vault_a.list_devices().await.unwrap();

    assert_eq!(devices[0].device_name, "MacBook");

    // Create recovery shares for the second device.
    let shares = vault_a.recovery_shares(2, 3).await.unwrap();

    let store_b = VaultStore::open(&dir.path().join("b.sqlite"))
        .await
        .unwrap();

    let vault_b = store_b
        .recover(
            &[&shares[0], &shares[1]],
            "device-b-local",
            Some(&server.url()),
        )
        .await
        .unwrap();

    let id_b = vault_b.current_device_id().to_string();

    assert_ne!(id_a, id_b);

    assert!(matches!(vault_b.sync().await, Err(Error::DevicePending)));

    vault_a.approve_device(&id_b).await.unwrap();
    vault_b.sync().await.unwrap();

    // Verify that device B can decrypt the original entry.
    assert_eq!(vault_b.get(&original).await.unwrap().password, SECRET);

    // Both devices should now be registered.
    let devices = vault_a.list_devices().await.unwrap();

    assert_eq!(devices.len(), 2);

    assert!(devices.iter().any(|d| d.client_id == id_a));
    assert!(devices.iter().any(|d| d.client_id == id_b));

    // Rename the second device.
    vault_a.rename_device(&id_b, "Desktop PC").await.unwrap();

    // The updated name must also be visible from device B.
    let devices = vault_b.list_devices().await.unwrap();

    assert!(
        devices
            .iter()
            .any(|d| { d.client_id == id_b && d.device_name == "Desktop PC" })
    );

    // Reject empty or whitespace-only device names.
    assert!(matches!(
        vault_a.rename_device(&id_b, "").await,
        Err(Error::InvalidDeviceName)
    ));

    assert!(matches!(
        vault_a.rename_device(&id_b, "   ").await,
        Err(Error::InvalidDeviceName)
    ));

    // Reject excessively long device names.
    let long_name = "x".repeat(65);

    assert!(matches!(
        vault_a.rename_device(&id_b, &long_name).await,
        Err(Error::InvalidDeviceName)
    ));

    // Reject control characters.
    assert!(matches!(
        vault_a.rename_device(&id_b, "Invalid\nName").await,
        Err(Error::InvalidDeviceName)
    ));

    // A device cannot remove itself.
    assert!(matches!(
        vault_a.remove_device(&id_a).await,
        Err(Error::CannotRemoveCurrentDevice)
    ));

    // Remove device B without deleting its identity.
    vault_a.remove_device(&id_b).await.unwrap();

    let devices = vault_a.list_devices().await.unwrap();

    assert_eq!(devices.len(), 2);

    assert!(devices.iter().any(|d| {
        d.client_id == id_b && d.status == vault_core::protocol::DeviceStatus::Removed
    }));

    assert!(vault_a.remove_device(&id_b).await.is_err());

    // Removing a device must not delete its local vault.
    assert_eq!(vault_b.get(&original).await.unwrap().password, SECRET);

    // Device A creates a new entry while B is removed.
    let new_entry = vault_a
        .add(&fields("Created while B was removed"))
        .await
        .unwrap();

    // Device A also deletes the original entry.
    vault_a.delete(&original).await.unwrap();

    vault_a.sync().await.unwrap();

    // Device B creates an offline entry.
    let offline_entry = vault_b.add(&fields("Offline entry from B")).await.unwrap();

    // Device B must request approval again.
    assert!(matches!(vault_b.sync().await, Err(Error::DevicePending)));

    vault_a.approve_device(&id_b).await.unwrap();
    vault_b.sync().await.unwrap();

    assert_eq!(
        vault_b.get(&new_entry).await.unwrap().password,
        "Created while B was removed"
    );

    // The deletion must also have been synchronized.
    assert!(matches!(
        vault_b.get(&original).await,
        Err(Error::EntryMissing)
    ));

    // Device A receives B's offline entry.
    vault_a.sync().await.unwrap();

    assert_eq!(
        vault_a.get(&offline_entry).await.unwrap().password,
        "Offline entry from B"
    );

    // Both devices must be registered again.
    let devices = vault_a.list_devices().await.unwrap();

    assert_eq!(devices.len(), 2);

    assert!(
        devices
            .iter()
            .any(|d| { d.client_id == id_a && d.device_name == "MacBook" })
    );

    assert!(
        devices
            .iter()
            .any(|d| { d.client_id == id_b && d.device_name == "Desktop PC" })
    );

    // All pending server updates must be acknowledged.
    let db = sea_orm::SqlxSqliteConnector::from_sqlx_sqlite_pool(
        sea_orm::sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(sea_orm::sqlx::sqlite::SqliteConnectOptions::new().filename(&path))
            .await
            .unwrap(),
    );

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

    server.stop().await;
}
