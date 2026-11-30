use axum::http::StatusCode;
use ed25519_dalek::{Signer, SigningKey};
use sea_orm::{ConnectionTrait, Database, DbBackend, Statement};
use tempfile::tempdir;
use vault_core::protocol::{
    Challenge, Ciphertext, DeviceListReply, DeviceListRequest, DeviceRemoveRequest,
    DeviceRenameRequest, EntryUpdate, Registration, SyncRequest, device_list_message,
    device_remove_message, device_rename_message, registration_message, sync_message,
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

async fn register(client: &reqwest::Client, server: &Server, signer: &SigningKey, client_id: &str) {
    let public_key = signer.verifying_key().to_bytes();

    let registration = Registration {
        vault_id: VAULT_ID.into(),
        public_key,
        client_id: client_id.into(),
        signature: signer
            .sign(&registration_message(VAULT_ID, &public_key, client_id).unwrap())
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/vault", server.url()))
        .json(&registration)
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
    let db = Database::connect(format!("sqlite://{}", path.display()))
        .await
        .unwrap();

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

    let remove = DeviceRemoveRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        nonce,
        signature: signer
            .sign(&device_remove_message(VAULT_ID, CLIENT_A, CLIENT_B, &nonce).unwrap())
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/remove", server.url()))
        .json(&remove)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    // Only device A must remain.
    let reply = list_devices(&client, &server, &signer).await;

    assert_eq!(reply.devices.len(), 1);
    assert_eq!(reply.devices[0].client_id, CLIENT_A);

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

    assert!(reply.devices[0].last_seen.unwrap() > 1);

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

    let remove = DeviceRemoveRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_A.into(),
        nonce,
        signature: signer
            .sign(&device_remove_message(VAULT_ID, CLIENT_A, CLIENT_A, &nonce).unwrap())
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/remove", server.url()))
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

    // Create an initial entry.
    let updates = vec![EntryUpdate {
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

    let remove = DeviceRemoveRequest {
        vault_id: VAULT_ID.into(),
        client_id: CLIENT_A.into(),
        target_client_id: CLIENT_B.into(),
        nonce,
        signature: signer
            .sign(&device_remove_message(VAULT_ID, CLIENT_A, CLIENT_B, &nonce).unwrap())
            .to_vec(),
    };

    let response = client
        .post(format!("{}/v1/devices/remove", server.url()))
        .json(&remove)
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NO_CONTENT);

    let reply = list_devices(&client, &server, &signer).await;
    assert_eq!(reply.devices.len(), 1);

    // Device A creates a new entry and deletes the old entry
    // while device B is no longer registered.
    let updates = vec![
        EntryUpdate {
            id: ENTRY_ID.into(),
            updated_at: 2,
            updated_by: CLIENT_A.into(),
            value: Some(Ciphertext {
                format: 1,
                envelope: vec![43; 32],
            }),
        },
        EntryUpdate {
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

    // Device B returns with its own offline update.
    let updates = vec![EntryUpdate {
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
        signature: signer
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
