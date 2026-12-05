use axum::http::StatusCode;
use ed25519_dalek::{Signer, SigningKey};
use tempfile::tempdir;
use vault_core::protocol::{
    Challenge, DeviceRegistrationRequest, SyncRequest, device_registration_message, sync_message,
};

use super::support::Server;

#[tokio::test]
async fn signed_requests_are_required_and_challenges_are_single_use() {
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
    let public_key = signer.verifying_key().to_bytes();
    let vault_id = "49535d04-c9f5-4e30-afe5-ebd5a87b4b5c";
    let client_id = "11111111-1111-4111-8111-111111111111";

    let account_signer = SigningKey::from_bytes(&[9; 32]);
    let account_public_key = account_signer.verifying_key().to_bytes();

    let registration_challenge: Challenge = client
        .post(format!("{}/v1/challenge", server.url()))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let nonce = registration_challenge.nonce;
    let allow_create = true;

    let message = device_registration_message(
        vault_id,
        client_id,
        &account_public_key,
        &public_key,
        &nonce,
        allow_create,
    )
    .unwrap();

    let mut registration = DeviceRegistrationRequest {
        vault_id: vault_id.into(),
        client_id: client_id.into(),
        account_public_key,
        device_public_key: public_key,
        nonce,
        allow_create,
        account_signature: account_signer.sign(&message).to_vec(),
        device_signature: vec![0; 64],
    };

    let register_url = format!("{}/v1/vault", server.url());
    assert_eq!(
        client
            .post(&register_url)
            .json(&registration)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    registration.device_signature = signer.sign(&message).to_vec();

    assert_eq!(
        client
            .post(&register_url)
            .json(&registration)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    let challenge: Challenge = client
        .post(format!("{}/v1/challenge", server.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut request = SyncRequest {
        vault_id: vault_id.into(),
        client_id: client_id.into(),
        nonce: challenge.nonce,
        updates: vec![],
        signature: vec![0; 64],
    };
    let sync_url = format!("{}/v1/sync", server.url());
    assert_eq!(
        client
            .post(&sync_url)
            .json(&request)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    request.signature = signer
        .sign(&sync_message(vault_id, client_id, &challenge.nonce, &[]).unwrap())
        .to_vec();
    assert_eq!(
        client
            .post(&sync_url)
            .json(&request)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    // Replaying the same signed challenge must fail.
    assert_eq!(
        client
            .post(&sync_url)
            .json(&request)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    server.stop().await;
}
