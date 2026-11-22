# Offline-First Password Wallet

An offline-first, end-to-end encrypted desktop password wallet built with Rust, Tauri, Axum, and SQLite (SeaORM).

## Goals

- **Offline-first**: Entries are stored locally in an encrypted SQLite database and work without network access.
- **Automatic sync**: Changes replicate automatically when the sync server is reachable.
- **End-to-end encryption**: The server only sees encrypted blobs, never cleartext entries or local passwords.
- **Key recovery**: Configurable M-of-N Shamir Secret Sharing (default 2-of-3) lets you restore your vault on a new device or reset a forgotten local password.

## Architecture

- **Cryptography**:
  - A random 256-bit **master key** is generated per vault.
  - On each device, a **local password** derives a wrapping key via **Argon2id** to protect the master key in the local SQLite keyvault.
  - From the master key, **HKDF-SHA256** derives:
    - an **AES-256-GCM** key for entry encryption (with vault/entry AAD), and
    - an **Ed25519** keypair for challenge-response server authentication.
  - **Shamir Secret Sharing** (configurable M-of-N, base64url-encoded) splits the master key into recovery shares so a vault can be restored from the server without needing any device's local password.
- **Replication**:
  - The server hosts a **single vault**, stores an encrypted copy of all entries, and maintains a **per-client queue** of pending updates until acknowledged (`POST /v1/sync`, `POST /v1/ack`).
  - Conflicts are resolved automatically with **Last-Write-Wins** (last modification prevails).
- **Layout**:
  - `vault-core/` — encryption, local SQLite storage, Shamir recovery, and sync client.
  - `server/` — single-vault Axum HTTP sync server with per-client queues.
  - `desktop/` — Tauri desktop app and minimalistic UI.

## Deployment

Start the sync server with Docker Compose:

```sh
docker compose up -d
```

The server listens on `http://127.0.0.1:3000` (override with `PWDWALLET_PORT`) and persists its SQLite database in the `vault-data` Docker volume. For remote access, place it behind an HTTPS reverse proxy.

Run the desktop client locally (requires Rust and [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/)):

```sh
cargo run --locked -p pwdwallet-desktop
```

## Usage

1. **Create a vault**: Launch the app and set a local password for this device.
2. **Add entries**: Click **+ New entry** to store titles, usernames, and passwords (with built-in generator and copy).
3. **Enable sync**: Open **Settings → Sync server**, enter the server URL (e.g. `http://127.0.0.1:3000`), and click **Enable sync**.
4. **Generate recovery shares**: Open **Settings → Recovery shares**, generate your 3 Shamir shares, and store them separately.
5. **Restore on another device**: On a fresh client, select **Restore from server**, enter the server URL, any 2 shares, and a new local password for that device. (To test a second local client on Linux: `XDG_DATA_HOME="$(mktemp -d)" cargo run --locked -p pwdwallet-desktop`.)

## Tests

```sh
cargo test --locked
```
