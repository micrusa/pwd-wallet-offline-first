# Offline-First Password Wallet

An offline-first, end-to-end encrypted desktop and mobile password wallet
built with Rust, Tauri 2, Axum, and SQLite (SeaORM).

The project explores secure replication, offline availability,
device authentication, causal consistency, and conflict resolution
in a distributed system.

## Goals and Features

- **Offline-first**: Password entries are stored locally and remain
  accessible without network connectivity.
- **Automatic synchronization**: Local changes are replicated when
  the synchronization server becomes reachable.
- **End-to-end encryption**: Password entry contents are encrypted
  on the client before transmission.
- **Key recovery**: Configurable M-of-N Shamir Secret Sharing
  (default 2-of-3) supports vault recovery.
- **Individual device authentication**: Each device has its own
  persistent Ed25519 signing key.
- **Owner approval**: New devices require approval before they can
  synchronize vault entries.
- **Multiple owners**: Approved devices can be promoted to owners.
- **Device removal and revocation**: Devices can be temporarily
  removed or permanently revoked.
- **Causal synchronization**: Version vectors track the causal
  history of password entries.
- **Conflict detection**: Concurrent modifications are detected
  without relying exclusively on physical timestamps.
- **Manual conflict resolution**: Conflicting versions are preserved
  and presented to the user for resolution.

## System Architecture

The system follows a client-server replication architecture.
Each device maintains its own local vault and can operate independently
of the synchronization server.

The server coordinates synchronization, authenticates devices,
manages access permissions, and stores encrypted entry versions
and pending synchronization queues.

```mermaid
flowchart TB
    subgraph A["Device A - Owner"]
        UIA["Tauri Desktop UI"]
        COREA["Rust Vault Core"]
        DBA[("Local SQLite")]
        UIA <--> COREA
        COREA <--> DBA
    end

    subgraph B["Device B - Member"]
        UIB["Tauri Desktop UI"]
        COREB["Rust Vault Core"]
        DBB[("Local SQLite")]
        UIB <--> COREB
        COREB <--> DBB
    end

    subgraph SERVER["Synchronization Server"]
        API["Axum HTTP API"]
        AUTH["Device Authentication"]
        ACCESS["Owner and Access Management"]
        SYNC["Causal Replication"]
        DB[("Server SQLite")]

        API --> AUTH
        AUTH --> ACCESS
        AUTH --> SYNC
        ACCESS <--> DB
        SYNC <--> DB
    end

    COREA <-->|Signed requests and encrypted entries| API
    COREB <-->|Signed requests and encrypted entries| API
```

### Client Responsibilities

Each client is responsible for:

- Encrypting and decrypting password entries.
- Protecting the master key with a local password.
- Maintaining a persistent device identity.
- Storing local entries and pending outgoing updates.
- Generating and comparing version vectors.
- Detecting and preserving conflicting versions.
- Presenting conflicts to the user.
- Generating and reconstructing recovery shares.

### Server Responsibilities

The synchronization server is responsible for:

- Authenticating signed device requests.
- Managing registered devices and their permissions.
- Enforcing owner approval and revocation.
- Maintaining an encrypted replica of vault entries.
- Comparing version vectors and preserving concurrent versions.
- Maintaining per-device synchronization queues.
- Processing acknowledgements after successful synchronization.

The server does not need access to plaintext password entries
or the vault master key.

## Cryptography

### Master Key and Local Password

A random 256-bit master key is generated for each vault.

On each device, a local password derives a wrapping key using
Argon2id. This wrapping key protects the master key stored in
the local SQLite database.

Different devices may use different local passwords while
sharing the same vault master key.

### Entry Encryption

HKDF-SHA256 derives an entry encryption key from the master key.

Password entries are encrypted using AES-256-GCM.
Additional authenticated data binds encrypted entries to their
vault and entry identifiers.

### Account and Device Authentication

The vault uses an account-level Ed25519 signing key derived
from the master key for account-level registration operations.

Each device additionally generates its own independent
Ed25519 signing key.

The device signing key is stored locally in encrypted form.

Synchronization requests use device-specific signatures and
server-issued challenges. Challenges are single-use to
protect against request replay.

Possession of the vault recovery shares alone does not
automatically grant synchronization access.

### Recovery

Shamir Secret Sharing splits the master key into a configurable
number of recovery shares.

For example, a 2-of-3 configuration creates three shares,
of which any two are sufficient to reconstruct the master key.

Recovery shares should be stored separately and securely.

A recovered device must receive owner approval before it can
synchronize with the server.

## Device Management

### Device Roles

| Role | Permissions |
| --- | --- |
| Owner | Synchronize entries and manage other devices |
| Member | Synchronize entries after approval |

The first device registered with a new vault becomes its owner.

Owners can approve new devices, promote members, demote other
owners, remove devices, and permanently revoke device access.

The last remaining owner cannot be demoted.

### Device States

| State | Description |
| --- | --- |
| Pending | Registered but awaiting owner approval |
| Approved | Authorized to synchronize |
| Removed | Access disabled; may request approval again |
| Revoked | Existing device identity permanently blocked |
| Legacy | Older device identity without current authentication support |

Removing or revoking a device prevents further authorized
synchronization. It does not remotely erase data already
stored on that device.

## Replication and Synchronization

The server hosts a single vault and maintains an encrypted
replica of its entries.

Each approved device has a synchronization queue containing
pending entry updates.

When a device reconnects:

1. It authenticates using its device signing key.
2. It submits pending local updates.
3. The server compares incoming version vectors with stored versions.
4. Concurrent versions are preserved.
5. Pending updates are returned to the device.
6. The client commits the received updates locally.
7. The client acknowledges successfully received versions.
8. Acknowledged queue items are removed when all required
   current versions have been acknowledged.

If synchronization fails, pending updates can be retried.

## Conflict Detection and Resolution

### Version Vectors

Each entry version contains a version vector that maps
device identifiers to logical counters.

For example:

| Version | Device A | Device B |
| --- | ---: | ---: |
| Original | 1 | 0 |
| Updated on A | 2 | 0 |
| Updated on B | 1 | 1 |
| Resolved on A | 3 | 1 |

The versions created on A and B are concurrent because
neither version vector dominates the other.

Version vectors distinguish between:

- Equal versions.
- Causally older versions.
- Causally newer versions.
- Concurrent versions.

Causally obsolete versions can be replaced.
Concurrent versions are preserved instead of silently
discarding one of the modifications.

### Manual Conflict Resolution

When an entry contains concurrent versions, the desktop
application displays a conflict indicator.

The user can inspect the conflicting versions and select
the version that should be retained.

The client merges the version vectors and increments its
own logical counter to create a new version that causally
supersedes the conflicting versions.

The resolved version is then synchronized to other devices.

### Offline Conflict Scenario

```mermaid
sequenceDiagram
    participant A as Device A
    participant S as Sync Server
    participant B as Device B

    Note over A,B: Both devices have the same entry

    Note over A,B: Server unavailable

    A->>A: Edit entry locally
    B->>B: Edit same entry locally

    Note over A,B: Server becomes reachable

    A->>S: Send encrypted version A
    B->>S: Send encrypted version B

    S->>S: Compare version vectors
    S->>S: Detect concurrent versions
    S->>S: Preserve both versions

    S-->>B: Return conflicting versions
    B->>S: Acknowledge received versions

    A->>S: Synchronize again
    S-->>A: Return conflicting versions
    A->>S: Acknowledge received versions

    A->>A: User selects preferred version
    A->>A: Merge vectors and increment counter

    A->>S: Send resolved encrypted version
    S->>S: Replace causally obsolete versions

    B->>S: Synchronize
    S-->>B: Return resolved version
    B->>S: Acknowledge resolved version

    Note over A,B: Both devices converge
```

## Repository Structure

| Directory | Responsibility |
| --- | --- |
| `vault-core/` | Cryptography, local storage, recovery, synchronization, and conflict management |
| `server/` | Axum HTTP server, device authentication, access management, and replication |
| `desktop/` | Tauri 2 desktop and mobile (Android) application and user interface |

## Technology Stack

| Technology | Purpose |
| --- | --- |
| Rust | Core implementation and server |
| Tauri 2 | Desktop and mobile application framework |
| HTML, CSS, JavaScript | User interface |
| Axum 0.8 | HTTP API |
| SeaORM 1.1 | Database access |
| SQLite | Persistent local and server storage |
| Tokio | Asynchronous execution |
| Reqwest | HTTP client |
| AES-256-GCM | Authenticated encryption |
| Argon2id | Password-based key derivation |
| HKDF-SHA256 | Cryptographic key derivation |
| Ed25519 | Digital signatures |
| Shamir Secret Sharing | Master key recovery |

## Installation

### Prerequisites

- Git
- A recent stable Rust toolchain with Rust 2024 edition support
- Cargo
- Platform-specific Tauri 2 dependencies

See the official Tauri prerequisites:

https://v2.tauri.app/start/prerequisites/

On macOS, install the Xcode Command Line Tools if necessary:

```sh
xcode-select --install
```

Install Rust if it is not already available:

https://rustup.rs/

Verify the installation:

```sh
rustc --version
cargo --version
```

### Clone the Repository

```sh
git clone https://github.com/micrusa/pwd-wallet-offline-first.git
cd pwd-wallet-offline-first
```

Before the device-security changes are merged into main,
switch to the implementation branch:

```sh
git switch feature/device-security
```

### Option 1: Run Without Docker

Start the synchronization server:

```sh
cargo run --locked -p pwdwallet-server
```

The default server address is:

```text
http://127.0.0.1:3000
```

The server uses a local SQLite database.

To configure a different database path or listening address:

```sh
PWDWALLET_DB=server-test.sqlite \
PWDWALLET_BIND=127.0.0.1:3005 \
cargo run --locked -p pwdwallet-server
```

Open a second terminal and start the desktop application:

```sh
cargo run --locked -p pwdwallet-desktop
```

Docker is not required for local development.

### Option 2: Run the Server With Docker (with Optional Tailscale Funnel HTTPS)

The provided Docker Compose configuration runs `pwdwallet-server` alongside
a `tailscale` Funnel sidecar that exposes a permanent public `https://` URL
(with an automatic Let's Encrypt certificate) for mobile and remote devices.

1. In the Tailscale admin console:
   - Enable **MagicDNS** and **HTTPS Certificates** under **DNS**.
   - Generate an auth key under **Settings → Keys** (non-ephemeral).
2. Create a `.env` file from the template and set `TS_AUTHKEY`:

```sh
cp .env.example .env
# Edit .env and set TS_AUTHKEY=tskey-auth-...
```

3. Start the stack:

```sh
docker compose up -d
```

4. Check the assigned permanent HTTPS URL:

```sh
docker compose exec tailscale tailscale funnel status
```

If Funnel is not yet enabled on your tailnet, `tailscale funnel` will print
a one-click URL to enable it. Once active, the server is reachable at:

```text
https://<TS_HOSTNAME>.<your-tailnet>.ts.net
```

The server is also exposed locally on `http://127.0.0.1:3000` (configurable
via `PWDWALLET_PORT`). Server data is persisted in the `vault-data` Docker
volume and Tailscale state in `tailscale-state`.

To run **only** the local server container without Tailscale:

```sh
docker compose up -d server
```

Start the desktop application locally:

```sh
cargo run --locked -p pwdwallet-desktop
```

### Connecting Physical Devices

`vault-core` enforces `https://` for all non-loopback server URLs
(plain `http://` is only permitted for `localhost`, `127.0.0.1`, and `::1`).

- **Recommended (mobile / remote devices):** Use the Tailscale Funnel
  sidecar in Option 2 (or any HTTPS reverse proxy with a publicly trusted
  certificate) and enter `https://<TS_HOSTNAME>.<your-tailnet>.ts.net`
  as the server URL.
- **Local development without HTTPS:** Forward the local server port over
  USB (`adb reverse tcp:3000 tcp:3000`) or SSH (`ssh -N -R 127.0.0.1:3001:127.0.0.1:3000 <device>`)
  and connect to `http://127.0.0.1:<port>`.

### Building and Running on Android

The `desktop/` crate is configured as a Tauri 2 desktop and Android app
(`desktop/gen/android/`).

#### Android Prerequisites

- Android SDK and NDK (e.g. NDK 27/28)
- JDK 21 (`JAVA_HOME`)
- Rust Android targets:

```sh
rustup target add aarch64-linux-android armv7-linux-androideabi i686-linux-android x86_64-linux-android
```

- Tauri 2 CLI (`cargo install tauri-cli --version "^2"` or Node.js/`npx`)

#### Build the APK

Set `ANDROID_HOME`, `NDK_HOME`, and `JAVA_HOME` for your environment and build
an `aarch64` (arm64-v8a) debug APK:

```sh
cd desktop
JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64 \
ANDROID_HOME="$HOME/Android/Sdk" \
NDK_HOME="$HOME/Android/Sdk/ndk/<ndk-version>" \
npx -y @tauri-apps/cli@^2 android build --debug --apk --target aarch64
```

The APK is output to:

```text
desktop/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

#### Install and Launch via ADB

```sh
adb install -r desktop/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
adb shell am start -n ch.unibas.pwdwallet/.MainActivity
```

## Usage

### Create a Vault

1. Launch the desktop application.
2. Create a new vault.
3. Choose a local password.
4. Add password entries using the entry editor.

### Enable Synchronization

1. Start the synchronization server.
2. Open the synchronization settings.
3. Enter the server URL.
4. Enable synchronization.

The first registered device becomes the vault owner.

### Add Another Device

1. Generate recovery shares on the existing device.
2. Launch the application on a fresh device.
3. Select the server recovery option.
4. Enter the server URL and the required recovery shares.
5. Choose a local password for the new device.
6. Open device management on an approved owner device.
7. Approve the newly registered device.
8. Wait for synchronization to complete.

### Manage Devices

An owner can use the device management interface to:

- View registered devices.
- Rename devices.
- Approve pending devices.
- Promote members to owners.
- Demote owners to members.
- Remove devices.
- Permanently revoke device identities.

### Resolve a Conflict

1. Open an entry marked as conflicting.
2. Inspect the available versions.
3. Select the preferred version.
4. Confirm the resolution.
5. Allow synchronization to propagate the resolved version.

## Testing

Run the default workspace tests:

```sh
cargo test --locked
```

Run all workspace tests, including the desktop package:

```sh
cargo test --locked --workspace
```

Check all workspace targets:

```sh
cargo check --locked --workspace --all-targets
```

### Automated Test Results

At the device-security and conflict-management implementation
milestone, all 106 automated tests passed.

| Test category | Passed |
| --- | ---: |
| Server unit tests | 62 |
| Server integration tests | 12 |
| Vault-core unit tests | 26 |
| Device identity tests | 3 |
| Local vault tests | 2 |
| Recovery tests | 1 |
| Total | 106 |

The tests cover areas including:

- Device registration and authentication.
- Challenge replay protection.
- Owner approval and role management.
- Device removal and revocation.
- Synchronization queues and acknowledgements.
- Recovery and persistent device identities.
- Encryption and ciphertext tampering.
- Version vector comparison and validation.
- Concurrent offline modifications.
- Manual conflict resolution.
- Synchronization retries.

### Manual GUI Testing

Conflict management was tested using two isolated desktop
instances connected to the same local server.

The following eight checks passed:

1. Conflict indicator appears on device A.
2. Conflict indicator appears on device B.
3. Conflict resolution dialog opens.
4. Both conflicting versions are available.
5. Password visibility toggle works.
6. The preferred version can be selected.
7. Both devices converge to the selected version.
8. Conflict indicators disappear after resolution.

## Distributed Systems Concepts

The project demonstrates several distributed systems concepts:

| Concept | Implementation |
| --- | --- |
| Replication | Local vaults and encrypted server replica |
| Offline availability | Independent local reads and writes |
| Network partition tolerance | Local operation during server unavailability |
| Eventual consistency | Synchronization after reconnection and conflict resolution |
| Causal ordering | Version vectors |
| Conflict detection | Comparison of concurrent version vectors |
| Conflict resolution | User-selected version and merged causal history |
| Reliable delivery | Pending queues, acknowledgements, and retries |
| Access control | Individual device identities and owner authorization |

The synchronization server is a central coordination point.
The architecture is not a fully decentralized peer-to-peer system.

## Known Limitations

This project is an academic prototype and has not undergone
an independent security audit.

Current limitations include:

- The synchronization server supports a single vault.
- Remote synchronization depends on server availability.
- The server is a central coordination point and a potential
  single point of failure.
- Concurrent modifications may require manual resolution.
- Revocation cannot erase previously downloaded data.
- Master key rotation and recovery share renewal are not implemented.
- If all approved owners are lost, recovery shares alone cannot
  authorize a new synchronization device.
- Full compatibility with existing legacy vaults is not guaranteed.
  Fresh databases are recommended for testing this implementation.
- The server can observe synchronization metadata, including
  device identifiers and version vectors.
- The current implementation assumes authorized devices follow
  the synchronization protocol.
- Mobile support currently only includes Android. Requires Tailscale funnel setup.
- Some unused legacy functions remain and produce compiler warnings.

Do not use this prototype to store sensitive production credentials
without further security review.

