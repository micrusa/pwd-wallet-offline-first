#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod commands;
mod local;
mod state;

use tauri::Manager;
use tokio::sync::Mutex;

use local::LocalWallet;
use state::Wallet;

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            let directory = app.path().app_data_dir()?;
            let local = LocalWallet::new(directory)?;
            app.manage(Wallet {
                local: Mutex::new(local),
                vault: Mutex::new(None),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::vault::vault_exists,
            commands::vault::open_vault,
            commands::vault::lock_vault,
            commands::vault::delete_local_vault,
            commands::recovery::recovery_shares,
            commands::recovery::recover_vault,
            commands::entries::list_entries,
            commands::entries::get_entry,
            commands::entries::save_entry,
            commands::entries::delete_entry,
            commands::entries::conflict_versions,
            commands::entries::resolve_conflict,
            commands::sync::enable_sync,
            commands::sync::sync_state,
            commands::sync::sync_now,
            commands::devices::current_device_id,
            commands::devices::list_devices,
            commands::devices::rename_device,
            commands::devices::remove_device,
            commands::devices::approve_device,
            commands::devices::revoke_device,
            commands::devices::promote_device,
            commands::devices::demote_device,
        ])
        .run(tauri::generate_context!())
        .expect("could not start Password Wallet");
}
