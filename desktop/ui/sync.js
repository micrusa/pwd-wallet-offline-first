import { byId, clearError, failureMessage, invoke, showToast, task } from "./ui.js";
import { refreshDevices } from "./devices.js";

const syncPill = byId("sync-pill");
const syncNowBtn = byId("sync-now");
const syncDetail = byId("sync-detail");

let syncTimer;
let generation = 0;
let syncing = false;
let syncAgain = false;
let syncConfigured = false;
let retryDelay = 2000;
let refreshEntries;

export function setSyncRefresh(refresh) {
  refreshEntries = refresh;
}

export function stopSync() {
  generation++;
  clearTimeout(syncTimer);
  syncing = false;
  syncAgain = false;
  syncConfigured = false;
  byId("enable-sync").reset();
  byId("server-url").value = "";
  syncPill.hidden = true;
  syncNowBtn.hidden = true;
  syncDetail.textContent = "";
}

export async function startSync() {
  retryDelay = 2000;
  showSyncState(await invoke("sync_state"));
  scheduleSync();
}

function setPill(text, tone = "", tooltip = "") {
  syncPill.textContent = text;
  syncPill.className = tone ? `pill ${tone}` : "pill";
  syncPill.title = tooltip;
  syncPill.hidden = false;
}

function showSyncState(state, completed = false) {
  syncConfigured = Boolean(state.url);
  syncNowBtn.hidden = !syncConfigured;
  byId("enable-sync").hidden = syncConfigured;
  byId("sync-account").hidden = !syncConfigured;
  byId("server-url").value = state.url ?? "";

  if (!syncConfigured) {
    setPill("Local only");
    syncDetail.textContent = "";
  } else if (state.pending > 0) {
    setPill(`${state.pending} pending`, "warn");
    syncDetail.textContent = `${state.pending} local update(s) waiting to sync.`;
  } else {
    setPill(completed ? "Synced" : "Sync ready", completed ? "ok" : "");
    syncDetail.textContent = completed ? "All entries are up to date." : "Ready to sync.";
  }
}

export function scheduleSync(delay = 0) {
  if (!syncConfigured) return;
  if (syncing) {
    if (delay === 0) syncAgain = true;
    return;
  }
  clearTimeout(syncTimer);
  syncTimer = setTimeout(runSync, delay);
}

async function runSync() {
  if (!syncConfigured || syncing) return;
  const session = generation;
  syncing = true;
  let delay = 5000;
  try {
    const state = await invoke("sync_now");
    if (session !== generation) return;
    clearError();
    showSyncState(state, true);
    retryDelay = 2000;
    if (state.pending > 0) delay = 0;
    await refreshEntries(() => session === generation);
  } catch (failure) {
    if (session !== generation) return;
    const message = failureMessage(failure);

    if (message.includes("waiting for owner approval")) {
      clearError();
      setPill("Awaiting approval", "warn", message);

      const deviceId = await invoke("current_device_id");

      if (session !== generation) return;

      syncDetail.textContent =
        "Ask an owner to approve this device. Device ID: " +
        deviceId;

      delay = 5000;
      return;
    }

    const offline = message.toLowerCase().includes("unable to reach");
    setPill(offline ? "Offline" : "Sync error", "warn", message);
    syncDetail.textContent = `${message} Retrying…`;
    if (!offline) {
      const errorEl = byId("error");
      errorEl.textContent = message;
      errorEl.hidden = false;
    }
    delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, 30000);
  } finally {
    if (session === generation) {
      syncing = false;
      const again = syncAgain;
      syncAgain = false;
      scheduleSync(again ? 0 : delay);
    }
  }
}

byId("enable-sync").addEventListener("submit", task(async () => {
  await invoke("enable_sync", { url: byId("enable-url").value });
  showSyncState(await invoke("sync_state"));
  showToast("Sync enabled.");
  scheduleSync();
  void refreshDevices();
}));

syncNowBtn.addEventListener("click", () => scheduleSync());
window.addEventListener("online", () => scheduleSync());
