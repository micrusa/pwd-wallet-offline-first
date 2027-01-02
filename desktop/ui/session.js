import { refreshDevices, resetDevices } from "./devices.js";
import { byId, clearError, invoke, task } from "./ui.js";
import { confirmDiscardChanges, resetEntries, showEntries } from "./entries.js";
import { startSync, stopSync } from "./sync.js";
import { createShareCollector, resetRecovery } from "./recovery.js";

const setupView = byId("setup-view");
const unlockView = byId("unlock-view");
const recoverView = byId("recover-view");
const settingsView = byId("settings-view");

const createForm = byId("create-form");
const restoreForm = byId("restore-form");
const unlockForm = byId("unlock-form");
const recoverForm = byId("recover-form");

const tabCreate = byId("tab-create");
const tabRestore = byId("tab-restore");

const settingsSections = {
  server: {
    tab: byId("settings-tab-server"),
    panel: byId("settings-panel-server"),
  },
  devices: {
    tab: byId("settings-tab-devices"),
    panel: byId("settings-panel-devices"),
  },
  recovery: {
    tab: byId("settings-tab-recovery"),
    panel: byId("settings-panel-recovery"),
  },
};

function setSettingsTab(activeSection) {
  for (const [section, { tab, panel }] of Object.entries(settingsSections)) {
    const active = section === activeSection;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", String(active));
    panel.hidden = !active;
  }
  clearError();
  if (activeSection === "devices") {
    void refreshDevices();
  }
}

const lockBtn = byId("lock");
const settingsBtn = byId("open-settings");

const restoreShares = createShareCollector(byId("restore-shares"), byId("restore-share-hint"));
const recoverShares = createShareCollector(byId("recover-shares"), byId("recover-share-hint"));

function hideAuthViews() {
  setupView.hidden = true;
  unlockView.hidden = true;
  recoverView.hidden = true;
}

function setSetupTab(mode) {
  const isCreate = mode === "create";
  tabCreate.classList.toggle("active", isCreate);
  tabCreate.setAttribute("aria-selected", String(isCreate));
  tabRestore.classList.toggle("active", !isCreate);
  tabRestore.setAttribute("aria-selected", String(!isCreate));
  createForm.hidden = !isCreate;
  restoreForm.hidden = isCreate;
  clearError();
  byId(isCreate ? "create-password" : "restore-url").focus();
}

function showAuth(exists) {
  stopSync();
  resetEntries();
  resetRecovery();
  resetDevices();
  settingsView.hidden = true;
  lockBtn.hidden = true;
  settingsBtn.hidden = true;
  createForm.reset();
  restoreForm.reset();
  restoreShares.reset();
  unlockForm.reset();
  recoverForm.reset();
  recoverShares.reset();
  hideAuthViews();

  if (exists) {
    unlockView.hidden = false;
    byId("unlock-password").focus();
  } else {
    setupView.hidden = false;
    setSetupTab("create");
  }
}

async function enterVault() {
  hideAuthViews();
  settingsView.hidden = true;
  resetRecovery();
  lockBtn.hidden = false;
  settingsBtn.hidden = false;
  await startSync();
  await showEntries();
}

tabCreate.addEventListener("click", () => setSetupTab("create"));
tabRestore.addEventListener("click", () => setSetupTab("restore"));

createForm.addEventListener("submit", task(async () => {
  const pw = byId("create-password");
  const confirm = byId("create-confirm");
  if (pw.value !== confirm.value) {
    confirm.focus();
    throw new Error("Passwords do not match.");
  }
  const password = pw.value;
  createForm.reset();
  await invoke("open_vault", { password, create: true });
  await enterVault();
}));

restoreForm.addEventListener("submit", task(async () => {
  const pw = byId("restore-password");
  const confirm = byId("restore-confirm");
  if (pw.value !== confirm.value) {
    confirm.focus();
    throw new Error("Passwords do not match.");
  }
  const url = byId("restore-url").value.trim();
  const shares = restoreShares.values();
  const password = pw.value;
  await invoke("recover_vault", { shares, password, url });
  restoreForm.reset();
  restoreShares.reset();
  await enterVault();
}));

unlockForm.addEventListener("submit", task(async () => {
  const pw = byId("unlock-password");
  const password = pw.value;
  pw.value = "";
  try {
    await invoke("open_vault", { password, create: false });
  } catch (failure) {
    pw.focus();
    throw failure;
  }
  await enterVault();
}));

byId("show-recover").addEventListener("click", task(() => {
  hideAuthViews();
  recoverForm.reset();
  recoverShares.reset();
  recoverView.hidden = false;
  recoverShares.focusFirst();
}));

byId("cancel-recover").addEventListener("click", task(() => showAuth(true)));

recoverForm.addEventListener("submit", task(async () => {
  const pw = byId("recover-password");
  const confirm = byId("recover-confirm");
  if (pw.value !== confirm.value) {
    confirm.focus();
    throw new Error("Passwords do not match.");
  }
  const shares = recoverShares.values();
  const password = pw.value;
  recoverForm.reset();
  recoverShares.reset();
  await invoke("recover_vault", { shares, password, url: null });
  await enterVault();
}));

byId("delete-local").addEventListener("click", task(async () => {
  if (!window.confirm("Reset this device's local vault? Any unsynced changes will be lost.")) return;
  await invoke("delete_local_vault");
  showAuth(false);
}));

for (const [section, { tab }] of Object.entries(settingsSections)) {
  tab.addEventListener("click", () => setSettingsTab(section));
}

settingsBtn.addEventListener("click", task(() => {
  if (!confirmDiscardChanges()) return;
  byId("vault-view").hidden = true;
  byId("editor-view").hidden = true;
  settingsView.hidden = false;
  setSettingsTab("server");
}));

byId("close-settings").addEventListener("click", task(async () => {
  resetRecovery();
  resetDevices();
  settingsView.hidden = true;
  await showEntries();
}));

lockBtn.addEventListener("click", task(async () => {
  await invoke("lock_vault");
  showAuth(true);
}));

export const initializeSession = task(async () => {
  const exists = await invoke("vault_exists");
  showAuth(exists);
});
