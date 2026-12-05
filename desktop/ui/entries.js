import { byId, invoke, isBusy, showToast, task } from "./ui.js";
import { scheduleSync } from "./sync.js";

const vaultView = byId("vault-view");
const editorView = byId("editor-view");
const editor = byId("editor");
const search = byId("search");
const title = byId("title");
const username = byId("username");
const password = byId("password");
const entriesList = byId("entries");
const emptyEl = byId("empty");
const noResultsEl = byId("no-results");

let currentId = null;
let currentVersion = null;
let initialFields = { title: "", username: "", password: "" };
let allRecords = [];
let renderedKey = "";

export function confirmDiscardChanges() {
  if (editorView.hidden) return true;
  const dirty =
    title.value.trim() !== initialFields.title ||
    username.value.trim() !== initialFields.username ||
    password.value !== initialFields.password;
  return !dirty || window.confirm("You have unsaved changes. Discard them?");
}

function setPasswordVisible(visible) {
  password.type = visible ? "text" : "password";
  const revealBtn = byId("reveal");
  revealBtn.title = visible ? "Hide password" : "Show password";
  revealBtn.setAttribute("aria-label", revealBtn.title);
  revealBtn.querySelector(".icon-eye").hidden = visible;
  revealBtn.querySelector(".icon-eye-off").hidden = !visible;
}

function clearEditor() {
  editor.reset();
  editorView.hidden = true;
  setPasswordVisible(false);
  currentId = null;
  currentVersion = null;
  initialFields = { title: "", username: "", password: "" };
}

export function resetEntries() {
  closeConflictDialog();
  allRecords = [];
  renderedKey = "";
  search.value = "";
  clearEditor();
  entriesList.replaceChildren();
  vaultView.hidden = true;
}

export async function refreshEntries(isCurrent) {
  if (!vaultView.hidden && !isBusy()) {
    const records = await invoke("list_entries");
    if (isCurrent() && !vaultView.hidden && !isBusy()) {
      allRecords = records;
      renderEntries();
    }
  }
}

function renderEntries() {
  const query = search.value.trim().toLowerCase();
  const filtered = query
    ? allRecords.filter(
        (e) =>
          e.title.toLowerCase().includes(query) ||
          e.username.toLowerCase().includes(query)
      )
    : allRecords;

  const key = JSON.stringify([query, filtered]);
  if (key === renderedKey) return;
  renderedKey = key;

  entriesList.replaceChildren(
    ...filtered.map((entry) => {
      const li = document.createElement("li");
      li.className = "entry-item";

      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "entry-btn";

      const avatar = document.createElement("span");
      avatar.className = "entry-avatar";
      avatar.textContent = (entry.title.trim()[0] || "?").toUpperCase();

      const meta = document.createElement("span");
      meta.className = "entry-meta";

      const titleSpan = document.createElement("span");
      titleSpan.className = "entry-title";
      titleSpan.textContent = entry.title;
      meta.append(titleSpan);

      if (entry.has_conflict) {
        const badge = document.createElement("span");
        badge.className = "pill warn";
        badge.textContent = "Conflict";
        meta.append(badge);
      }

      if (entry.username) {
        const userSpan = document.createElement("span");
        userSpan.className = "entry-user";
        userSpan.textContent = entry.username;
        meta.append(userSpan);
      }

      btn.append(avatar, meta);
      btn.addEventListener(
        "click",
        task(async () => {
          const versions = await invoke("conflict_versions", {
            id: entry.id,
          });

          if (versions.length > 1) {
            showConflictDialog(entry.id, versions);
            return;
          }

          const record = await invoke("get_entry", { id: entry.id });
          showEditor(entry.id, record);
        })
      );
      li.append(btn);
      return li;
    })
  );

  emptyEl.hidden = allRecords.length > 0;
  noResultsEl.hidden = allRecords.length === 0 || filtered.length > 0;
}

export async function showEntries() {
  clearEditor();
  byId("settings-view").hidden = true;
  vaultView.hidden = false;
  allRecords = await invoke("list_entries");
  renderedKey = "";
  renderEntries();
}

function showEditor(id, record) {
  clearEditor();
  currentId = id;
  currentVersion = record?.version ?? null;
  byId("editor-title").textContent = id ? "Edit entry" : "New entry";
  byId("delete").hidden = id === null;
  byId("copy").hidden = id === null || !navigator.clipboard;
  if (record) {
    title.value = record.fields.title;
    username.value = record.fields.username;
    password.value = record.fields.password;
    initialFields = {
      title: record.fields.title.trim(),
      username: record.fields.username.trim(),
      password: record.fields.password,
    };
  }
  vaultView.hidden = true;
  editorView.hidden = false;
  title.focus();
}

function generatePassword(length = 20) {
  const alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%&*-_";
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join("");
}

search.addEventListener("input", renderEntries);
byId("add").addEventListener("click", task(() => showEditor(null)));
byId("cancel").addEventListener("click", task(async () => {
  if (!confirmDiscardChanges()) return;
  await showEntries();
}));

byId("reveal").addEventListener("click", () => {
  setPasswordVisible(password.type === "password");
});

byId("generate").addEventListener("click", () => {
  if (password.value.length > 0 && !window.confirm("Replace the existing password with a newly generated one?")) {
    return;
  }
  password.value = generatePassword();
  setPasswordVisible(true);
  byId("copy").hidden = !navigator.clipboard;
});

byId("copy").addEventListener("click", task(async () => {
  await navigator.clipboard.writeText(password.value);
  showToast("Password copied to clipboard.");
}));

editor.addEventListener("submit", task(async () => {
  await invoke("save_entry", {
    id: currentId,
    version: currentVersion,
    fields: {
      title: title.value.trim(),
      username: username.value.trim(),
      password: password.value,
    },
  });
  scheduleSync();
  await showEntries();
}));

byId("delete").addEventListener("click", task(async () => {
  if (!window.confirm("Delete this entry?")) return;
  await invoke("delete_entry", { id: currentId, version: currentVersion });
  scheduleSync();
  await showEntries();
}));

const conflictDialog = byId("conflict-dialog");
const conflictOptions = byId("conflict-options");
const confirmConflict = byId("confirm-conflict");

let conflictState = null;

function closeConflictDialog() {
  conflictState = null;
  conflictOptions.replaceChildren();

  if (conflictDialog.open) {
    conflictDialog.close();
  }
}

function showConflictDialog(id, versions) {
  closeConflictDialog();

  conflictState = {
    id,
    expected: versions.map((v) => v.version),
    selected: null,
  };

  confirmConflict.disabled = true;

  versions.forEach((version, index) => {
    const card = document.createElement("div");
    card.className = "card stack";

    const label = document.createElement("label");
    label.className = "row";

    const radio = document.createElement("input");
    radio.type = "radio";
    radio.name = "conflict-version";

    radio.addEventListener("change", () => {
      if (!conflictState) return;
      conflictState.selected = version.version;
      confirmConflict.disabled = false;
    });

    const heading = document.createElement("strong");
    heading.textContent = `Version ${index + 1}`;

    label.append(radio, heading);
    card.append(label);

    const device = document.createElement("p");
    device.className = "muted small";
    device.textContent = `Device: ${version.updated_by}`;
    device.style.overflowWrap = "anywhere";

    const date = document.createElement("p");
    date.className = "muted small";
    date.textContent =
      new Date(version.updated_at).toLocaleString();

    card.append(device, date);

    if (version.fields) {
      const title = document.createElement("p");
      title.textContent = `Title: ${version.fields.title}`;

      const username = document.createElement("p");
      username.textContent =
        `Username: ${version.fields.username}`;

      const password = document.createElement("input");
      password.type = "password";
      password.value = version.fields.password;
      password.readOnly = true;
      password.autocomplete = "off";

      const reveal = document.createElement("button");
      reveal.type = "button";
      reveal.className = "btn sm";
      reveal.textContent = "Show password";

      reveal.addEventListener("click", () => {
        const visible = password.type === "text";
        password.type = visible ? "password" : "text";
        reveal.textContent =
          visible ? "Show password" : "Hide password";
      });

      card.append(title, username, password, reveal);
    } else {
      const deleted = document.createElement("p");
      deleted.className = "danger-text";
      deleted.textContent = "This version deletes the entry.";
      card.append(deleted);
    }

    conflictOptions.append(card);
  });

  conflictDialog.showModal();
}

byId("cancel-conflict").addEventListener(
  "click",
  closeConflictDialog
);

conflictDialog.addEventListener("cancel", (event) => {
  event.preventDefault();
  closeConflictDialog();
});

confirmConflict.addEventListener("click", task(async () => {
  if (!conflictState?.selected) return;

  const state = conflictState;

  await invoke("resolve_conflict", {
    id: state.id,
    selected: state.selected,
    expected: state.expected,
  });

  closeConflictDialog();
  scheduleSync();
  await showEntries();
  showToast("Conflict resolved.");
}));
