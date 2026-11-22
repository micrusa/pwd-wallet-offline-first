import { byId, invoke, showToast, task } from "./ui.js";

const SHARE_VERSION = 1;
const PAYLOAD_LEN = 68;

const sharesBox = byId("recovery-shares");
const hideBtn = byId("hide-shares");
const summaryEl = byId("shares-summary");
const thresholdInput = byId("share-threshold");
const totalInput = byId("share-total");

export function parseShareMeta(input) {
  const trimmed = input.trim();
  if (!trimmed || !/^[A-Za-z0-9_-]+$/.test(trimmed)) return null;
  try {
    const padded =
      trimmed.replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - (trimmed.length % 4)) % 4);
    const bin = atob(padded);
    if (bin.length !== PAYLOAD_LEN || bin.charCodeAt(0) !== SHARE_VERSION) return null;
    const threshold = bin.charCodeAt(1);
    const total = bin.charCodeAt(2);
    if (threshold < 2 || threshold > total) return null;
    return { threshold, total };
  } catch {
    return null;
  }
}

export function createShareCollector(container, hintEl) {
  let count = 1;

  function makeField(index, value = "") {
    const label = document.createElement("label");
    label.className = "field";

    const span = document.createElement("span");
    span.textContent = `Recovery share ${index + 1}`;

    const input = document.createElement("input");
    input.className = "mono";
    input.type = "password";
    input.autocomplete = "off";
    input.required = true;
    input.value = value;

    if (index === 0) {
      input.addEventListener("input", () => {
        const meta = parseShareMeta(input.value);
        if (meta) {
          hintEl.textContent = `Requires ${meta.threshold} of ${meta.total} shares.`;
          resize(meta.threshold);
        } else {
          hintEl.textContent = "Paste your first share — remaining fields will appear automatically.";
          if (count !== 1) resize(1);
        }
      });
    }

    label.append(span, input);
    return label;
  }

  function resize(nextCount) {
    const inputs = Array.from(container.querySelectorAll("input"));
    while (container.children.length < nextCount) {
      container.append(makeField(container.children.length));
    }
    while (container.children.length > nextCount) {
      container.lastElementChild.remove();
    }
    count = nextCount;
    if (inputs[0]) inputs[0].focus();
  }

  function reset() {
    count = 1;
    container.replaceChildren(makeField(0));
    hintEl.textContent = "Paste your first share — remaining fields will appear automatically.";
  }

  function values() {
    return Array.from(container.querySelectorAll("input"), (el) => el.value);
  }

  function focusFirst() {
    container.querySelector("input")?.focus();
  }

  reset();
  return { reset, values, focusFirst };
}

export function resetRecovery() {
  sharesBox.replaceChildren();
  sharesBox.hidden = true;
  hideBtn.hidden = true;
  summaryEl.hidden = true;
  summaryEl.textContent = "";
}

byId("generate-shares").addEventListener("click", task(async () => {
  const threshold = Number.parseInt(thresholdInput.value, 10);
  const total = Number.parseInt(totalInput.value, 10);
  if (!Number.isInteger(threshold) || !Number.isInteger(total) || threshold < 2 || threshold > total || total > 20) {
    throw new Error("Required shares must be between 2 and total shares (max 20).");
  }
  const generated = await invoke("recovery_shares", { threshold, total });
  sharesBox.replaceChildren(
    ...generated.map((share, index) => {
      const row = document.createElement("div");
      row.className = "share-row";

      const label = document.createElement("span");
      label.textContent = `Share ${index + 1} of ${total}`;

      const group = document.createElement("div");
      group.className = "input-group";

      const input = document.createElement("input");
      input.className = "mono";
      input.value = share;
      input.readOnly = true;
      input.autocomplete = "off";
      input.addEventListener("focus", () => input.select());

      const copy = document.createElement("button");
      copy.type = "button";
      copy.className = "btn icon-btn";
      copy.title = `Copy share ${index + 1}`;
      copy.setAttribute("aria-label", copy.title);
      copy.innerHTML = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`;
      copy.addEventListener("click", task(async () => {
        await navigator.clipboard.writeText(share);
        showToast(`Share ${index + 1} copied.`);
      }));

      group.append(input, copy);
      row.append(label, group);
      return row;
    })
  );
  summaryEl.textContent = `Any ${threshold} of these ${total} shares can recover this vault.`;
  summaryEl.hidden = false;
  sharesBox.hidden = false;
  hideBtn.hidden = false;
}));

hideBtn.addEventListener("click", resetRecovery);
