export const { invoke } = window.__TAURI__.core;
export const byId = (id) => document.getElementById(id);

const errorEl = byId("error");
const toastEl = byId("toast");
let busy = false;
let toastTimer;

export function isBusy() {
  return busy;
}

export function failureMessage(error) {
  return typeof error === "string" ? error : error.message;
}

export function clearError() {
  errorEl.hidden = true;
  errorEl.textContent = "";
}

export function showToast(message) {
  clearTimeout(toastTimer);
  toastEl.textContent = message;
  toastEl.hidden = false;
  toastTimer = setTimeout(() => {
    toastEl.hidden = true;
  }, 2400);
}

export function task(action) {
  return async (event) => {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    clearError();
    try {
      await action();
    } catch (failure) {
      errorEl.textContent = failureMessage(failure);
      errorEl.hidden = false;
    } finally {
      busy = false;
    }
  };
}
