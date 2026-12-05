
import {
    byId,
    invoke,
    task,
    showToast,
    failureMessage,
} from "./ui.js";

const deviceList = byId("device-list");
const deviceStatus = byId("device-status");
const refreshBtn = byId("refresh-devices");

let generation = 0;

export function resetDevices() {
    generation++;
    deviceList.replaceChildren();
    deviceStatus.textContent = "";
    refreshBtn.disabled = false;
}

function formatLastSeen(timestamp) {
    if (timestamp == null) return "Never";

    const seconds = Math.max(
        0,
        Math.floor(Date.now() / 1000 - timestamp)
    );

    if (seconds < 60) return "Just now";

    const minutes = Math.floor(seconds / 60);

    if (minutes < 60) {
        return `${minutes} min ago`;
    }

    const hours = Math.floor(minutes / 60);

    if (hours < 24) {
        return `${hours} hour(s) ago`;
    }

    const days = Math.floor(hours / 24);

    return `${days} day(s) ago`;
}

function createButton(label, className, action) {
    const button = document.createElement("button");

    button.type = "button";
    button.className = className;
    button.textContent = label;

    button.addEventListener("click", task(action));

    return button;
}


function confirmDeviceAction(action, deviceName, description) {
    return new Promise((resolve) => {
        const dialog = document.createElement("dialog");

        const title = document.createElement("h3");
        title.textContent = `${action} "${deviceName}"?`;

        const message = document.createElement("p");
        message.textContent = description;
        message.style.whiteSpace = "pre-line";
        message.style.overflowWrap = "anywhere";

        const actions = document.createElement("div");
        actions.style.display = "flex";
        actions.style.justifyContent = "flex-end";
        actions.style.gap = "10px";

        const cancel = document.createElement("button");
        cancel.type = "button";
        cancel.className = "btn";
        cancel.textContent = "Cancel";

        const remove = document.createElement("button");
        remove.type = "button";
        remove.className = "btn danger";
        remove.textContent = action;

        cancel.addEventListener("click", () => {
            dialog.close("cancel");
        });

        remove.addEventListener("click", () => {
            dialog.close("remove");
        });

        dialog.addEventListener("close", () => {
            const confirmed = dialog.returnValue === "remove";
            dialog.remove();
            resolve(confirmed);
        }, { once: true });

        actions.append(cancel, remove);
        dialog.append(title, message, actions);
        dialog.style.maxWidth = "420px";
        dialog.style.padding = "24px";
        dialog.style.borderRadius = "12px";

        document.body.append(dialog);
        dialog.showModal();
    });
}

function createDeviceRow(device, currentId, currentIsOwner) {
    const isCurrent = device.client_id === currentId;

    const item = document.createElement("li");
    item.className = "device-item";

    const avatar = document.createElement("div");
    avatar.className = "entry-avatar";
    avatar.textContent =
        device.device_name.charAt(0).toUpperCase() || "?";

    const meta = document.createElement("div");
    meta.className = "device-meta";

    const name = document.createElement("span");
    name.className = "device-name";
    name.textContent = device.device_name;

    meta.append(name);

    if (isCurrent) {
        const current = document.createElement("span");

        current.className = "device-current";
        current.textContent = "This device";

        meta.append(current);
    }

    const lastSeen = document.createElement("span");

    lastSeen.className = "muted small";
    lastSeen.textContent =
        `Last seen: ${formatLastSeen(device.last_seen)}`;

    meta.append(lastSeen);

    const security = document.createElement("span");
    security.className = "muted small";

    const statuses = {
        approved: "Approved",
        pending: "Pending approval",
        removed: "Removed",
        revoked: "Permanently revoked",
        legacy: "Legacy device",
    };

    const role = device.role === "owner" ? "Owner" : "Member";

    security.textContent =
        `${role} · ${statuses[device.status] ?? device.status}`;

    const identity = document.createElement("span");
    identity.className = "muted small";
    identity.textContent = `ID: ${device.client_id}`;
    identity.style.overflowWrap = "anywhere";

    meta.append(security, identity);


    const actions = document.createElement("div");
    actions.className = "device-actions";

    const renameForm = document.createElement("form");
    renameForm.className = "device-rename";
    renameForm.hidden = true;

    const input = document.createElement("input");
    input.value = device.device_name;
    input.required = true;
    input.autocomplete = "off";
    input.setAttribute("aria-label", "Device name");

    const save = document.createElement("button");
    save.type = "submit";
    save.className = "btn primary sm";
    save.textContent = "Save";

    const cancel = createButton(
        "Cancel",
        "btn ghost sm",
        () => {
            renameForm.hidden = true;
            input.value = device.device_name;
        }
    );

    renameForm.append(input, save, cancel);

    renameForm.addEventListener("submit", task(async () => {
        const deviceName = input.value.trim();

        if (
            !deviceName ||
            [...deviceName].length > 64
        ) {
            throw new Error(
                "Enter a device name between 1 and 64 characters."
            );
        }

        await invoke("rename_device", {
            targetClientId: device.client_id,
            deviceName,
        });

        showToast("Device renamed.");
        await refreshDevices();
    }));

    const rename = createButton(
        "Rename",
        "btn sm",
        () => {
            renameForm.hidden = false;
            input.focus();
            input.select();
        }
    );

    if (device.status === "approved" && (isCurrent || currentIsOwner)) {
        actions.append(rename);
    }

    function securityAction(label, command, description, danger = false) {
        return createButton(
            label,
            danger ? "btn danger sm" : "btn sm",
            async () => {
                const confirmed = await confirmDeviceAction(
                    label,
                    device.device_name,
                    description + "\\nDevice ID: " + device.client_id
                );

                if (!confirmed) return;

                await invoke(command, {
                    targetClientId: device.client_id,
                });

                showToast(`${label}: successful.`);
                await refreshDevices();
            }
        );
    }

    if (currentIsOwner && !isCurrent) {
        if (device.status === "pending") {
            actions.append(securityAction(
                "Approve",
                "approve_device",
                "Only approve a device whose identity you have verified."
            ));
        }

        if (device.status === "approved") {
            if (device.role === "member") {
                actions.append(securityAction(
                    "Promote",
                    "promote_device",
                    "This device will gain owner permissions."
                ));
            } else {
                actions.append(securityAction(
                    "Demote",
                    "demote_device",
                    "This device will lose owner permissions."
                ));
            }
        }

        if (["approved", "pending"].includes(device.status)) {
            actions.append(securityAction(
                "Remove",
                "remove_device",
                "Synchronization stops. Local data remains. " +
                "The device can request approval again.",
                true
            ));
        }

        if (["approved", "pending", "removed"].includes(device.status)) {
            actions.append(securityAction(
                "Revoke",
                "revoke_device",
                "This device identity will be permanently blocked. " +
                "Existing local data will not be deleted.",
                true
            ));
        }
    }

    const row = document.createElement("div");
    row.className = "device-row";

    row.append(avatar, meta, actions);
    item.append(row, renameForm);

    return item;
}

export async function refreshDevices() {
    const request = ++generation;

    deviceList.replaceChildren();
    deviceStatus.textContent = "Loading devices...";
    refreshBtn.disabled = true;

    try {
        const state = await invoke("sync_state");

        if (request !== generation) return;

        if (!state.url) {
            deviceStatus.textContent =
                "Enable synchronization to manage devices.";
            return;
        }

        const currentId = await invoke("current_device_id");

        if (request !== generation) return;

        const devices = await invoke("list_devices");

        if (request !== generation) return;

        devices.sort((a, b) => {
            const currentOrder =
                Number(b.client_id === currentId) -
                Number(a.client_id === currentId);

            return currentOrder ||
                (b.last_seen ?? 0) - (a.last_seen ?? 0);
        });

        const current = devices.find(
            device => device.client_id === currentId
        );

        const currentIsOwner =
            current?.status === "approved" &&
            current?.role === "owner";

        for (const device of devices) {
            deviceList.append(
                createDeviceRow(device, currentId, currentIsOwner)
            );
        }

        deviceStatus.textContent = devices.length === 0
            ? "No registered devices."
            : `${devices.length} registered device(s).`;

    } catch (failure) {
        if (request !== generation) return;

        deviceStatus.textContent =
            `Unable to load devices: ${failureMessage(failure)}`;

    } finally {
        if (request === generation) {
            refreshBtn.disabled = false;
        }
    }
}

refreshBtn.addEventListener(
    "click",
    task(refreshDevices)
);
