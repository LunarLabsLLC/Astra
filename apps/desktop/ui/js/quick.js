import { h, icon, kbd, replace, WINDOWS } from "./dom.js";
import { applyTheme, invoke, listen, watchActivity } from "./ipc.js";
import { Board, ref, rowNode } from "./rows.js";
import { loadServiceIcons } from "./services.js";
import { passwordField, unlockErrors } from "./forms.js";

const root = document.getElementById("app");
const announcer = document.getElementById("announce");
const board = new Board();
let rows = [];
let selected = 0;
let list = null;

function announce(text) {
  announcer.textContent = "";
  requestAnimationFrame(() => (announcer.textContent = text));
}

const close = () => invoke("close_quick");

async function render(searchFailed = false) {
  board.stop();
  const status = await invoke("status").catch(() => ({ password: false }));
  return showStatus(status, searchFailed);
}

export function showStatus(status, searchFailed) {
  if (status.unlocked && status.passwordReentry) return attentionView("Set your master password again", "Your encryption keys changed. You’ll need your Recovery Key to continue.");
  if (status.unlocked && searchFailed) return attentionView("Astra needs attention", "Astra couldn't search your vaults. Open Astra to check what needs attention.");
  if (status.unlocked) return search();
  return lockedView(status);
}

function attentionView(title, text) {
  const open = h("button", { class: "btn pri d wide", type: "button", "aria-describedby": "attention-title attention-text", onclick: () => invoke("open_main") }, "Open Astra", kbd("Enter"));
  replace(
    root,
    h("div", { class: "psearch locked" }, icon("i-lock"), h("span", { id: "attention-title", class: "q grow", text: title }), h("button", { class: "esc", type: "button", "aria-label": "Close", onclick: close }, kbd("Esc"))),
    h("div", { class: "pbody" }, h("p", { id: "attention-text", text }), open),
    h("span", { class: "grow" }),
    h("div", { class: "pfoot" }, h("span"), h("span", { class: "grow" }), h("button", { type: "button", onclick: close }, "Close", kbd("Esc"))),
  );
  open.focus();
}

function lockedView(status) {
  const field = status.password ? passwordField("Master password", "quick-password") : null;
  const message = h("div", { class: "err", role: "alert", hidden: true });
  const unlock = async () => {
    try {
      await invoke("unlock", { password: field ? field.input.value : null });
      if (field) field.input.value = "";
      await render();
    } catch (code) {
      message.hidden = false;
      replace(message, icon("i-alert", false), code === "keyMissing" ? "The key to this vault is missing. Open Astra to use your Recovery Key." : code === "keyring" ? WINDOWS ? "Astra couldn't reach Windows Credential Manager. Restart your computer, then try again." : "Astra couldn't reach this computer's keyring. Unlock the keyring, then try again." : unlockErrors.words(code));
      field?.input.focus();
    }
  };
  const action = field
    ? h("button", { type: "button", onclick: unlock }, kbd("Enter"), "Unlock")
    : h("button", { class: "btn pri d wide", type: "button", onclick: unlock }, "Unlock", kbd("Enter"));
  field?.input.addEventListener("keydown", (event) => event.key === "Enter" && unlock());
  replace(
    root,
    h("div", { class: "psearch locked" }, icon("i-lock"), h("span", { class: "q ph grow", text: "Astra is locked" }), h("button", { class: "esc", type: "button", "aria-label": "Close", onclick: close }, kbd("Esc"))),
    h("div", { class: "pbody" }, h("p", { text: "Unlock to search and copy codes." }), field?.label, field?.field, message, field ? null : action),
    h("span", { class: "grow" }),
    h("div", { class: "pfoot" }, field ? action : h("span"), h("span", { class: "grow" }), h("button", { type: "button", onclick: close }, "Close", kbd("Esc"))),
  );
  (field?.input ?? action).focus();
}

function paint(query, label) {
  board.clear();
  label.textContent = `${rows.length} ${rows.length === 1 ? "result" : "results"} in all vaults`;
  const nodes = rows.map((row, index) => {
    const parts = rowNode(row, query, {
      onSelect: () => choose(index),
      onCopy: () => copyAndClose(index),
      onFocus: (node) => board.speak(row, node),
    });
    parts.node.classList.toggle("sel", index === selected);
    board.track(row, parts);
    return parts.node;
  });
  replace(list, nodes);
  board.tick().catch(() => {});
}

function choose(index) {
  selected = Math.max(0, Math.min(rows.length - 1, index));
  const nodes = [...list.querySelectorAll(".drow")];
  nodes.forEach((node, position) => node.classList.toggle("sel", position === selected));
  nodes[selected]?.scrollIntoView({ block: "nearest" });
  if (nodes[selected]) announce(nodes[selected].getAttribute("aria-label"));
}

async function copyAndClose(index = selected) {
  const row = rows[index];
  if (!row) return;
  try {
    await invoke("copy_code", { entry: ref(row) });
  } catch (error) {
    if (error !== "codeHidden") throw error;
    await invoke("next_code", { entry: ref(row) });
  }
  await close();
}

async function search() {
  const input = h("input", { type: "text", role: "searchbox", "aria-label": "Search all vaults", placeholder: "Search all vaults", spellcheck: "false", autocomplete: "off" });
  const label = h("div", { class: "plabel", "aria-live": "polite" });
  list = h("ul", { class: "list", role: "list", "aria-label": "Results" });
  const refresh = async () => {
    try {
      rows = await invoke("search", { query: input.value });
    } catch {
      return render(true);
    }
    selected = 0;
    paint(input.value, label);
  };
  input.addEventListener("input", refresh);
  input.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      choose(selected + 1);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      choose(selected - 1);
    } else if (event.key === "Enter") {
      event.preventDefault();
      copyAndClose();
    }
  });
  replace(
    root,
    h("label", { class: "psearch" }, icon("i-search"), input, h("button", { class: "esc", type: "button", "aria-label": "Close", onclick: close }, kbd("Esc"))),
    label,
    list,
    h("div", { class: "pfoot" }, h("button", { type: "button", onclick: () => copyAndClose() }, kbd("Enter"), "Copy and close"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => invoke("open_main") }, "Open Astra", kbd("Ctrl O"))),
  );
  input.focus();
  await refresh();
  board.start();
}

window.addEventListener("contextmenu", (event) => {
  if (!(event.target instanceof HTMLInputElement)) event.preventDefault();
});
window.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    event.preventDefault();
    close();
  } else if (event.ctrlKey && event.key.toLowerCase() === "o") {
    event.preventDefault();
    invoke("open_main");
  }
});

(async () => {
  await Promise.all([applyTheme(), loadServiceIcons()]);
  watchActivity();
  await listen("astra://lock", () => render());
  await render();
})();
