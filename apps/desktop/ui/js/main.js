import { h, icon, kbd, mark, replace } from "./dom.js";
import { applyTheme, invoke, listen, watchActivity } from "./ipc.js";
import { Board, COPIED, codeNode, countdownNode, key, monogram, place, ref, rowNode, subtitle, title } from "./rows.js";
import { passwordField, strengthMeter, unlockErrors } from "./forms.js";

const root = document.getElementById("app");
const announcer = document.getElementById("announce");
const board = new Board();
const LOCK_CHOICES = [
  [0, "Immediately"],
  [30, "30 seconds"],
  [60, "1 minute"],
  [300, "5 minutes"],
  [900, "15 minutes"],
];

const state = {
  status: null,
  protection: null,
  settings: null,
  library: null,
  rows: [],
  filter: { kind: "all" },
  query: "",
  selected: null,
  view: "codes",
  pane: "security",
  notice: null,
  screen: null,
};

let main = null;
let dialog = null;
let toastTimer = null;

function announce(text) {
  announcer.textContent = "";
  requestAnimationFrame(() => (announcer.textContent = text));
}

function column(...children) {
  return h("div", { class: "stage" }, h("div", { class: "col" }, ...children));
}

function show(...children) {
  state.screen = null;
  board.stop();
  main = null;
  closeDialog(false);
  replace(root, h("div", { class: "wbody" }, ...children));
}

async function refreshStatus() {
  state.status = await invoke("status");
  return state.status;
}

async function start() {
  state.settings = await applyTheme();
  watchActivity();
  await listen("astra://lock", ({ unlocked }) => {
    if (!unlocked && state.status?.unlocked) locked();
    else if (unlocked && state.screen === "unlock") route();
  });
  await listen("astra://navigate", (place) => {
    if (place === "settings" && main) openSettings();
  });
  window.addEventListener("keydown", onKey);
  await route();
}

async function route() {
  const status = await refreshStatus();
  if (!status.exists) return welcome();
  if (!status.unlocked) return unlockScreen();
  state.protection = status.protection;
  return codes();
}

function locked() {
  state.status = { ...state.status, unlocked: false };
  state.rows = [];
  state.library = null;
  state.selected = null;
  route();
}

function welcome() {
  const create = h("button", { class: "btn pri d", type: "button", onclick: () => passwordStep() }, "Create your vault");
  show(
    column(
      mark(48),
      h("h1", { class: "display" }, "Your identity.", h("br"), "Without boundaries."),
      h("p", { text: "Sign-in codes in one vault that stays on this computer. No account needed." }),
      create,
    ),
  );
  create.focus();
}

function passwordStep() {
  const optional = state.status.keyring;
  const first = passwordField("Master password", "create-password");
  const again = passwordField("Type it again", "create-again");
  const meter = strengthMeter();
  const weak = h("div", { class: "err", id: "create-weak", role: "alert", hidden: true }, icon("i-alert", false), "Too weak to protect your vault. Make it longer, or use a few unrelated words.");
  const label = optional ? "Set master password" : "Create vault";
  const submit = h("button", { class: "btn pri d", type: "button", disabled: true }, label, optional ? null : kbd("Enter"));
  let strength = "weak";
  const check = async () => {
    strength = first.input.value ? await invoke("password_strength", { password: first.input.value }) : "weak";
    meter.paint(first.input.value ? strength : null);
    const isWeak = first.input.value.length > 0 && strength === "weak";
    weak.hidden = !isWeak;
    first.field.classList.toggle("bad", isWeak);
    first.input.setAttribute("aria-invalid", String(isWeak));
    submit.disabled = strength === "weak" || first.input.value !== again.input.value;
  };
  first.input.addEventListener("input", check);
  again.input.addEventListener("input", check);
  const create = async (password) => {
    submit.classList.add("busy");
    submit.disabled = true;
    try {
      state.protection = await invoke("create_vault", { password });
      first.input.value = "";
      again.input.value = "";
      state.status = await refreshStatus();
      await recoveryStep();
    } catch (error) {
      submit.classList.remove("busy");
      weak.hidden = error !== "weakPassword";
      submit.disabled = false;
      if (error !== "weakPassword") announce("Astra couldn't create the vault.");
    }
  };
  submit.addEventListener("click", () => create(first.input.value));
  const onEnter = (event) => {
    if (event.key === "Enter" && !submit.disabled) create(first.input.value);
  };
  first.input.addEventListener("keydown", onEnter);
  again.input.addEventListener("keydown", onEnter);
  if (optional) {
    const skip = h("button", { class: "btn txt m", type: "button", onclick: () => create(null) }, "Skip");
    show(
      column(
        h("div", { class: "nbar" }, h("span", { class: "cap", text: "Step 1 of 2" }), skip),
        h("h1", { class: "t1", text: "Add a master password?" }),
        h("p", { text: "It's optional. It opens Astra on a device with no secure key storage, and it can open your backup files." }),
        first.label, first.field, meter.node, weak, again.label, again.field,
        h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Nobody can reset it" }), "Not Astra, not Scala Studios. It doesn't bring back a lost vault either. The Recovery Key and backup files do that.")),
        submit,
      ),
    );
  } else {
    show(
      column(
        mark(48),
        h("h1", { class: "t1", text: "Set a master password" }),
        h("p", { text: "This computer has no keyring Astra can use, so the vault is locked with a master password. You'll type it each time Astra opens." }),
        first.label, first.field, meter.node, weak, again.label, again.field,
        submit,
        h("span", { class: "cap", text: "Protection on this computer: Password only" }),
      ),
    );
  }
  first.input.focus();
}

async function recoveryStep() {
  const groups = await invoke("take_recovery_key");
  if (!groups) return ready(false);
  const keyNode = h("div", { class: "rkey", role: "group", "aria-label": "Recovery Key" }, groups.map((group) => h("span", { text: group })));
  let saved = false;
  const box = h("button", { class: "crow", type: "button", role: "checkbox", "aria-checked": "false" }, h("span", { class: "check", "aria-hidden": "true" }, icon("i-check")), "I've saved it somewhere safe");
  const next = h("button", { class: "btn pri d", type: "button", disabled: true }, "Continue");
  box.addEventListener("click", () => {
    saved = !saved;
    box.setAttribute("aria-checked", String(saved));
    next.disabled = !saved;
  });
  const finish = async (kept) => {
    await invoke("finish_recovery_key");
    keyNode.replaceChildren();
    ready(kept);
  };
  next.addEventListener("click", () => finish(true));
  const copy = h("button", { class: "btn sec m", type: "button" }, icon("i-copy", false), "Copy");
  copy.addEventListener("click", async () => {
    const seconds = await invoke("copy_recovery_key");
    announce(COPIED(seconds));
  });
  const skip = h("button", { class: "btn txt m", type: "button" }, "Skip");
  skip.addEventListener("click", () =>
    openDialog(skip, (close) => {
      const save = h("button", { class: "btn pri m", type: "button", onclick: () => close() }, "Save the key");
      return {
        node: h(
          "div",
          { class: "dialog", role: "alertdialog", "aria-modal": "true", "aria-labelledby": "skip-title" },
          h("h2", { class: "t2", id: "skip-title", text: "Skip the Recovery Key?" }),
          h("p", { text: "If you lose every device and have no Recovery Key and no backup file you can open, your vault is gone." }),
          h("p", { text: "A master password doesn't bring it back from a server, and Scala Studios can't recover it." }),
          h("div", { class: "acts" }, h("button", { class: "btn sec m", type: "button", onclick: () => { close(false); finish(false); } }, "Skip anyway"), save),
        ),
        focus: save,
      };
    }),
  );
  show(
    column(
      h("div", { class: "nbar" }, h("span", { class: "cap", text: "Step 2 of 2" }), skip),
      h("h1", { class: "t1", text: "Save your Recovery Key" }),
      h("p", { text: "It opens your backup files, and this vault if this computer loses its key. Astra never stores it, so it is shown only once." }),
      keyNode,
      h("div", { class: "acts" }, copy),
      h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "It doesn't replace a lost computer" }), "This vault lives only on this computer until you make a backup file. Until then the key has nothing else to open.")),
      box,
      next,
    ),
  );
  copy.focus();
}

function protectionLabel(protection) {
  return protection === "desktopKeyring" ? "Desktop keyring" : "Password only";
}

function ready(kept) {
  const add = h("button", { class: "btn pri d", type: "button" }, "Add your first account");
  add.addEventListener("click", async () => {
    await codes();
    openAdd(null);
  });
  show(
    column(
      h("div", { class: "ready" }, mark(48), h("h1", { class: "t1", text: "Your vault is ready" }), h("p", { text: "It lives only on this computer. No account was created." })),
      h(
        "div",
        { class: "set" },
        h("div", { class: "srow" }, icon("i-shield", false), h("span", { class: "sl" }, "Protection on this computer", h("small", { text: protectionLabel(state.protection) }))),
        h("div", { class: "srow" }, icon("i-key", false), h("span", { class: "sl" }, "Recovery Key", h("small", { text: kept ? "Saved today" : "Not saved" }))),
        h("div", { class: "srow" }, icon("i-file", false), h("span", { class: "sl" }, "Backup file", h("small", { text: "None yet." }))),
      ),
      add,
    ),
  );
  add.focus();
}

function unlockScreen(error = null) {
  const status = state.status;
  const notice =
    state.notice === "stale"
      ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Astra changed in another window" }), "Unlock again to see the latest."))
      : null;
  if (!status.password && !status.keyring) {
    show(column(mark(48), h("h1", { class: "t1", text: "Vault locked" }), unlockErrors.damaged()));
    return;
  }
  const submit = h("button", { class: "btn pri d", type: "button" }, "Unlock", kbd("Enter"));
  const field = status.password ? passwordField("Master password", "unlock-password") : null;
  const message = h("div", { class: "err", id: "unlock-error", role: "alert", hidden: true });
  const fail = (code) => {
    const words = unlockErrors.words(code);
    message.hidden = false;
    replace(message, icon("i-alert", false), words);
    field?.field.classList.toggle("bad", code === "wrongPassword");
    field?.input.setAttribute("aria-invalid", String(code === "wrongPassword"));
    field?.input.focus();
  };
  const run = async () => {
    if (submit.classList.contains("busy")) return;
    submit.classList.add("busy");
    state.screen = "unlocking";
    try {
      state.protection = await invoke("unlock", { password: field ? field.input.value : null });
      state.notice = null;
      if (field) field.input.value = "";
      await route();
    } catch (code) {
      submit.classList.remove("busy");
      state.screen = "unlock";
      if (code === "keyMissing") return show(column(mark(48), h("h1", { class: "t1", text: "Vault locked" }), unlockErrors.keyMissing()));
      fail(code);
    }
  };
  submit.addEventListener("click", run);
  field?.input.addEventListener("keydown", (event) => event.key === "Enter" && run());
  if (field) field.input.setAttribute("aria-describedby", "unlock-error");
  show(
    column(
      mark(48),
      h("h1", { class: "t1", text: "Vault locked" }),
      notice,
      notice ? null : h("p", { text: field ? "Enter your master password to see your codes." : "Unlock to see your codes." }),
      field?.label,
      field?.field,
      message,
      submit,
    ),
  );
  state.screen = "unlock";
  if (error) fail(error);
  (field?.input ?? submit).focus();
}

function filterLabel(filter) {
  if (filter.kind === "all") return "all vaults";
  if (filter.kind === "favourites") return "Favourites";
  if (filter.kind === "trash") return "Trash";
  const vault = state.library?.vaults.find((candidate) => candidate.id === filter.vault);
  if (filter.kind === "vault") return vault?.name ?? "";
  const folder = vault?.folders.find((candidate) => candidate.id === filter.folder);
  return folder ? `${vault.name} › ${folder.name}` : "";
}

function sameFilter(a, b) {
  return a.kind === b.kind && a.vault === b.vault && a.folder === b.folder;
}

function navButton(label, iconName, count, filter, className = "nav") {
  const on = state.view === "codes" && filter && sameFilter(state.filter, filter);
  return h(
    "button",
    {
      class: on ? `${className} on` : className,
      type: "button",
      "aria-current": on ? "page" : null,
      onclick: () => {
        state.view = "codes";
        state.filter = filter;
        state.query = "";
        state.selected = null;
        codes();
      },
    },
    iconName ? icon(iconName) : null,
    h("span", { class: "l", text: label }),
    count === null ? null : h("small", { text: String(count) }),
  );
}

function sidebar() {
  const library = state.library;
  const settingsOn = state.view === "settings";
  const vaults = library.vaults.flatMap((vault) => {
    const top = vault.folders.filter((folder) => !folder.parent);
    return [
      navButton(vault.name, "i-person", vault.count, { kind: "vault", vault: vault.id }, "nav v"),
      ...top.flatMap((folder) => [
        navButton(folder.name, null, folder.count, { kind: "folder", vault: vault.id, folder: folder.id }, "nav f"),
        ...vault.folders
          .filter((child) => child.parent === folder.id)
          .map((child) => navButton(child.name, null, child.count, { kind: "folder", vault: vault.id, folder: child.id }, "nav f2")),
      ]),
    ];
  });
  return h(
    "nav",
    { class: "side", "aria-label": "Vaults", "data-pane": "side" },
    navButton("All vaults", "i-all", library.all, { kind: "all" }),
    navButton("Favourites", "i-mark", library.favourites, { kind: "favourites" }),
    h("span", { class: "slabel", text: "Your vaults" }),
    vaults,
    h("span", { class: "sep" }),
    navButton("Trash", "i-trash", library.trash, { kind: "trash" }),
    h("button", { class: settingsOn ? "nav on" : "nav", type: "button", "aria-current": settingsOn ? "page" : null, onclick: () => openSettings() }, icon("i-tune"), h("span", { class: "l", text: "Settings" })),
    h("span", { class: "grow" }),
    h("button", { class: "nav", type: "button", onclick: () => invoke("lock") }, icon("i-lock"), h("span", { class: "l", text: "Lock" }), kbd("Ctrl L")),
  );
}

async function loadRows() {
  state.library = await invoke("library");
  state.rows = state.query.trim()
    ? await invoke("search", { query: state.query })
    : await invoke("entries", { filter: state.filter });
  if (!state.rows.some((row) => key(row) === state.selected)) state.selected = state.rows[0] ? key(state.rows[0]) : null;
}

function hints(items) {
  return h("div", { class: "hints", "aria-hidden": "true" }, items.map(([keys, text]) => h("span", {}, keys.map(kbd), text)));
}

async function codes(focus = "search") {
  try {
    await loadRows();
  } catch (error) {
    if (error === "locked" || error === "stale") {
      state.notice = error === "stale" ? "stale" : null;
      return route();
    }
    throw error;
  }
  state.view = "codes";
  board.stop();
  closeDialog(false);
  const search = h("input", {
    type: "text",
    role: "searchbox",
    "aria-label": "Search all vaults",
    placeholder: "Search all vaults",
    spellcheck: "false",
    autocomplete: "off",
    value: state.query,
  });
  search.value = state.query;
  search.addEventListener("input", async () => {
    state.query = search.value;
    await renderList();
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusSelected();
    } else if (event.key === "Enter") {
      event.preventDefault();
      copySelected();
    } else if (event.key === "Escape" && search.value) {
      event.preventDefault();
      event.stopPropagation();
      search.value = "";
      state.query = "";
      renderList();
    }
  });
  const meta = h("div", { class: "lmeta", "aria-live": "polite" });
  const list = h("ul", { class: "list", role: "list", "aria-label": "Accounts" });
  list.addEventListener("keydown", onListKey);
  const add = h("button", { class: "addrow", type: "button", onclick: (event) => openAdd(event.currentTarget) }, icon("i-plus"), "Add account", kbd("Ctrl N"));
  const detail = h("section", { class: "dpane", "aria-label": "Selected account", "data-pane": "detail" });
  const lpane = h(
    "section",
    { class: "lpane", "aria-label": "Accounts", "data-pane": "list" },
    h("label", { class: "dsearch" }, icon("i-search"), search, kbd("Ctrl K")),
    meta,
    list,
    state.filter.kind === "trash" ? null : add,
  );
  replace(
    root,
    h("div", { class: "wbody" }, sidebar(), lpane, detail),
    hints([
      [["↑", "↓"], "Move"],
      [["Enter"], "Copy code"],
      [["Ctrl K"], "Search"],
      [["Ctrl N"], "Add account"],
    ]),
  );
  main = { search, meta, list, detail, toast: null };
  paintList();
  board.start();
  if (focus === "search") search.focus();
  else if (focus === "list") focusSelected();
}

async function renderList() {
  try {
    await loadRows();
  } catch (error) {
    if (error === "locked") return route();
    throw error;
  }
  paintList();
}

function emptyState() {
  if (state.filter.kind !== "all" || state.query) return h("p", { class: "lmeta", text: "No accounts" });
  const add = h("button", { class: "btn sec d", type: "button", onclick: (event) => openAdd(event.currentTarget) }, "Enter a setup key");
  return h(
    "li",
    { class: "empty", role: "listitem" },
    mark(48),
    h("h2", { class: "t2", text: "No accounts yet" }),
    h("p", { text: "When a site offers two-step sign-in, it shows a QR code." }),
    add,
  );
}

function paintList() {
  if (!main) return;
  board.clear();
  const total = state.library.all;
  main.meta.textContent = state.query.trim()
    ? `${state.rows.length} of ${total} accounts · all vaults`
    : `${state.rows.length} ${state.rows.length === 1 ? "account" : "accounts"} · ${filterLabel(state.filter)}`;
  const nodes = state.rows.map((row) => {
    const parts = rowNode(row, state.query, {
      onSelect: (selected, node) => select(selected, node),
      onCopy: (selected) => copy(selected),
    });
    if (key(row) === state.selected) parts.node.classList.add("sel");
    board.track(row, parts);
    return parts.node;
  });
  replace(main.list, nodes.length ? nodes : emptyState());
  const selected = main.list.querySelector(".drow.sel");
  if (selected) selected.tabIndex = 0;
  else main.list.tabIndex = -1;
  paintDetail();
  board.tick().catch(() => {});
}

function selectedRow() {
  return state.rows.find((row) => key(row) === state.selected) ?? null;
}

function select(row, node, focus = true) {
  state.selected = key(row);
  for (const other of main.list.querySelectorAll(".drow")) {
    other.classList.toggle("sel", other === node);
    other.tabIndex = other === node ? 0 : -1;
  }
  if (focus) node.focus();
  node.scrollIntoView({ block: "nearest" });
  paintDetail();
  board.tick().catch(() => {});
}

function focusSelected() {
  const node = main?.list.querySelector(".drow.sel") ?? main?.list.querySelector(".drow");
  if (!node) return;
  const row = state.rows.find((candidate) => key(candidate) === node.dataset.key);
  if (row) select(row, node);
}

function onListKey(event) {
  const rows = [...main.list.querySelectorAll(".drow")];
  const index = rows.findIndex((node) => node.classList.contains("sel"));
  const move = (to) => {
    event.preventDefault();
    const node = rows[Math.max(0, Math.min(rows.length - 1, to))];
    if (!node) return;
    select(state.rows.find((row) => key(row) === node.dataset.key), node);
  };
  if (event.key === "ArrowDown") move(index + 1);
  else if (event.key === "ArrowUp") {
    if (index <= 0) {
      event.preventDefault();
      main.search.focus();
    } else move(index - 1);
  } else if (event.key === "Home") move(0);
  else if (event.key === "End") move(rows.length - 1);
  else if (event.key === "Enter") {
    event.preventDefault();
    copySelected();
  }
}

function formatAdded(seconds) {
  return new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric" }).format(new Date(seconds * 1000));
}

function newCode(row) {
  return row.period ? `Every ${row.period} seconds` : "Each time you copy it";
}

function paintDetail() {
  if (!main) return;
  const row = selectedRow();
  const toast = main.toast;
  if (!row) {
    replace(main.detail, h("span", { class: "grow" }), toast);
    return;
  }
  const code = codeNode();
  const countdown = countdownNode();
  const actions = row.trashed
    ? [h("button", { class: "btn pri d", type: "button", onclick: () => restore(row) }, icon("i-undo"), "Restore")]
    : [
        h("button", { class: "btn pri d", type: "button", onclick: () => copy(row) }, "Copy code", kbd("Enter")),
        h("button", { class: "btn sec d", type: "button", onclick: (event) => openEdit(row, event.currentTarget) }, "Edit"),
        h("button", { class: "btn sec d", type: "button", onclick: () => toggleFavourite(row) }, row.favourite ? "Remove from Favourites" : "Add to Favourites"),
        h("button", { class: "btn sec d", type: "button", onclick: (event) => confirmTrash(row, event.currentTarget) }, "Move to Trash"),
      ];
  replace(
    main.detail,
    h(
      "div",
      { class: "dhead" },
      h("span", { class: "mono", "aria-hidden": "true", text: monogram(row) }),
      h("span", {}, h("h2", { class: "t2", text: title(row) }), subtitle(row) ? h("span", { class: "rsub", text: subtitle(row) }) : null),
    ),
    row.trashed ? null : h("div", { class: "dcode" }, code, countdown),
    h("div", { class: "dacts" }, actions),
    h(
      "dl",
      { class: "meta" },
      h("div", {}, h("dt", { text: "Name" }), h("dd", { text: title(row) })),
      h("div", {}, h("dt", { text: "Account" }), h("dd", { text: row.account })),
      row.differentKey ? h("div", {}, h("dt", { text: "Marker" }), h("dd", { class: "flag" }, "Same account, different key")) : null,
      h("div", {}, h("dt", { text: "Vault" }), h("dd", { text: row.vaultName })),
      h("div", {}, h("dt", { text: "Folder" }), h("dd", { text: row.folderName ?? "None" })),
      row.trashed ? null : h("div", {}, h("dt", { text: "New code" }), h("dd", { text: newCode(row) })),
      h("div", {}, h("dt", { text: "Added" }), h("dd", { text: formatAdded(row.added) })),
    ),
    h("span", { class: "grow" }),
    toast,
  );
  board.track(row, { code, countdown });
}

function showToast(text, good = true) {
  announce(text);
  if (!main) return;
  clearTimeout(toastTimer);
  main.toast = h("div", { class: good ? "toast" : "toast bad", role: "status" }, icon(good ? "i-check" : "i-alert"), text);
  paintDetail();
  toastTimer = setTimeout(() => {
    if (!main) return;
    main.toast = null;
    paintDetail();
  }, 6000);
}

async function copy(row) {
  if (!row || row.trashed) return;
  try {
    const seconds = await invoke("copy_code", { entry: ref(row) });
    showToast(COPIED(seconds));
  } catch (error) {
    if (error === "locked") route();
  }
}

function copySelected() {
  copy(selectedRow());
}

async function toggleFavourite(row) {
  if (!row || row.trashed) return;
  await invoke("set_favourite", { entry: ref(row), favourite: !row.favourite });
  announce(row.favourite ? `${title(row)} removed from Favourites.` : `${title(row)} added to Favourites.`);
  await renderList();
}

async function restore(row) {
  await invoke("restore", { entry: ref(row) });
  announce(`${title(row)} restored to ${place(row)}.`);
  await renderList();
}

function closeDialog(restoreFocus = true) {
  if (!dialog) return;
  const { scrim, opener } = dialog;
  dialog = null;
  scrim.remove();
  for (const child of root.children) child.inert = false;
  if (restoreFocus && opener?.isConnected) opener.focus();
  else if (restoreFocus) main?.search.focus();
}

function openDialog(opener, build) {
  closeDialog(false);
  const close = (restoreFocus = true) => closeDialog(restoreFocus);
  const { node, focus } = build(close);
  const scrim = h("div", { class: "scrim" }, node);
  for (const child of root.children) child.inert = true;
  root.append(scrim);
  dialog = { scrim, opener, close };
  (focus ?? node.querySelector("input, button"))?.focus();
}

function placeOptions(selectedVault, selectedFolder, onlyVault = null) {
  const options = [];
  for (const vault of state.library.vaults) {
    if (onlyVault && vault.id !== onlyVault) continue;
    const label = (folder) => (onlyVault ? folder : `${vault.name} › ${folder}`);
    options.push(h("option", { value: `${vault.id}:`, selected: vault.id === selectedVault && !selectedFolder }, onlyVault ? "No folder" : vault.name));
    for (const folder of vault.folders.filter((candidate) => !candidate.parent)) {
      options.push(h("option", { value: `${vault.id}:${folder.id}`, selected: folder.id === selectedFolder }, label(folder.name)));
      for (const child of vault.folders.filter((candidate) => candidate.parent === folder.id)) {
        options.push(h("option", { value: `${vault.id}:${child.id}`, selected: child.id === selectedFolder }, label(`${folder.name} › ${child.name}`)));
      }
    }
  }
  return options;
}

function splitPlace(value) {
  const [vault, folder] = value.split(":");
  return { vault, folder: folder || null };
}

function textField(labelText, id, value = "", extra = {}) {
  const input = h("input", { id, type: "text", spellcheck: "false", autocomplete: "off", ...extra });
  input.value = value;
  return {
    input,
    node: h("span", {}, h("label", { class: "flabel", for: id, text: labelText }), h("div", { class: "dfield" }, input)),
  };
}

function defaultPlace() {
  const personal = state.library.vaults.find((vault) => vault.personal) ?? state.library.vaults[0];
  if (state.filter.kind === "vault") return { vault: state.filter.vault, folder: null };
  if (state.filter.kind === "folder") return { vault: state.filter.vault, folder: state.filter.folder };
  return { vault: personal.id, folder: null };
}

function openAdd(opener) {
  if (!main || dialog) return;
  openDialog(opener, (close) => {
    const setup = h("input", { id: "add-setup", type: "text", spellcheck: "false", autocomplete: "off", "aria-describedby": "add-help add-error" });
    const setupField = h("div", { class: "dfield keyf" }, setup);
    const error = h("div", { class: "err", id: "add-error", role: "alert", hidden: true });
    const service = textField("Service", "add-service");
    const account = textField("Account", "add-account");
    const where = defaultPlace();
    const saveTo = h("select", { id: "add-place" }, placeOptions(where.vault, where.folder));
    const submit = h("button", { type: "button" }, kbd("Enter"), "Add account");
    let valid = false;
    let timer = null;
    const say = (words) => {
      error.hidden = !words;
      replace(error, words ? [icon("i-alert", false), words] : []);
    };
    const inspect = async () => {
      const text = setup.value.trim();
      valid = false;
      if (!text) {
        setupField.classList.remove("bad");
        return say(null);
      }
      try {
        const preview = await invoke("inspect_setup", { setup: text });
        valid = true;
        setupField.classList.remove("bad");
        setup.setAttribute("aria-invalid", "false");
        say(null);
        if (preview.link) {
          if (!service.input.value && preview.issuer) service.input.value = preview.issuer;
          if (!account.input.value && preview.account) account.input.value = preview.account;
        }
      } catch (code) {
        setupField.classList.add("bad");
        setup.setAttribute("aria-invalid", "true");
        say(code === "notSetupLink" ? "That isn't a setup link. Setup links start with otpauth://." : "This isn't a valid setup key. Keys use the letters A to Z and the digits 2 to 7, so look for a 0, 1, 8 or 9.");
      }
    };
    setup.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(inspect, 250);
    });
    const finish = () => {
      setup.value = "";
      close();
    };
    const send = async (secondAccount = false) => {
      clearTimeout(timer);
      await inspect();
      if (!valid) return setup.focus();
      if (!account.input.value.trim()) {
        account.input.focus();
        return;
      }
      const chosen = splitPlace(saveTo.value);
      const request = {
        setup: setup.value,
        issuer: service.input.value || null,
        account: account.input.value,
        vault: chosen.vault,
        folder: chosen.folder,
        secondAccount,
      };
      let outcome;
      try {
        outcome = await invoke("add_account", { account: request });
      } catch (code) {
        return say(code === "invalidAccount" ? "The service or account has characters Astra can't keep." : "Nothing was added.");
      }
      const label = [request.issuer, request.account].filter(Boolean).join(" · ");
      if (outcome.outcome === "added") {
        setup.value = "";
        close(false);
        state.query = "";
        main.search.value = "";
        state.filter = { kind: "all" };
        state.selected = key(outcome.place);
        await codes("list");
        showToast(`${request.issuer || request.account} added to ${outcome.place.place}.`);
      } else if (outcome.outcome === "duplicate" && !outcome.existing.inTrash) {
        say(`${label} is already in ${outcome.existing.place}. Nothing was added.`);
      } else if (outcome.outcome === "duplicate") {
        inTrash(label, outcome.existing, finish);
      } else {
        differentKey(label, request.issuer || request.account, outcome.existing, () => send(true), finish);
      }
    };
    submit.addEventListener("click", () => send());
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "add-title" },
      h("div", { class: "ptitle" }, h("h2", { id: "add-title", text: "Add account" }), h("button", { type: "button", "aria-label": "Cancel", onclick: () => finish() }, kbd("Esc"))),
      h(
        "div",
        { class: "pbody" },
        h("label", { class: "flabel", for: "add-setup", text: "Setup key or otpauth link" }),
        setupField,
        error,
        h("span", { class: "help", id: "add-help", text: "Paste the key or the link the site shows near its QR code." }),
        h("div", { class: "two" }, service.node, account.node),
        h("label", { class: "flabel", for: "add-place", text: "Save to" }),
        h("div", { class: "dfield" }, icon("i-person"), saveTo, icon("i-cd")),
      ),
      h("div", { class: "pfoot" }, submit, h("span", { class: "grow" }), h("button", { type: "button", onclick: () => finish() }, "Cancel", kbd("Esc"))),
    );
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") {
        event.preventDefault();
        send();
      }
    });
    node.cancel = finish;
    return { node, focus: setup };
  });
}

function inTrash(label, existing, finish) {
  openDialog(main.search, (close) => {
    const restoreIt = h("button", { class: "btn pri m", type: "button" }, icon("i-undo", false), "Restore it");
    restoreIt.addEventListener("click", async () => {
      close(false);
      finish();
      await invoke("restore", { entry: { vault: existing.vault, id: existing.id } });
      state.selected = `${existing.vault}:${existing.id}`;
      state.filter = { kind: "all" };
      await codes("list");
    });
    return {
      node: h(
        "div",
        { class: "dialog", role: "alertdialog", "aria-modal": "true", "aria-labelledby": "trash-match" },
        h("h2", { class: "t2", id: "trash-match", text: "This account is in Trash" }),
        h("p", { text: `${label} is already in Astra, in Trash. Nothing was added.` }),
        h("p", { text: `Restore it to ${existing.place} to use it again.` }),
        h("div", { class: "stack" }, restoreIt, h("button", { class: "btn sec m", type: "button", onclick: () => { close(); finish(); } }, "Cancel")),
      ),
      focus: restoreIt,
    };
  });
}

function differentKey(label, service, existing, addSecond, finish) {
  const first = existing[0];
  openDialog(main.search, (close) => {
    const dont = h("button", { class: "btn pri m", type: "button", onclick: () => { close(); finish(); } }, "Don't add it");
    const lines = first.inTrash
      ? `${label} is in Trash, with a different setup key.`
      : `${label} is already in ${first.place}, with a different setup key.`;
    return {
      node: h(
        "div",
        { class: "dialog", role: "alertdialog", "aria-modal": "true", "aria-labelledby": "swap-title" },
        h("h2", { class: "t2", id: "swap-title", text: "Same account, different key" }),
        h("p", { text: lines }),
        h("p", { text: `If you just set up two-step sign-in on ${service} again, add this one and delete the old one. If you didn't, don't add it.` }),
        h("div", { class: "stack" }, dont, h("button", { class: "btn sec m", type: "button", onclick: () => { close(false); addSecond().finally(finish); } }, "Add as a second account")),
      ),
      focus: dont,
    };
  });
}

function openEdit(row, opener) {
  if (!row || row.trashed) return;
  openDialog(opener, (close) => {
    const service = textField("Service", "edit-service", row.issuer ?? "");
    const account = textField("Account", "edit-account", row.account);
    const name = textField("Custom name, optional", "edit-name", row.name ?? "");
    const folder = h("select", { id: "edit-folder" }, placeOptions(row.vault, row.folder, row.vault));
    const error = h("div", { class: "err", role: "alert", hidden: true });
    const save = async () => {
      if (!account.input.value.trim()) return account.input.focus();
      try {
        await invoke("edit_account", {
          entry: ref(row),
          edit: { issuer: service.input.value || null, account: account.input.value, name: name.input.value || null, folder: splitPlace(folder.value).folder },
        });
      } catch {
        error.hidden = false;
        return replace(error, icon("i-alert", false), "The service or account has characters Astra can't keep.");
      }
      close();
      await renderList();
    };
    const settingsFact = row.period ? `Time-based, ${row.digits} digits, ${row.period} seconds, ${row.algorithm}` : `Counter-based, ${row.digits} digits, ${row.algorithm}`;
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "edit-title" },
      h("div", { class: "ptitle" }, h("h2", { id: "edit-title", text: "Edit account" }), h("button", { type: "button", "aria-label": "Cancel", onclick: () => close() }, kbd("Esc"))),
      h(
        "div",
        { class: "pbody" },
        h("div", { class: "two" }, service.node, account.node),
        name.node,
        h("label", { class: "flabel", for: "edit-folder", text: "Folder" }),
        h("div", { class: "dfield" }, icon("i-folder"), folder, icon("i-cd")),
        error,
        h("div", { class: "set" }, h("div", { class: "srow" }, icon("i-lock", false), h("span", { class: "sl" }, "Setup key and code settings", h("small", { text: settingsFact })))),
      ),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: save }, kbd("Enter"), "Save"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") {
        event.preventDefault();
        save();
      }
    });
    return { node, focus: service.input };
  });
}

function confirmTrash(row, opener) {
  if (!row || row.trashed) return;
  const service = row.issuer || title(row);
  openDialog(opener, (close) => {
    const cancel = h("button", { class: "btn sec m", type: "button", onclick: () => close() }, "Cancel");
    const confirm = h("button", { class: "btn danger m", type: "button" }, "Move to Trash");
    confirm.addEventListener("click", async () => {
      await invoke("move_to_trash", { entry: ref(row) });
      close(false);
      announce(`${title(row)} moved to Trash.`);
      await codes("list");
    });
    return {
      node: h(
        "div",
        { class: "dialog", role: "alertdialog", "aria-modal": "true", "aria-labelledby": "trash-title" },
        h("h2", { class: "t2", id: "trash-title", text: `Move ${title(row)} to Trash?` }),
        h("p", { text: `Astra stops making codes for ${row.account}. If ${service} still asks for a code when you sign in, you could be locked out.` }),
        h("p", { text: `Turn off two-step sign-in on ${service} first, or keep this account.` }),
        h("div", { class: "acts" }, cancel, confirm),
      ),
      focus: cancel,
    };
  });
}

async function openSettings(pane = state.pane) {
  if (!state.library) return;
  state.view = "settings";
  state.pane = pane;
  state.settings = await invoke("settings");
  state.status = await refreshStatus();
  board.stop();
  const category = (id, iconName, label) => {
    const on = state.pane === id;
    return h("button", { class: on ? "nav on" : "nav", type: "button", "aria-current": on ? "page" : null, onclick: () => openSettings(id) }, icon(iconName), h("span", { class: "l", text: label }));
  };
  const detail = h("section", { class: "dpane", "aria-label": state.pane === "security" ? "Security" : "App settings", "data-pane": "detail" }, state.pane === "security" ? securityPane() : appPane());
  replace(
    root,
    h(
      "div",
      { class: "wbody" },
      sidebar(),
      h("nav", { class: "lpane cat", "aria-label": "Settings", "data-pane": "list" }, category("security", "i-shield", "Security"), category("app", "i-tune", "App settings")),
      detail,
    ),
    hints([
      [["Ctrl ,"], "Settings"],
      [["F6"], "Next pane"],
      [["Esc"], "Back to codes"],
    ]),
  );
  main = null;
  root.querySelector(".lpane.cat .nav.on")?.focus();
}

function lockAfterLabel(seconds) {
  return LOCK_CHOICES.find(([value]) => value === seconds)?.[1] ?? "5 minutes";
}

function securityPane() {
  const change = h("button", { class: "btn sec d", type: "button" }, "Change");
  change.addEventListener("click", () => openLockAfter(change));
  const keyringOnly = state.status.keyring && !state.status.password;
  return [
    h("h2", { class: "t2", text: "Security" }),
    keyringOnly
      ? h("div", { class: "warnbox" }, icon("i-alert", false), h("span", {}, h("b", { text: "No master password is set" }), "Anyone signed in to this computer account can open Astra. Set a master password to stop that."))
      : null,
    h("h3", { class: "slabel", text: "Unlock" }),
    h(
      "dl",
      { class: "meta w" },
      h("div", {}, h("dt", { text: "Master password" }), h("dd", { text: state.status.password ? "Set" : "Not set" })),
      h("div", {}, h("dt", { text: "Lock after" }), h("dd", {}, lockAfterLabel(state.settings.lockAfter), change)),
      h("div", {}, h("dt", { text: "Lock when the screen locks" }), h("dd", { text: "Always" })),
    ),
    h("h3", { class: "slabel", text: "Codes" }),
    h(
      "dl",
      { class: "meta w" },
      h("div", {}, h("dt", {}, "Clear clipboard after", h("small", { text: "Astra will try. Linux can't guarantee it." })), h("dd", { text: `${state.settings.clearAfter} seconds` })),
    ),
    h("h3", { class: "slabel", text: "Device" }),
    h("dl", { class: "meta w" }, h("div", {}, h("dt", { text: "Protection on this computer" }), h("dd", { text: protectionLabel(state.protection) }))),
  ];
}

function radioGroup(label, choices, current, onPick) {
  const buttons = choices.map(([value, text]) =>
    h("button", { class: "opt", type: "button", role: "radio", "aria-checked": String(value === current), tabindex: value === current ? "0" : "-1", dataset: { value: String(value) }, onclick: () => onPick(value) }, h("span", { class: "radio", "aria-hidden": "true" }), text),
  );
  const group = h("div", { class: "opts", role: "radiogroup", "aria-label": label }, buttons);
  group.addEventListener("keydown", (event) => {
    const index = buttons.indexOf(document.activeElement);
    const step = event.key === "ArrowDown" || event.key === "ArrowRight" ? 1 : event.key === "ArrowUp" || event.key === "ArrowLeft" ? -1 : 0;
    if (!step || index < 0) return;
    event.preventDefault();
    const next = buttons[(index + step + buttons.length) % buttons.length];
    next.click();
    next.focus();
  });
  return { group, buttons };
}

function appPane() {
  const themes = [
    ["system", "Match the system"],
    ["light", "Light"],
    ["dark", "Dark"],
  ];
  const { group, buttons } = radioGroup("Appearance", themes, state.settings.theme, async (theme) => {
    state.settings = await invoke("set_theme", { theme });
    for (const button of buttons) {
      const on = button.dataset.value === theme;
      button.setAttribute("aria-checked", String(on));
      button.tabIndex = on ? 0 : -1;
    }
  });
  return [h("h2", { class: "t2", text: "App settings" }), h("h3", { class: "slabel", text: "Appearance" }), group];
}

function openLockAfter(opener) {
  openDialog(opener, (close) => {
    let choice = state.settings.lockAfter;
    const { group, buttons } = radioGroup("Lock after", LOCK_CHOICES, choice, (value) => {
      choice = value;
      for (const button of buttons) {
        const on = Number(button.dataset.value) === value;
        button.setAttribute("aria-checked", String(on));
        button.tabIndex = on ? 0 : -1;
      }
    });
    const done = async () => {
      state.settings = await invoke("set_lock_after", { seconds: choice });
      close(false);
      await openSettings("security");
    };
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "lock-title" },
      h("div", { class: "ptitle" }, h("h2", { id: "lock-title", text: "Lock after" }), h("button", { type: "button", "aria-label": "Cancel", onclick: () => close() }, kbd("Esc"))),
      h("div", { class: "pbody" }, group),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: done }, kbd("Enter"), "Done"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        done();
      }
    });
    return { node, focus: buttons.find((button) => button.getAttribute("aria-checked") === "true") };
  });
}

function cyclePane(backwards) {
  const panes = [...root.querySelectorAll("[data-pane]")];
  if (!panes.length) return;
  const current = panes.findIndex((pane) => pane.contains(document.activeElement));
  const next = panes[(current + (backwards ? -1 : 1) + panes.length) % panes.length];
  const target =
    next.dataset.pane === "list" && main
      ? main.list.querySelector(".drow.sel") ?? main.search
      : next.querySelector(".nav.on, button, input, [tabindex='0']") ?? next;
  if (target === next) next.tabIndex = -1;
  target.focus();
}

function onKey(event) {
  const ctrl = event.ctrlKey && !event.altKey && !event.metaKey;
  if (event.key === "Escape" && dialog) {
    event.preventDefault();
    const cancel = dialog.scrim.firstChild.cancel;
    if (cancel) cancel();
    else dialog.close();
    return;
  }
  if (dialog) return;
  const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
  const unlocked = Boolean(state.library) && (main || state.view === "settings");
  if (event.key === "F6") {
    event.preventDefault();
    return cyclePane(event.shiftKey);
  }
  if (!unlocked) return;
  if (ctrl && event.key.toLowerCase() === "l") {
    event.preventDefault();
    invoke("lock");
  } else if (ctrl && event.key === ",") {
    event.preventDefault();
    openSettings();
  } else if (event.key === "Escape" && state.view === "settings") {
    event.preventDefault();
    codes();
  } else if (!main) {
    return;
  } else if (ctrl && event.key.toLowerCase() === "k") {
    event.preventDefault();
    main.search.focus();
    main.search.select();
  } else if (ctrl && event.key.toLowerCase() === "n") {
    event.preventDefault();
    if (state.filter.kind !== "trash") openAdd(document.activeElement);
  } else if (ctrl && event.key.toLowerCase() === "d") {
    event.preventDefault();
    toggleFavourite(selectedRow());
  } else if (event.key === "F2") {
    event.preventDefault();
    openEdit(selectedRow(), document.activeElement);
  } else if (event.key === "Delete" && !typing) {
    event.preventDefault();
    confirmTrash(selectedRow(), document.activeElement);
  }
}

start();
