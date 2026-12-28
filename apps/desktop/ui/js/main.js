import { h, icon, kbd, mark, replace, svg, WINDOWS } from "./dom.js";
import { present, progress, settle } from "./stage.js";
import { applyTheme, invoke, listen, watchActivity } from "./ipc.js";
import { loadServiceIcons } from "./services.js";
import { Board, COPIED, codeNode, countdownNode, key, monogram, place, ref, rowNode, subtitle, title } from "./rows.js";
import { passwordField, recoveryKeyField, strengthMeter, unlockErrors } from "./forms.js";

const root = document.getElementById("app");
const announcer = document.getElementById("announce");
const board = new Board();
board.onCounter = () => paintDetail();
board.actions = true;
const LONG_DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric" });
const AND = new Intl.ListFormat("en-GB", { type: "conjunction" });
const SHORT_DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric" });
const KEYRING = WINDOWS ? "Windows Credential Manager" : "Desktop keyring";
const LOCK_CHOICES = [
  [0, "Immediately", "As soon as you switch to another window"],
  [30, "30 seconds"],
  [60, "1 minute"],
  [300, "5 minutes"],
  [900, "15 minutes"],
];

const state = {
  status: null,
  protection: null,
  settings: null,
  screenLockAvailable: false,
  library: null,
  rows: [],
  filter: { kind: "all" },
  query: "",
  selected: null,
  view: "codes",
  pane: "security",
  notice: null,
  screen: null,
  shortcut: null,
  version: null,
  sync: null,
  syncError: null,
  cloudLinked: null,
  cloudError: null,
  anchorDismissed: false,
  devices: null,
  devicesToast: null,
  resumeFailed: false,
  rotationAnnounced: false,
  recoveryLater: false,
};

let main = null;
let dialog = null;
let menu = null;
let toastTimer = null;
let pairing = null;
let pairingTimer = null;
let devicesToastTimer = null;
const DEFAULT_SERVER = "https://sync.lunarlabs.dev/astra";

function announce(text) {
  announcer.textContent = "";
  requestAnimationFrame(() => (announcer.textContent = text));
}

function column(...children) {
  const content = h("div", { class: "col" }, ...children);
  content.prepend(h("span", { class: "dock" }));
  return h("div", { class: "stage" }, content);
}

function setup(step, ...children) {
  const stage = column(...children);
  stage.classList.add("setup", step);
  return stage;
}

function show(...children) {
  state.screen = null;
  board.stop();
  main = null;
  closeMenu(false);
  closeDialog(false);
  present(root, h("div", { class: "wbody" }, ...children));
}

function errorLine(id, text) {
  return h("div", { class: "err", id, role: "alert", hidden: true }, icon("i-alert", false), text);
}

function say(line, text) {
  if (!line) return;
  line.hidden = !text;
  replace(line, text ? [icon("i-alert", false), text] : []);
}

function busy(button) {
  const timer = setTimeout(() => button.classList.add("busy"), 200);
  button.setAttribute("aria-busy", "true");
  return () => {
    clearTimeout(timer);
    button.classList.remove("busy");
    button.removeAttribute("aria-busy");
  };
}

function titleBar(id, text, onCancel) {
  return h("div", { class: "ptitle" }, h("h2", { id, text }), h("button", { class: "esc", type: "button", tabindex: "-1", "aria-label": "Cancel", onclick: onCancel }, kbd("Esc")));
}

function confirmDialog(opener, { id, title: heading, sentences, cancel, confirm }) {
  openDialog(opener, (close) => {
    const safe = h("button", { class: "btn sec d", type: "button", onclick: () => (cancel.run ? cancel.run(close) : close()) }, cancel.label);
    const act = h("button", { class: `btn ${confirm.danger ? "danger" : "pri"} d`, type: "button", onclick: () => confirm.run(close) }, confirm.label, confirm.key ? kbd("Enter") : null);
    const node = h(
      "div",
      { class: "pop", role: "alertdialog", "aria-modal": "true", "aria-labelledby": id, "aria-describedby": `${id}-body` },
      titleBar(id, heading, () => close()),
      h("div", { class: "pbody", id: `${id}-body` }, sentences.map((text) => h("p", { text })), h("div", { class: "dacts end" }, safe, act)),
    );
    return { node, focus: confirm.focus ? act : safe };
  });
}

async function refreshStatus() {
  state.status = await invoke("status");
  return state.status;
}

async function start() {
  [state.settings] = await Promise.all([applyTheme(), loadServiceIcons()]);
  watchActivity();
  await listen("astra://lock", ({ unlocked }) => {
    if (!unlocked && state.status?.unlocked) locked();
    else if (unlocked && state.screen === "unlock") route();
  });
  await listen("astra://pairing", ([id, phase]) => {
    if (pairing?.id !== id) return;
    if (phase === "receiving") {
      clearInterval(pairingTimer);
      pairing.modules = null;
      pairing.code = null;
      pairingStatus("Receiving your vaults", "Downloading encrypted vaults and verifying their integrity…");
    } else if (phase === "offline") {
      say(document.getElementById("pairing-network"), "Astra couldn't reach the sync server. Astra will keep checking until the QR code expires.");
    } else {
      say(document.getElementById("pairing-network"), "");
    }
  });
  await listen("astra://sync", async (result) => {
    state.syncError = result.Err ?? null;
    if (!state.syncError) state.resumeFailed = false;
    await refreshSync();
    const status = await refreshStatus();
    if (status.passwordReentry && state.screen !== "reentry") return route();
    if (!status.passwordReentry && state.screen !== "recovery" && recoveryDue(status)) return recoveryStep();
    if (state.view === "settings" && state.pane === "sync" && state.sync?.registered) {
      const current = document.querySelector(".sync-pane");
      if (current && !current.querySelector("[aria-busy=true]") && !current.contains(document.activeElement)) current.replaceWith(syncPane());
    }
    if (main && !dialog && !menu) {
      try {
        await loadRows();
      } catch (error) {
        if (lost(error)) return;
        throw error;
      }
      if (main && !dialog && !menu) {
        paintList();
        paintDetail();
      }
    }
    paintSyncNotice();
  });
  await listen("astra://closing", () => keepRunningNotice());
  await listen("astra://navigate", (place) => {
    if (place === "settings" && main) openSettings();
  });
  window.addEventListener("keydown", onKey);
  window.addEventListener("focusin", () => paintHints());
  window.addEventListener("contextmenu", (event) => {
    if (!(event.target instanceof HTMLInputElement)) event.preventDefault();
  });
  window.addEventListener("pointerdown", (event) => {
    if (menu && !menu.node.contains(event.target)) closeMenu(false);
  }, true);
  await route();
}

async function route() {
  let status;
  try {
    status = await refreshStatus();
  } catch (code) {
    state.sync = null;
    state.syncError = null;
    state.cloudLinked = null;
    if (code === "damaged" || code === "rollback") return damagedScreen(code);
    return unreadableScreen();
  }
  if (!status.exists) return welcome();
  if (status.unsupported) {
    state.sync = null;
    state.syncError = null;
    state.cloudLinked = null;
    return unsupportedVaultScreen();
  }
  if (!status.unlocked) {
    state.recoveryLater = false;
    state.sync = null;
    state.syncError = null;
    state.cloudLinked = null;
    return unlockScreen();
  }
  state.protection = status.protection;
  if (status.passwordReentry) {
    if (state.screen === "reentry" && dialog) return;
    show(column(h("h1", { class: "t1", text: "Set a master password" })));
    state.screen = "reentry";
    return openSetPassword(document.activeElement, true);
  }
  await refreshSync();
  if (recoveryDue(status)) return recoveryStep();
  return codes();
}

function unsupportedVaultScreen() {
  const err = errorLine("unsupported-vault-error");
  const erase = h("button", {
    class: "btn danger d",
    type: "button",
    onclick: () => confirmDialog(erase, {
      id: "erase-vault",
      title: "Erase this vault?",
      sentences: ["This permanently deletes the vault and device key on this computer so you can create a new vault. This can't be undone."],
      cancel: { label: "Cancel" },
      confirm: {
        label: "Erase vault",
        danger: true,
        run: async (close) => {
          close();
          try {
            await invoke("reset_unsupported_vault");
            await route();
          } catch {
            say(err, "Astra couldn't erase the vault. Try again.");
          }
        },
      },
    }),
  }, "Erase vault and start over");
  show(column(
    h("h1", { class: "t1", text: "This vault uses an unsupported format" }),
    h("p", { text: "This vault was created with a different version of Astra and can't be opened by this build. Your vault file hasn't been changed." }),
    h("p", { class: "sub", text: "If this vault holds accounts you need, install the version of Astra that created it first. If it only has test accounts, you can erase it and start fresh." }),
    err,
    erase,
  ));
  erase.focus();
}

function locked() {
  state.status = { ...state.status, unlocked: false };
  state.recoveryLater = false;
  state.sync = null;
  state.syncError = null;
  state.cloudLinked = null;
  state.cloudError = null;
  state.anchorDismissed = false;
  state.rows = [];
  state.library = null;
  state.selected = null;
  route();
}

function welcome(resume = null) {
  const create = h("button", { class: "btn pri d", type: "button", onclick: resume ?? (() => passwordStep()) }, "Create your vault");
  const stage = setup("welcome",
    h("h1", { class: "display", text: "Astra" }),
    h("p", { class: "tagline", text: "Your identity. Without boundaries." }),
    create,
    button("Pair with another device", () => startPairing(), "txt"),
    h("p", { class: "promise", text: "Sign-in codes in an encrypted vault. Create a vault on this computer, or pair with a device that already uses Astra." }),
  );
  show(stage);
  create.focus({ focusVisible: false });
}

function passwordStep(receive = null) {
  const optional = state.status.keyring;
  const first = passwordField("Master password", "create-password");
  const again = passwordField("Type it again", "create-again");
  const meter = strengthMeter();
  const weak = errorLine("create-weak", "Use at least 8 characters with 5 different characters.");
  const mismatch = errorLine("create-mismatch", "These don't match. Type the same password in both fields.");
  first.input.setAttribute("aria-describedby", "create-weak");
  again.input.setAttribute("aria-describedby", "create-mismatch");
  const submit = h("button", { class: "btn pri d", type: "button", disabled: true }, optional ? "Set master password" : receive ? "Save and continue" : "Create vault", kbd("Enter"));
  const skip = optional ? h("button", { class: "btn txt d skip", type: "button" }, "Skip") : null;
  const back = button("Back", () => {
    if (working) return;
    if (receive) return cancelPairing();
    first.hide();
    again.hide();
    welcome(() => {
      show(stage);
      check();
      first.input.focus();
    });
  }, "txt");
  back.classList.add("back");
  const header = h("div", { class: "nbar" }, back, skip);
  let strength = "weak";
  let working = false;
  const check = async () => {
    const value = first.input.value;
    submit.disabled = true;
    const result = value ? await invoke("password_strength", { password: value }) : "weak";
    if (value !== first.input.value || !first.input.isConnected) return;
    strength = result;
    settle(value ? strength : null);
    meter.paint(first.input.value ? strength : null);
    const isWeak = first.input.value.length > 0 && strength === "weak";
    weak.hidden = !isWeak;
    first.field.classList.toggle("bad", isWeak);
    first.input.setAttribute("aria-invalid", String(isWeak));
    const differs = again.input.value.length > 0 && again.input.value !== first.input.value;
    mismatch.hidden = !differs;
    again.field.classList.toggle("bad", differs);
    again.input.setAttribute("aria-invalid", String(differs));
    submit.disabled = working || strength === "weak" || first.input.value !== again.input.value;
  };
  first.input.addEventListener("input", check);
  again.input.addEventListener("input", check);
  const create = async (password, button) => {
    if (working) return;
    if (receive) {
      first.input.value = "";
      again.input.value = "";
      return receive(password);
    }
    working = true;
    submit.disabled = true;
    back.disabled = true;
    if (skip) skip.disabled = true;
    const done = busy(button);
    try {
      state.protection = await invoke("create_vault", { password });
      first.input.value = "";
      again.input.value = "";
      await refreshStatus();
      await recoveryStep();
    } catch (error) {
      done();
      working = false;
      back.disabled = false;
      if (skip) skip.disabled = false;
      if (error === "exists" || error === "locked") return route();
      weak.hidden = error !== "weakPassword";
      await check();
      if (error !== "weakPassword") announce("Astra couldn't create the vault.");
    }
  };
  submit.addEventListener("click", () => create(first.input.value, submit));
  skip?.addEventListener("click", () => create(null, skip));
  const onEnter = (event) => {
    if (event.key !== "Enter" || event.isComposing) return;
    event.preventDefault();
    if (!submit.disabled) create(first.input.value, submit);
    else if (event.target === first.input && !working) again.input.focus();
  };
  first.input.addEventListener("keydown", onEnter);
  again.input.addEventListener("keydown", onEnter);
  const stage = setup("password",
    header,
    h("h1", { class: "t1", text: optional ? "Add a master password?" : "Set a master password" }),
    h("p", { text: optional
      ? "It's optional. With one, Astra asks for it every time you unlock on this computer. Without one, anyone signed in to this computer account can open Astra."
      : `${WINDOWS ? "Astra can't use Windows Credential Manager on this computer" : "This computer has no keyring Astra can use"}, so the vault is locked with a master password. You'll type it each time Astra opens.` }),
    h("div", { class: "password-label" }, first.label, meter.node),
    first.field, weak, again.label, again.field, mismatch,
    optional ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Nobody can reset it" }), "Not Astra, not Scala Studios. It doesn't bring back a lost vault either.")) : null,
    submit,
    optional ? null : h("span", { class: "cap", text: "Protection on this computer: Password only" }),
    receive ? null : progress(1),
  );
  show(stage);
  first.input.focus();
}

function recoveryDue(status) {
  return status.recoveryPending && (status.recoveryReplacement || !state.recoveryLater);
}

async function recoveryStep() {
  const groups = await invoke("take_recovery_key");
  if (!groups) return ready(false);
  const replacement = state.status.recoveryReplacement === true;
  if (!replacement) await refreshSync();
  const revoked = !replacement && state.sync?.registered === true;
  const onboarding = !replacement && !revoked;
  const keyNode = h("div", { class: "rkey", role: "group", "aria-label": "Recovery Key" }, groups.map((group) => h("span", { text: group })));
  const password = replacement && state.status.password ? passwordField("Master password", "save-recovery-password") : null;
  const error = errorLine("save-recovery-error");
  const later = () => {
    state.recoveryLater = true;
    keyNode.replaceChildren();
    return codes();
  };
  const cancel = replacement ? button("Cancel", () => finish(false), "txt") : revoked ? button("Not now", later, "txt") : null;
  let working = false;
  let saved = false;
  const box = h("button", { class: "crow", type: "button", role: "checkbox", "aria-checked": "false" }, h("span", { class: "check", "aria-hidden": "true" }, icon("i-check")), "I've saved it somewhere safe");
  const next = h("button", { class: "btn pri d", type: "button", disabled: true }, "Continue");
  box.addEventListener("click", () => {
    saved = !saved;
    box.setAttribute("aria-checked", String(saved));
    next.disabled = !saved;
  });
  const finish = async (kept) => {
    if (working) return;
    working = true;
    if (cancel) cancel.disabled = true;
    const done = busy(next);
    try {
      if (replacement) {
        await invoke("finish_recovery_replacement", { saved: kept, password: kept ? password?.input.value ?? null : null });
      } else {
        await invoke("finish_recovery_key", { saved: kept });
      }
    } catch (code) {
      if (password) password.input.value = "";
      await refreshStatus();
      if (!state.status.unlocked || !state.status.recoveryPending) return route();
      say(error, code === "wrongPassword" || code === "passwordRequired"
        ? "Enter your current master password to confirm the saved key."
        : replacement
          ? "The Recovery Key hasn't changed. Check your connection and try again."
          : "Astra couldn't confirm the key. Try again.");
      working = false;
      if (cancel) cancel.disabled = false;
      done();
      return;
    }
    if (password) password.input.value = "";
    keyNode.replaceChildren();
    await refreshStatus();
    if (!onboarding) return route();
    ready(kept);
  };
  next.addEventListener("click", () => finish(true));
  const copied = h("span", { class: "help", role: "status" });
  const copy = h("button", { class: "btn sec d start", type: "button" }, icon("i-copy"), "Copy");
  copy.addEventListener("click", async () => {
    const seconds = await invoke("copy_recovery_key");
    copied.textContent = COPIED(seconds);
  });
  const skip = h("button", { class: "btn txt d skip", type: "button" }, "Skip");
  skip.addEventListener("click", () =>
    confirmDialog(skip, {
      id: "skip-title",
      title: "Skip the Recovery Key?",
      sentences: [
        state.status.password
          ? "If you forget your master password and have no Recovery Key, Astra can't open this vault. Scala Studios can't either."
          : "If this computer loses its key and you have no Recovery Key, Astra can't open this vault. Scala Studios can't either.",
        "Without the key you can't set a master password later.",
      ],
      cancel: { label: "Skip anyway", run: (close) => { close(false); finish(false); } },
      confirm: { label: "Save the key", key: true, focus: true, run: (close) => close() },
    }),
  );
  show(
    setup("recovery",
      onboarding ? h("div", { class: "nbar" }, skip) : null,
      h("h1", { class: "t1", text: revoked ? "Save your new Recovery Key" : "Save your Recovery Key" }),
      h("p", { text: revoked ? "Revoking a device replaced your Recovery Key. The previous key no longer opens this vault. Astra shows the new key each time you unlock, until you confirm you've saved it. Then Astra deletes its copy and can't show the key again." : replacement ? "Save this key to recover your vault. It replaces your previous Recovery Key." : "It opens this vault if this computer loses its key. Astra keeps a copy in this vault and shows it each time you unlock, until you confirm you've saved it or skip. Then Astra deletes its copy and can't show the key again." }),
      h("div", { class: "paper" }, keyNode, h("div", { class: "stub" }, copy, copied)),
      onboarding ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "It doesn't replace a lost computer" }), "This vault lives only on this computer. The key has nothing else to open.")) : null,
      box,
      password?.label, password?.field, error, cancel,
      next,
      onboarding ? progress(2) : null,
    ),
  );
  state.screen = "recovery";
  copy.focus();
}

function protectionLabel(protection) {
  return protection === "desktopKeyring" ? KEYRING : "Password only";
}

function ready(kept) {
  const status = state.status;
  const add = h("button", { class: "btn pri d", type: "button" }, "Add your first account", kbd("Enter"));
  add.addEventListener("click", async () => {
    await codes("first");
    openAdd(null);
  });
  show(
    setup("complete",
      h("h1", { class: "t1", text: "Your vault is ready" }),
      h("p", { text: "It lives only on this computer. No account was created." }),
      h(
        "dl",
        { class: "meta w" },
        syncFact("Protection on this computer", protectionLabel(state.protection)),
        syncFact("Unlock", status.password ? "Your master password" : "No master password"),
        syncFact("Recovery Key", kept ? "Saved today" : "Not saved"),
      ),
      status.password
        ? null
        : h("span", {
            class: "help",
            text: kept
              ? "Anyone signed in to this computer account can open Astra. Set a master password in Settings to stop a person at this computer from opening it. A master password doesn't stop a program running in this account."
              : "Anyone signed in to this computer account can open Astra. Setting a master password needs a saved Recovery Key, and this vault has none.",
          }),
      add,
    ),
  );
  add.focus();
}

function unlockScreen(error = null) {
  const status = state.status;
  if (!status.password && !status.keyring) return keyMissingScreen();
  const notice =
    state.notice === "stale"
      ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Astra changed in another window" }), "Unlock again to see the latest."))
      : state.notice === "cloudLocked"
        ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Moonstead sign-in was cancelled" }), "Astra locked while you were in the browser. Unlock, then try again."))
        : null;
  const submit = h("button", { class: "btn pri d", type: "button" }, "Unlock", kbd("Enter"));
  const field = status.password ? passwordField("Master password", "unlock-password") : null;
  const message = h("div", { class: "err", id: "unlock-error", role: "alert", hidden: true });
  const fail = (code) => {
    say(message, unlockErrors.words(code));
    field?.field.classList.toggle("bad", code === "wrongPassword");
    field?.input.setAttribute("aria-invalid", String(code === "wrongPassword"));
    field?.input.focus();
  };
  let done = null;
  const run = async () => {
    if (done) return;
    done = busy(submit);
    state.screen = "unlocking";
    try {
      state.protection = await invoke("unlock", { password: field ? field.input.value : null });
      state.notice = null;
      if (field) field.input.value = "";
      await route();
    } catch (code) {
      done();
      done = null;
      state.screen = "unlock";
      if (code === "keyMissing") return keyMissingScreen();
      if (code === "keyring") return keyringScreen();
      if (code === "damaged" || code === "rollback") return damagedScreen(code);
      if (code === "locked") return route();
      fail(code);
    }
  };
  submit.addEventListener("click", run);
  field?.input.addEventListener("keydown", (event) => event.key === "Enter" && run());
  if (field) field.input.setAttribute("aria-describedby", "unlock-error");
  const stage = column(
    h("h1", { class: "t1", text: "Vault locked" }),
    notice,
    notice ? null : h("p", { text: field ? "Enter your master password to see your codes." : "Unlock to see your codes." }),
    field?.label,
    field?.field,
    message,
    submit,
    field ? h("button", { class: "btn txt d", type: "button", onclick: (event) => openForgot(event.currentTarget) }, "Forgot your master password?") : null,
  );
  stage.classList.add("unlock");
  show(stage);
  state.screen = "unlock";
  if (error) fail(error);
  (field?.input ?? submit).focus();
}

function keyMissingScreen() {
  const key = recoveryKeyField("recovery-key", "recovery-help recovery-error");
  const message = errorLine("recovery-error", "");
  const submit = h("button", { class: "btn pri d", type: "button" }, "Use your Recovery Key", kbd("Enter"));
  const password = state.status.password ? h("button", { class: "btn sec d", type: "button", onclick: () => unlockScreen() }, "Use your master password") : null;
  let done = null;
  const run = async () => {
    if (done || !key.input.value.trim()) return key.input.focus();
    done = busy(submit);
    state.screen = "unlocking";
    try {
      state.protection = await invoke("unlock_with_recovery_key", { recoveryKey: key.input.value });
      key.clear();
      await route();
    } catch (code) {
      done();
      done = null;
      state.screen = "unlock";
      if (code === "locked") return route();
      say(message, unlockErrors.words(code));
      key.bad(true);
      key.input.focus();
    }
  };
  key.input.addEventListener("input", () => {
    key.bad(false);
    say(message, null);
  });
  submit.addEventListener("click", run);
  key.input.addEventListener("keydown", (event) => event.key === "Enter" && run());
  show(
    column(
      h("h1", { class: "t1", text: "Vault locked" }),
      unlockErrors.keyMissing(),
      key.label,
      key.box,
      key.field,
      message,
      h("span", { class: "help", id: "recovery-help", text: "Capitals, spaces and hyphens don't matter. Astra reads I and L as 1, and O as 0." }),
      h("p", {
        class: "help",
        text: state.status.password
          ? "Without your master password or your Recovery Key, Astra can't open this vault. Scala Studios can't either."
          : "Without your Recovery Key, Astra can't open this vault. Scala Studios can't either.",
      }),
      submit,
      password,
    ),
  );
  state.screen = "unlock";
  key.input.focus();
}

function keyringScreen() {
  const retry = h("button", { class: "btn pri d", type: "button" }, "Try again", kbd("Enter"));
  retry.addEventListener("click", async () => {
    if (state.status.password) return unlockScreen();
    const done = busy(retry);
    state.screen = "unlocking";
    try {
      state.protection = await invoke("unlock", { password: null });
      await route();
    } catch (code) {
      done();
      state.screen = "unlock";
      if (code === "keyMissing") return keyMissingScreen();
      if (code === "damaged" || code === "rollback") return damagedScreen(code);
      if (code === "locked") return route();
      retry.focus();
    }
  });
  show(column(h("h1", { class: "t1", text: "Vault locked" }), unlockErrors.keyring(), retry));
  state.screen = "unlock";
  retry.focus();
}

function unreadableScreen() {
  const retry = h("button", { class: "btn pri d", type: "button", onclick: () => route() }, "Try again", kbd("Enter"));
  const quit = h("button", { class: "btn sec d start", type: "button", onclick: () => invoke("quit") }, "Quit Astra", kbd("Ctrl Q"));
  const notice = h("div", { class: "warnbox", role: "alert" }, icon("i-alert", false), unlockErrors.words("storage"));
  show(column(h("h1", { class: "t1", text: "Vault locked" }), notice, retry, quit));
  retry.focus();
}

function damagedScreen(error = "damaged") {
  const quit = h("button", { class: "btn sec d start", type: "button", onclick: () => invoke("quit") }, "Quit Astra", kbd("Ctrl Q"));
  const notice = error === "rollback"
    ? h("div", { class: "warnbox bad", role: "alert" }, icon("i-alert", false), "This vault file doesn’t match Astra’s last saved check. Astra didn’t open it.")
    : unlockErrors.damaged();
  show(column(h("h1", { class: "t1", text: "Vault locked" }), notice, quit));
  quit.focus();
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

function navButton(label, iconName, count, filter, className = "nav", items = null) {
  const on = state.view === "codes" && filter && sameFilter(state.filter, filter);
  const node = h(
    "button",
    {
      class: on ? `${className} on` : className,
      type: "button",
      "aria-current": on ? "page" : null,
      "aria-label": count === null ? null : `${label}, ${count} ${count === 1 ? "account" : "accounts"}`,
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
  if (!items) return node;
  const more = h("button", { class: "nmore", type: "button", "aria-label": `More actions for ${label}`, "aria-haspopup": "menu" }, icon("i-more"));
  const open = (opener) => openMenu(opener, node, label, items());
  node.openMenu = () => open(node);
  more.openMenu = () => open(more);
  more.addEventListener("click", () => open(more));
  node.setAttribute("aria-describedby", "nav-actions");
  node.addEventListener("contextmenu", (event) => {
    event.preventDefault();
    open(node);
  });
  if (filter.kind === "folder") {
    const vault = state.library.vaults.find((candidate) => candidate.id === filter.vault);
    const folder = vault?.folders.find((candidate) => candidate.id === filter.folder);
    node.folderKeys = more.folderKeys = {
      F2: () => openFolderForm(vault, folder, null, document.activeElement),
      Delete: () => confirmDeleteFolder(vault, folder, document.activeElement),
    };
  }
  return h("div", { class: ["nrow", filter.kind === "folder" && "fold", on && "on"].filter(Boolean).join(" ") }, node, more);
}

function vaultMenu(vault) {
  return [{ label: "New folder", run: (opener) => openFolderForm(vault, null, null, opener) }];
}

function folderMenu(vault, folder) {
  return [
    folder.parent ? null : { label: "New folder inside", run: (opener) => openFolderForm(vault, null, folder, opener) },
    { label: "Rename", key: "F2", run: (opener) => openFolderForm(vault, folder, null, opener) },
    "-",
    { label: "Delete folder", key: "Delete", danger: true, run: (opener) => confirmDeleteFolder(vault, folder, opener) },
  ].filter(Boolean);
}

function sidebar() {
  const library = state.library;
  const settingsOn = state.view === "settings";
  const vaults = library.vaults.flatMap((vault) => {
    const top = vault.folders.filter((folder) => !folder.parent);
    return [
      navButton(vault.name, "i-person", vault.count, { kind: "vault", vault: vault.id }, "nav v", () => vaultMenu(vault)),
      ...top.flatMap((folder) => [
        navButton(folder.name, null, folder.count, { kind: "folder", vault: vault.id, folder: folder.id }, "nav f", () => folderMenu(vault, folder)),
        ...vault.folders
          .filter((child) => child.parent === folder.id)
          .map((child) => navButton(child.name, null, child.count, { kind: "folder", vault: vault.id, folder: child.id }, "nav f2", () => folderMenu(vault, child))),
      ]),
    ];
  });
  return h(
    "nav",
    { class: "side", "aria-label": "Vaults", "data-pane": "side" },
    h("div", { class: "brand" }, h("span", { class: "dock" }), h("span", { text: "Astra" })),
    h("span", { id: "nav-actions", hidden: true, text: "Actions available" }),
    navButton("All vaults", "i-all", library.all, { kind: "all" }),
    navButton("Favourites", "i-mark", library.favourites, { kind: "favourites" }),
    h("span", { class: "slabel", text: "Your vaults" }),
    vaults,
    h("span", { class: "sep" }),
    h("span", { class: "grow" }),
    navButton("Trash", "i-trash", library.trash, { kind: "trash" }),
    h("button", { class: settingsOn ? "nav on" : "nav", type: "button", "aria-current": settingsOn ? "page" : null, onclick: () => openSettings() }, icon("i-tune"), h("span", { class: "l", text: "Settings" })),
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

function listHints() {
  if (menu) {
    return [
      [["↑", "↓"], "Move"],
      [["Enter"], "Choose"],
      [["Esc"], "Close the menu"],
    ];
  }
  const focused = document.activeElement;
  if (focused?.classList.contains("nav") && focused.closest(".side")) {
    return [[["Enter"], "Open"], focused.openMenu ? [["Shift F10"], "Folder menu"] : null, [["Ctrl K"], "Search"]].filter(Boolean);
  }
  if (selectedRow()?.trashed || (state.filter.kind === "trash" && !selectedRow())) {
    return [
      [["↑", "↓"], "Move"],
      [["Enter"], "Restore"],
      [["Ctrl K"], "Search"],
    ];
  }
  if (!state.library.all) {
    return [
      [["Ctrl N"], "Add account"],
      [["Ctrl ,"], "Settings"],
      [["Ctrl L"], "Lock"],
    ];
  }
  const row = selectedRow();
  return [
    [["↑", "↓"], "Move"],
    [["Enter"], row && hidden(row) ? "Next code" : "Copy code"],
    [["Shift F10"], "Row menu"],
    [["Ctrl /"], "All shortcuts"],
  ];
}

function paintHints() {
  if (main) main.hints.replaceWith((main.hints = hints(listHints())));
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
  closeMenu(false);
  closeDialog(false);
  const search = h("input", {
    type: "text",
    role: "searchbox",
    "aria-label": "Search all vaults",
    placeholder: "Search all vaults",
    spellcheck: "false",
    autocomplete: "off",
  });
  search.value = state.query;
  search.addEventListener("input", async () => {
    state.query = search.value;
    state.selected = null;
    await renderList();
  });
  search.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusSelected();
    } else if (event.key === "Enter") {
      event.preventDefault();
      primary(selectedRow());
    } else if (event.key === "Escape" && search.value) {
      event.preventDefault();
      event.stopPropagation();
      search.value = "";
      state.query = "";
      state.selected = null;
      renderList();
    }
  });
  const meta = h("div", { class: "lmeta", "aria-live": "polite" });
  const empty = h("div", { class: "center", hidden: true });
  const list = h("ul", { class: "list", role: "list", "aria-label": "Accounts" });
  list.addEventListener("keydown", onListKey);
  const add = h("button", { class: "addrow", type: "button", onclick: (event) => openAdd(event.currentTarget) }, icon("i-plus"), "Add account", kbd("Ctrl N"));
  const detail = h("section", { class: "dpane", "aria-label": "Selected account", "data-pane": "detail" });
  const syncNotice = h("div", { id: "sync-notice" });
  const lpane = h(
    "section",
    { class: "lpane", "aria-label": "Account list", "data-pane": "list" },
    h("header", { class: "list-head" }, h("h1", { class: "t1", text: state.filter.kind === "trash" ? "Trash" : "Codes" }), state.filter.kind === "trash" ? null : add),
    syncNotice,
    h("label", { class: "dsearch" }, icon("i-search"), search, kbd("Ctrl K")),
    meta,
    state.filter.kind === "trash"
      ? h("div", { class: "warnbox info" }, icon("i-info", false), h("span", {}, h("b", { text: "Accounts in Trash make no codes" }), "Restore one to use it again. Astra never empties Trash by itself."))
      : null,
    empty,
    list,
  );
  const bar = hints([]);
  present(root, h("div", { class: "wbody" }, sidebar(), lpane, detail), bar);
  main = { search, meta, empty, list, detail, toast: null, hints: bar };
  paintSyncNotice();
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

function constellation() {
  const drawing = svg("svg", { class: "sky", viewBox: "0 0 160 104", width: "160", height: "104", "aria-hidden": "true" });
  drawing.append(
    svg("path", { class: "k1", d: "M22 78L58 60M104 44L138 78", "stroke-dasharray": "2 6" }),
    svg("circle", { class: "k2", cx: "22", cy: "78", r: "3" }),
    svg("circle", { class: "k2", cx: "138", cy: "78", r: "3" }),
  );
  const star = mark(48);
  star.setAttribute("x", "56");
  star.setAttribute("y", "12");
  drawing.append(star);
  return drawing;
}

function emptyState() {
  if (state.library.all || state.filter.kind !== "all" || state.query) {
    return [h("p", { class: "help", text: state.query.trim() ? "No accounts match." : "No accounts here." })];
  }
  const add = h("button", { class: "btn pri d", type: "button", onclick: (event) => openAdd(event.currentTarget) }, "Add your first account");
  return [
    constellation(),
    h("h2", { class: "t2", text: "No accounts yet" }),
    h("p", { text: "When a site offers two-step sign-in, it shows a QR code and a setup key. Paste the key or its link and Astra starts making codes for that account." }),
    add,
  ];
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
      onCopy: (selected) => primary(selected),
      onFocus: (node) => board.speak(row, node),
      onMenu: row.trashed ? null : (selected, node) => {
        select(selected, node);
        rowMenu(selected, node);
      },
    });
    if (!row.trashed) parts.node.openMenu = () => rowMenu(row, parts.node);
    if (key(row) === state.selected) parts.node.classList.add("sel");
    board.track(row, parts);
    return parts.node;
  });
  main.detail.classList.toggle("vacant", !nodes.length);
  main.list.hidden = !nodes.length;
  main.empty.hidden = Boolean(nodes.length);
  replace(main.list, nodes);
  replace(main.empty, nodes.length ? [] : emptyState());
  const selected = main.list.querySelector(".drow.sel");
  if (selected) selected.tabIndex = 0;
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
  if (event.altKey) return;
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
    primary(selectedRow());
  }
}

function formatAdded(seconds) {
  return LONG_DAY.format(new Date(seconds * 1000));
}

function newCode(row) {
  return row.period ? `Every ${row.period} seconds` : "Each time you ask for one";
}

function hidden(row) {
  return !row.period && !row.trashed && !board.latest.get(key(row));
}

function paintDetail() {
  if (!main) return;
  const row = selectedRow();
  const toast = main.toast;
  paintHints();
  if (!row) {
    replace(main.detail, h("span", { class: "grow" }), toast);
    return;
  }
  const code = codeNode();
  const countdown = countdownNode();
  const counter = !row.period;
  const actions = row.trashed
    ? [
        h("button", { class: "btn pri d", type: "button", onclick: () => restore(row) }, "Restore", kbd("Enter")),
        h("button", { class: "btn sec d", type: "button", onclick: (event) => confirmDeleteForever(row, event.currentTarget) }, "Delete forever"),
      ]
    : [
        hidden(row)
          ? h("button", { class: "btn pri d", type: "button", onclick: () => primary(row) }, "Next code", kbd("Enter"))
          : h("button", { class: "btn pri d", type: "button", onclick: () => copy(row) }, "Copy code", kbd("Enter")),
        counter && !hidden(row)
          ? h("button", { class: "btn sec d", type: "button", onclick: () => nextCode(row) }, "Next code")
          : h("button", { class: "btn sec d", type: "button", onclick: (event) => openEdit(row, event.currentTarget) }, "Edit"),
        h("button", { class: "btn sec d more", type: "button", "aria-label": "More actions", "aria-haspopup": "menu", onclick: (event) => rowMenu(row, event.currentTarget) }, icon("i-more")),
      ];
  replace(
    main.detail,
    h(
      "div",
      { class: "dhead" },
      monogram(row),
      h("span", {}, h("h2", { class: "t2", text: title(row) }), subtitle(row) ? h("span", { class: "rsub", text: subtitle(row) }) : null),
    ),
    row.trashed ? null : h("div", { class: "dcode" }, code, countdown),
    h("div", { class: "dacts" }, actions),
    h(
      "dl",
      { class: "meta" },
      row.trashed ? h("div", {}, h("dt", { text: "Name" }), h("dd", { text: title(row) })) : null,
      row.trashed || row.account !== subtitle(row) ? h("div", {}, h("dt", { text: "Account" }), h("dd", { text: row.account })) : null,
      row.differentKey ? h("div", {}, h("dt", { text: "Marker" }), h("dd", { class: "flag" }, "Same account, different key")) : null,
      row.trashed
        ? [
            h("div", {}, h("dt", { text: "Restores to" }), h("dd", { text: place(row) })),
            h("div", {}, h("dt", { text: "Deleted" }), h("dd", { text: formatAdded(row.trashedAt) })),
          ]
        : [
            h("div", {}, h("dt", { text: "Vault" }), h("dd", { text: row.vaultName })),
            h("div", {}, h("dt", { text: "Folder" }), h("dd", { text: row.folderName ?? "No folder" })),
            h("div", {}, h("dt", { text: "New code" }), h("dd", { text: newCode(row) })),
          ],
      h("div", {}, h("dt", { text: "Added" }), h("dd", { text: formatAdded(row.added) })),
    ),
    h("span", { class: "grow" }),
    toast,
  );
  board.track(row, { code, countdown });
}

function showToast(text, good = true) {
  if (!main) return announce(text);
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

async function nextCode(row) {
  if (!row || row.trashed || row.period) return;
  try {
    const seconds = await invoke("next_code", { entry: ref(row) });
    await board.tick();
    showToast(COPIED(seconds));
  } catch (error) {
    if (error === "locked") route();
  }
}

async function primary(row) {
  if (!row) return;
  if (row.trashed) return restore(row);
  if (row.period) return copy(row);
  try {
    const seconds = await invoke("copy_code", { entry: ref(row) });
    showToast(COPIED(seconds));
  } catch (error) {
    if (error === "codeHidden") return nextCode(row);
    if (error === "locked") route();
  }
}


async function toggleFavourite(row) {
  if (!row || row.trashed) return;
  try {
    await invoke("set_favourite", { entry: ref(row), favourite: !row.favourite });
  } catch (code) {
    if (lost(code) || held(code)) return;
    throw code;
  }
  await renderList();
  showToast(row.favourite ? `${title(row)} removed from Favourites.` : `${title(row)} added to Favourites.`);
}

async function restore(row) {
  try {
    await invoke("restore", { entry: ref(row) });
  } catch (code) {
    if (lost(code) || held(code)) return;
    throw code;
  }
  state.selected = null;
  await renderList();
  showToast(`${title(row)} restored to ${place(row)}.`);
}

function closeDialog(restoreFocus = true) {
  if (!dialog) return;
  const { scrim, opener, cleanup } = dialog;
  dialog = null;
  cleanup?.();
  scrim.remove();
  for (const child of root.children) child.inert = false;
  if (restoreFocus && opener?.isConnected) opener.focus();
  else if (restoreFocus) main?.search.focus();
}

function openDialog(opener, build) {
  closeDialog(false);
  const close = (restoreFocus = true) => closeDialog(restoreFocus);
  const { node, focus, cleanup } = build(close);
  const scrim = h("div", { class: "scrim" }, node);
  for (const child of root.children) child.inert = true;
  root.append(scrim);
  dialog = { scrim, opener, close, cleanup };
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
  const label = h("label", { class: "flabel", for: id, text: labelText });
  const field = h("div", { class: "dfield" }, input);
  return { input, label, field, node: h("span", {}, label, field) };
}

function defaultPlace() {
  const personal = state.library.vaults.find((vault) => vault.personal) ?? state.library.vaults[0];
  if (state.filter.kind === "vault") return { vault: state.filter.vault, folder: null };
  if (state.filter.kind === "folder") return { vault: state.filter.vault, folder: state.filter.folder };
  return { vault: personal.id, folder: null };
}

function openAdd(opener) {
  if (!main || dialog) return;
  const inline = !opener && !state.library.all;
  const build = (close) => {
    const setup = h("input", { id: "add-setup", type: "text", spellcheck: "false", autocomplete: "off", "aria-describedby": "add-help add-error" });
    const setupField = h("div", { class: "dfield keyf" }, setup);
    const error = h("div", { class: "err", id: "add-error", role: "alert", hidden: true });
    const service = textField("Service", "add-service");
    const account = textField("Account", "add-account", "", { "aria-describedby": "add-error" });
    const help = h("span", { class: "help", id: "add-help", text: "Paste the key or the link the site shows near its QR code." });
    const where = defaultPlace();
    const saveTo = h("select", { id: "add-place" }, placeOptions(where.vault, where.folder));
    const submit = h("button", { type: "button", class: inline ? "btn pri d" : null }, inline ? "Add account" : [kbd("Enter"), "Add account"]);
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
        help.textContent = preview.link
          ? "Paste the key or the link the site shows near its QR code."
          : "Time-based, 6 digits, a new code every 30 seconds. If the site says otherwise, paste its otpauth link instead.";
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
      clearTimeout(timer);
      setup.value = "";
      close();
    };
    const send = async (secondAccount = false) => {
      clearTimeout(timer);
      await inspect();
      if (!setup.isConnected) return;
      if (!valid) return setup.focus();
      if (!account.input.value.trim()) {
        say("Add the account, such as your email address or username on the site.");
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
        if (held(code, say)) return;
        return say(code === "invalidAccount" ? "The service or account has characters Astra can't keep." : "Nothing was added.");
      }
      if (!setup.isConnected) return;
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
      { class: inline ? "first-account" : "pop", role: inline ? "form" : "dialog", "aria-modal": inline ? null : "true", "aria-labelledby": "add-title" },
      inline ? h("h2", { id: "add-title", class: "t1", text: "Add your first account" }) : titleBar("add-title", "Add account", finish),
      h(
        "div",
        { class: "pbody" },
        h("label", { class: "flabel", for: "add-setup", text: "Setup key or otpauth link" }),
        setupField,
        error,
        help,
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
    return { node, focus: setup, cleanup: () => { clearTimeout(timer); setup.value = ""; } };
  };
  if (!inline) return openDialog(opener, build);
  const { node, focus } = build((restore = true) => {
    if (!restore) return;
    paintList();
    main.search.focus();
  });
  replace(main.empty, node);
  focus.focus();
}

function inTrash(label, existing, finish) {
  confirmDialog(main.search, {
    id: "trash-match",
    title: "This account is in Trash",
    sentences: [`${label} is already in Astra, in Trash. Nothing was added.`, `Restore it to ${existing.place} to use it again.`],
    cancel: { label: "Cancel", run: (close) => { close(); finish(); } },
    confirm: {
      label: "Restore it",
      run: async (close) => {
        close(false);
        finish();
        try {
          await invoke("restore", { entry: { vault: existing.vault, id: existing.id } });
        } catch (code) {
          if (lost(code) || held(code)) return;
          throw code;
        }
        state.selected = `${existing.vault}:${existing.id}`;
        state.filter = { kind: "all" };
        await codes("list");
      },
    },
  });
}

function differentKey(label, service, existing, addSecond, finish) {
  const first = existing[0];
  confirmDialog(main.search, {
    id: "swap-title",
    title: "Same account, different key",
    sentences: [
      first.inTrash ? `${label} is in Trash, with a different setup key.` : `${label} is already in ${first.place}, with a different setup key.`,
      `If you just set up two-step sign-in on ${service} again, add this one and delete the old one. If you didn't, don't add it.`,
    ],
    cancel: { label: "Don't add it", run: (close) => { close(); finish(); } },
    confirm: { label: "Add as a second account", run: (close) => { close(false); addSecond().finally(finish); } },
  });
}

function openEdit(row, opener) {
  if (!row || row.trashed) return;
  openDialog(opener, (close) => {
    const service = textField("Service", "edit-service", row.issuer ?? "");
    const account = textField("Account", "edit-account", row.account, { "aria-describedby": "edit-error" });
    const name = textField("Custom name, optional", "edit-name", row.name ?? "", { placeholder: "Shown in place of the service" });
    const vault = state.library.vaults.find((candidate) => candidate.id === row.vault);
    const hasFolders = Boolean(vault?.folders.length);
    const folder = h("select", { id: "edit-folder" }, placeOptions(row.vault, row.folder, row.vault));
    const error = errorLine("edit-error", "");
    const save = async () => {
      if (!account.input.value.trim()) {
        say(error, "Add the account, such as your email address or username on the site.");
        return account.input.focus();
      }
      try {
        await invoke("edit_account", {
          entry: ref(row),
          edit: { issuer: service.input.value || null, account: account.input.value, name: name.input.value || null, folder: hasFolders ? splitPlace(folder.value).folder : row.folder },
          original: { issuer: row.issuer || null, account: row.account, name: row.name || null, folder: row.folder },
        });
      } catch (code) {
        if (held(code, (words) => say(error, words))) return;
        return say(error, "The service or account has characters Astra can't keep.");
      }
      close();
      await renderList();
    };
    const facts = row.period ? `Time-based, ${row.digits} digits, ${row.period} seconds, ${row.algorithm}` : `Counter-based, ${row.digits} digits, ${row.algorithm}`;
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "edit-title" },
      titleBar("edit-title", "Edit account", () => close()),
      h(
        "div",
        { class: "pbody" },
        h("div", { class: "two" }, service.node, account.node),
        error,
        name.label,
        name.field,
        hasFolders ? h("label", { class: "flabel", for: "edit-folder", text: "Folder" }) : null,
        hasFolders ? h("div", { class: "dfield" }, icon("i-folder"), folder, h("span", { class: "cap", text: `In ${vault.name}` }), icon("i-cd")) : null,
        h("span", { class: "flabel", text: "Setup key and code settings" }),
        h("span", { class: "help", text: `${facts}. These can't be edited. To use a new setup key, add the account again.` }),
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

function closeMenu(restoreFocus = true) {
  if (!menu) return;
  const { node, opener } = menu;
  menu = null;
  node.remove();
  if (restoreFocus && opener?.isConnected) opener.focus();
  paintHints();
}

function openMenu(opener, anchor, label, items) {
  closeMenu(false);
  const buttons = [];
  const node = h(
    "div",
    { class: "tmenu float", role: "menu", "aria-label": label },
    items.map((item) => {
      if (item === "-") return h("div", { class: "tsep", role: "separator" });
      const classes = ["ti", item.danger && "dng", item.off && "off"].filter(Boolean).join(" ");
      const button = h(
        "button",
        {
          class: classes,
          type: "button",
          role: "menuitem",
          tabindex: "-1",
          "aria-disabled": item.off ? "true" : null,
          onclick: () => {
            if (item.off) return;
            closeMenu(false);
            item.run(opener);
          },
        },
        item.label,
        item.key ? kbd(item.key) : null,
      );
      buttons.push(button);
      return button;
    }),
  );
  node.addEventListener("keydown", (event) => {
    const index = buttons.indexOf(document.activeElement);
    const to = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: buttons.length - 1 }[event.key];
    if (to !== undefined) {
      event.preventDefault();
      buttons[(to + buttons.length) % buttons.length].focus();
    } else if (event.key === "Escape" || event.key === "Tab") {
      event.preventDefault();
      closeMenu();
    }
  });
  root.append(node);
  const box = anchor.getBoundingClientRect();
  const left = Math.max(8, Math.min(box.left + 48, innerWidth - node.offsetWidth - 8));
  const below = box.bottom + node.offsetHeight <= innerHeight - 8;
  node.style.setProperty("left", `${left}px`);
  node.style.setProperty("top", `${below ? box.bottom : Math.max(8, box.top - node.offsetHeight)}px`);
  menu = { node, opener };
  buttons[0]?.focus();
  paintHints();
}

function rowNodeFor(row) {
  return [...(main?.list.querySelectorAll(".drow") ?? [])].find((node) => node.dataset.key === key(row)) ?? null;
}

function rowMenu(row, opener) {
  if (!row || row.trashed || !main) return;
  const searching = Boolean(state.query.trim());
  const peers = state.filter.kind === "favourites" ? state.rows : state.rows.filter((other) => other.vault === row.vault);
  const at = peers.findIndex((other) => key(other) === key(row));
  openMenu(opener, rowNodeFor(row) ?? opener, title(row), [
    { label: hidden(row) ? "Next code" : "Copy code", key: "Enter", run: () => primary(row) },
    { label: row.favourite ? "Remove from Favourites" : "Add to Favourites", key: "Ctrl D", run: () => toggleFavourite(row) },
    { label: "Edit", key: "F2", run: (from) => openEdit(row, from) },
    "-",
    { label: "Move to", key: "Ctrl Shift M", run: (from) => openMove(row, from) },
    { label: "Move up", key: "Alt ↑", off: searching || at <= 0, run: () => reorder(row, "up") },
    { label: "Move down", key: "Alt ↓", off: searching || at >= peers.length - 1, run: () => reorder(row, "down") },
    "-",
    { label: "Move to Trash", key: "Delete", danger: true, run: (from) => confirmTrash(row, from) },
  ]);
}

function lost(code) {
  if (code !== "locked" && code !== "stale") return false;
  state.notice = code === "stale" ? "stale" : null;
  closeDialog(false);
  route();
  return true;
}

function held(code, tell = (words) => showToast(words, false)) {
  if (code !== "keyUpdatePending") return false;
  tell("Astra is still updating your encryption keys, so nothing was changed. Choose Resume above your codes to finish, then try again.");
  refreshSync().then(paintSyncNotice);
  return true;
}

function folderName(filter) {
  const vault = state.library?.vaults.find((candidate) => candidate.id === filter.vault);
  return vault?.folders.find((candidate) => candidate.id === filter.folder)?.name ?? "";
}

async function reorder(row, direction) {
  if (!row || row.trashed || !main || state.query.trim()) return;
  try {
    await invoke("reorder", { entry: ref(row), filter: state.filter, direction });
  } catch (error) {
    if (error === "locked") return route();
    held(error);
    return;
  }
  state.selected = key(row);
  await renderList();
  focusSelected();
  const index = state.rows.findIndex((other) => key(other) === key(row));
  const where = state.filter.kind === "folder" ? folderName(state.filter) : filterLabel(state.filter);
  announce(`Position ${index + 1} of ${state.rows.length} in ${where}.`);
}

function openMove(row, opener) {
  if (!row || row.trashed || !main) return;
  openDialog(opener, (close) => {
    const current = `${row.vault}:${row.folder ?? ""}`;
    const options = [];
    const labels = new Map();
    let choice = current;
    const submit = h("button", { type: "button" });
    const error = errorLine("move-error", "");
    const option = (value, text, place, nested = false) => {
      labels.set(value, place);
      const node = h(
        "div",
        {
          class: nested ? "prow in" : "prow",
          role: "option",
          tabindex: "-1",
          "aria-selected": "false",
          "aria-label": value === current ? `${place}, Current` : place,
          dataset: { value },
          onclick: () => pick(value),
        },
        text,
        value === current ? h("small", { text: "Current" }) : null,
      );
      options.push(node);
      return node;
    };
    const groups = state.library.vaults.map((vault) => {
      const top = vault.folders.filter((folder) => !folder.parent);
      return h(
        "div",
        { role: "group", "aria-label": vault.name },
        h("div", { class: "pv", "aria-hidden": "true" }, icon("i-person"), vault.name),
        option(`${vault.id}:`, "No folder", `${vault.name} · No folder`),
        top.map((folder) => [
          option(`${vault.id}:${folder.id}`, folder.name, `${vault.name} › ${folder.name}`),
          vault.folders
            .filter((child) => child.parent === folder.id)
            .map((child) => option(`${vault.id}:${child.id}`, child.name, `${vault.name} › ${folder.name} › ${child.name}`, true)),
        ]),
      );
    });
    const list = h("div", { class: "plist", role: "listbox", "aria-label": "Move to" }, groups);
    function pick(value, focus = true) {
      choice = value;
      for (const node of options) {
        const on = node.dataset.value === value;
        node.classList.toggle("sel", on);
        node.setAttribute("aria-selected", String(on));
        node.tabIndex = on ? 0 : -1;
        if (on && focus) {
          node.focus();
          node.scrollIntoView({ block: "nearest" });
        }
      }
      const place = labels.get(value) ?? "";
      const name = place.includes(" › ") ? place.split(" › ").pop() : place;
      replace(submit, kbd("Enter"), `Move to ${name}`);
      submit.disabled = value === current;
    }
    const send = async () => {
      if (choice === current) return;
      const { vault, folder } = splitPlace(choice);
      let moved;
      try {
        moved = await invoke("move_entry", { entry: ref(row), vault, folder });
      } catch (code) {
        if (lost(code) || held(code, (words) => say(error, words))) return;
        return say(error, `Astra couldn't move ${title(row)}. Nothing was moved.`);
      }
      close(false);
      state.selected = key(moved);
      await codes("list");
      showToast(folder ? `${title(row)} moved to ${moved.place}.` : `${title(row)} moved to ${moved.place} with no folder.`);
    };
    submit.addEventListener("click", send);
    list.addEventListener("keydown", (event) => {
      const index = options.findIndex((node) => node.dataset.value === choice);
      const to = { ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: options.length - 1 }[event.key];
      if (to !== undefined) {
        event.preventDefault();
        pick(options[Math.max(0, Math.min(options.length - 1, to))].dataset.value);
      } else if (event.key === "Enter") {
        event.preventDefault();
        send();
      }
    });
    pick(current, false);
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "move-title" },
      titleBar("move-title", `Move ${title(row)}`, () => close()),
      h("div", { class: "pctx" }, h("b", { text: title(row) }), `${row.account} · now in ${place(row)}`),
      h("div", { class: "plabel", text: "Your vaults" }),
      list,
      error,
      h("div", { class: "pfoot" }, submit, h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    return { node, focus: options.find((option) => option.dataset.value === current) };
  });
}

function confirmDeleteForever(row, opener) {
  if (!row?.trashed) return;
  confirmDialog(opener, {
    id: "forever-title",
    title: `Delete ${title(row)} forever?`,
    sentences: [state.sync?.registered
      ? "Astra deletes the setup key from this vault and syncs the deletion when your devices connect. If the account was edited on another device before it received the deletion, it can reappear."
      : "This can't be undone. Astra deletes the setup key from this vault."],
    cancel: { label: "Cancel" },
    confirm: {
      label: "Delete forever",
      danger: true,
      run: async (close) => {
        try {
          await invoke("delete_forever", { entries: [ref(row)] });
        } catch (error) {
          close(false);
          if (lost(error)) return;
          await codes("list");
          return held(error);
        }
        close(false);
        state.selected = null;
        await codes("list");
        showToast(`${title(row)} deleted forever.`);
      },
    },
  });
}

function openFolderForm(vault, folder, parent, opener) {
  if (!vault) return;
  openDialog(opener, (close) => {
    const name = textField("Name", "folder-name", folder?.name ?? "", { "aria-describedby": "folder-error" });
    const error = errorLine("folder-error", "");
    const top = vault.folders.filter((candidate) => !candidate.parent);
    let where = parent?.id ?? "";
    const choices = [["", "Top level"], ...top.map((candidate) => [candidate.id, `Inside ${candidate.name}`])];
    const radios =
      folder || !top.length
        ? null
        : radioGroup(`Where in ${vault.name}`, choices, where, (value) => {
            where = value;
            for (const button of radios.buttons) {
              const on = button.dataset.value === value;
              button.setAttribute("aria-checked", String(on));
              button.tabIndex = on ? 0 : -1;
            }
          });
    const refuse = (words) => {
      name.field.classList.add("bad");
      name.input.setAttribute("aria-invalid", "true");
      say(error, words);
      name.input.focus();
    };
    const save = async () => {
      const text = name.input.value.trim();
      if (!text) return refuse("Give the folder a name.");
      let created = null;
      try {
        if (folder) await invoke("rename_folder", { vault: vault.id, folder: folder.id, name: text });
        else created = await invoke("create_folder", { vault: vault.id, name: text, parent: where || null });
      } catch (code) {
        if (lost(code) || held(code, (words) => say(error, words))) return;
        return refuse(
          code === "invalidName"
            ? "Astra can't keep this name. It is too long, or pasted text brought characters that don't show. Type the name again."
            : "Astra couldn't save the folder. Nothing was changed.",
        );
      }
      close(false);
      if (created) state.filter = { kind: "folder", vault: vault.id, folder: created };
      state.query = "";
      state.selected = null;
      await codes();
      const inside = top.find((candidate) => candidate.id === where);
      showToast(folder ? `${folder.name} renamed to ${text}.` : `${text} added to ${inside ? `${vault.name} › ${inside.name}` : vault.name}.`);
    };
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "folder-title" },
      titleBar("folder-title", folder ? "Rename folder" : "New folder", () => close()),
      h(
        "div",
        { class: "pbody" },
        name.label,
        name.field,
        error,
        radios ? h("span", { class: "flabel", text: `Where in ${vault.name}` }) : null,
        radios?.group,
        radios ? h("span", { class: "help", text: "A folder can sit inside one other folder, no deeper." }) : null,
      ),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: save }, kbd("Enter"), folder ? "Save" : "Create folder"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") {
        event.preventDefault();
        save();
      }
    });
    if (folder) requestAnimationFrame(() => name.input.select());
    return { node, focus: name.input };
  });
}

function confirmDeleteFolder(vault, folder, opener) {
  if (!vault || !folder) return;
  const children = vault.folders.filter((candidate) => candidate.parent === folder.id);
  const count = folder.count + folder.inTrash;
  const sentences = [
    count ? `Its ${count} ${count === 1 ? "account stays" : "accounts stay"} in ${vault.name} with no folder.` : null,
    children.length === 1 ? `The folder inside it, ${children[0].name}, moves to the top level.` : null,
    children.length > 1 ? `The folders inside it, ${AND.format(children.map((child) => child.name))}, move to the top level.` : null,
    "Nothing goes to Trash.",
  ].filter(Boolean);
  confirmDialog(opener, {
    id: "folder-delete-title",
    title: `Delete ${folder.name}?`,
    sentences: [sentences.join(" ")],
    cancel: { label: "Cancel" },
    confirm: {
      label: "Delete folder",
      danger: true,
      run: async (close) => {
        try {
          await invoke("delete_folder", { vault: vault.id, folder: folder.id });
        } catch (error) {
          close(false);
          if (lost(error)) return;
          await codes();
          return held(error);
        }
        close(false);
        if (state.filter.folder === folder.id || children.some((child) => child.id === state.filter.folder)) {
          state.filter = { kind: "vault", vault: vault.id };
        }
        state.selected = null;
        await codes();
        showToast(count ? `${folder.name} deleted. Its ${count} ${count === 1 ? "account is" : "accounts are"} in ${vault.name} with no folder.` : `${folder.name} deleted.`);
      },
    },
  });
}

function openForgot(opener) {
  openDialog(opener, (close) => {
    const key = recoveryKeyField("forgot-key", "forgot-help forgot-error");
    const error = errorLine("forgot-error", "");
    const submit = h("button", { type: "button" }, kbd("Enter"), "Use your Recovery Key");
    let done = null;
    const run = async () => {
      if (done || !key.input.value.trim()) return key.input.focus();
      done = busy(submit);
      submit.disabled = true;
      state.screen = "unlocking";
      try {
        state.protection = await invoke("unlock_with_recovery_key", { recoveryKey: key.input.value });
      } catch (code) {
        done();
        done = null;
        submit.disabled = false;
        state.screen = "unlock";
        if (code === "locked") {
          close(false);
          return route();
        }
        say(error, unlockErrors.words(code));
        key.bad(true);
        return key.input.focus();
      }
      const recoveryKey = key.input.value;
      close(false);
      await route();
      if (!state.status.passwordReentry) openNewPassword(state.sync?.registered ? { recoveryKey } : {});
    };
    key.input.addEventListener("input", () => {
      key.bad(false);
      say(error, null);
    });
    submit.addEventListener("click", run);
    key.input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        run();
      }
    });
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "forgot-title" },
      titleBar("forgot-title", "Astra can't reset your master password", () => close()),
      h(
        "div",
        { class: "pbody" },
        h("p", { text: "Nobody can, Scala Studios included." }),
        h("p", { text: "Your Recovery Key opens the vault on this computer. Then you set a new master password." }),
        key.label,
        key.box,
        key.field,
        error,
        h("span", { class: "help", id: "forgot-help", text: "Capitals, spaces and hyphens don't matter. Astra reads I and L as 1, and O as 0." }),
        h("p", { text: "Without your master password or your Recovery Key, Astra can't open this vault. Scala Studios can't either." }),
      ),
      h("div", { class: "pfoot" }, submit, h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    return { node, focus: key.input, cleanup: () => key.clear() };
  });
}

const UNCHANGED = "Your master password wasn't changed. To set a new one, lock Astra and use your Recovery Key again.";

function openNewPassword({ resume = false, recoveryKey = null } = {}) {
  const replacing = resume || recoveryKey !== null;
  openDialog(document.activeElement, (close) => {
    const first = passwordField("New master password", "new-password");
    const again = passwordField("Type it again", "new-again");
    const meter = strengthMeter();
    const weak = errorLine("new-weak", "Use at least 8 characters with 5 different characters.");
    const mismatch = errorLine("new-mismatch", "These don't match. Type the same password in both fields.");
    const error = errorLine("new-error", "");
    first.input.setAttribute("aria-describedby", "new-weak");
    again.input.setAttribute("aria-describedby", "new-mismatch new-limit");
    let strength = "weak";
    let working = false;
    const check = async () => {
      strength = first.input.value ? await invoke("password_strength", { password: first.input.value }) : "weak";
      meter.paint(first.input.value ? strength : null);
      const isWeak = first.input.value.length > 0 && strength === "weak";
      weak.hidden = !isWeak;
      first.field.classList.toggle("bad", isWeak);
      first.input.setAttribute("aria-invalid", String(isWeak));
      const differs = again.input.value.length > 0 && again.input.value !== first.input.value;
      mismatch.hidden = !differs;
      again.field.classList.toggle("bad", differs);
      again.input.setAttribute("aria-invalid", String(differs));
    };
    first.input.addEventListener("input", check);
    again.input.addEventListener("input", check);
    const tell = (text) => (main ? showToast(text) : announce(text));
    const cancel = () => {
      if (working) return;
      close();
      if (!replacing) {
        invoke("end_replacement").catch(() => {});
        tell(UNCHANGED);
      }
    };
    const save = async () => {
      if (working) return;
      await check();
      if (strength === "weak" || first.input.value !== again.input.value) return first.input.focus();
      working = true;
      try {
        if (resume) {
          await invoke("continue_rotation", { password: first.input.value, newPassword: true });
        } else if (replacing) {
          await invoke("set_master_password", { recoveryKey, password: first.input.value, leaked: true });
        } else {
          await invoke("replace_master_password", { password: first.input.value });
        }
      } catch (code) {
        working = false;
        if (lost(code)) return;
        if (replacing) {
          if (code === "newPasswordRequired") return say(error, "Enter a different password. The old password can’t be used.");
          await refreshSync();
          if (!resume && ["pending", "replacingPassword"].includes(state.sync?.rotation?.kind)) {
            close(false);
            return openSettings("sync");
          }
          const message = resume ? "The key update is still pending. Check your connection and try again."
            : code === "recoveryKeyWrong" || code === "recoveryKeyMistyped" ? "The Recovery Key wasn't accepted. Cancel and enter it again."
            : "The password hasn't changed. Check your connection and try again.";
          return say(error, code === "weakPassword" ? unlockErrors.words(code) : message);
        }
        return say(error, code === "weakPassword" ? unlockErrors.words(code) : UNCHANGED);
      }
      close();
      await refreshStatus();
      if (replacing) await openSettings(resume ? "sync" : "security");
      tell("Master password changed. The old one no longer opens Astra. Your Recovery Key stays the same.");
    };
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "new-title" },
      titleBar("new-title", resume ? "Enter your new master password" : "Set a new master password", cancel),
      h(
        "div",
        { class: "pbody" },
        h("p", { text: resume ? "Use the new password to finish the key update." : replacing ? "Astra will also replace the encryption keys for your synced vaults." : "You unlocked with your Recovery Key, so Astra doesn't ask for the old one." }),
        first.label,
        first.field,
        meter.node,
        weak,
        again.label,
        again.field,
        mismatch,
        replacing ? null : h("span", { class: "help", id: "new-limit", text: "Set it before Astra locks, and within 5 minutes. If you cancel, your old master password stays, and changing it takes your Recovery Key again." }),
        error,
      ),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: save }, kbd("Enter"), "Set master password"), h("span", { class: "grow" }), h("button", { type: "button", onclick: cancel }, "Cancel", kbd("Esc"))),
    );
    node.cancel = cancel;
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") {
        event.preventDefault();
        save();
      }
    });
    return {
      node,
      focus: first.input,
      cleanup: () => {
        first.input.value = "";
        again.input.value = "";
        recoveryKey = null;
      },
    };
  });
}

function confirmTrash(row, opener) {
  if (!row || row.trashed) return;
  const service = row.issuer || title(row);
  confirmDialog(opener, {
    id: "trash-title",
    title: `Move ${title(row)} to Trash?`,
    sentences: [
      `Astra stops making codes for ${row.account}. If ${service} still asks for a code when you sign in, you could be locked out.`,
      `Turn off two-step sign-in on ${service} first, or keep this account.`,
    ],
    cancel: { label: "Cancel" },
    confirm: {
      label: "Move to Trash",
      danger: true,
      run: async (close) => {
        try {
          await invoke("move_to_trash", { entry: ref(row) });
        } catch (code) {
          close(false);
          if (lost(code) || held(code)) return;
          throw code;
        }
        close(false);
        state.selected = null;
        await codes("list");
        showToast(`${title(row)} moved to Trash.`);
      },
    },
  });
}

async function openSettings(pane = state.pane) {
  if (!state.library) return;
  state.view = "settings";
  state.pane = pane;
  [state.settings, state.shortcut, state.screenLockAvailable] = await Promise.all([
    invoke("settings"), invoke("shortcut"), invoke("screen_lock_available"),
  ]);
  state.version ??= await invoke("version");
  closeMenu(false);
  await refreshStatus();
  board.stop();
  const category = (id, iconName, label) => {
    const on = state.pane === id;
    return h("button", { class: on ? "nav on" : "nav", type: "button", "aria-current": on ? "page" : null, onclick: () => openSettings(id) }, icon(iconName), h("span", { class: "l", text: label }));
  };
  if (pane === "sync") await refreshSync();
  if (!state.status.unlocked) return route();
  const panels = { security: ["Security", securityPane], sync: ["Sync", syncPane], app: ["App settings", appPane] };
  const [label, render] = panels[pane];
  const detail = h("section", { class: "dpane", "aria-label": label, "data-pane": "detail" }, render());
  present(
    root,
    h(
      "div",
      { class: "wbody" },
      sidebar(),
      h("nav", { class: "lpane cat", "aria-label": "Settings", "data-pane": "list" }, h("h1", { class: "t1", text: "Settings" }), category("security", "i-shield", "Security"), category("sync", "i-sync", "Sync"), category("app", "i-tune", "App settings")),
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
  if (pane === "sync" && state.sync?.registered && !state.sync.stopped && !state.sync.revoked) loadDevices();
}

function button(text, onclick, tone = "sec") {
  return h("button", { class: `btn ${tone} d`, type: "button", onclick, text });
}

function syncFact(term, value) {
  return h("div", {}, h("dt", { text: term }), h("dd", {}, value));
}

async function refreshSync() {
  try {
    state.sync = await invoke("sync_status");
  } catch {
    state.sync = null;
  }
}

function serverError(server) {
  if (!server.startsWith("https://")) return "The server address must start with https://.";
  if (/[@?#\\\s\x00-\x20\x7f]/.test(server)) return "Enter only the server address, without a username, query or fragment.";
  if (new TextEncoder().encode(server).length > 2048) return "That server address is too long.";
  try {
    if (!new URL(server).hostname || !server.slice(8).split("/")[0]) throw new Error();
  } catch {
    return "Enter a valid HTTPS server address.";
  }
  return "";
}

function syncErrorText(error, server) {
  switch (error) {
    case "syncAddress": return "Enter a valid HTTPS server address.";
    case "syncBusy": return "Astra is finishing another operation. Try again.";
    case "syncOffline": return `Astra couldn't reach ${server}. Check your connection and try again.`;
    case "syncRateLimited": return "Too many requests. Wait a few minutes and try again.";
    case "syncInvite": return "This server requires a valid invite token. Enter the token from your server operator and try again.";
    case "syncRecovery": return "Finish confirming your Recovery Key before turning on sync.";
    case "syncNotReady": return "This vault has an unfinished device update and can't start syncing yet.";
    case "syncTooLarge": return "Sync reached the server's size limit. Your codes still work on this device. Check for an Astra update, or ask your sync server's operator to update it.";
    case "syncUnsupported": return "This server isn't compatible with this version of Astra.";
    case "syncDeleteUnsupported": return "This server doesn't support deleting sync accounts.";
    case "syncMoved": return "The server's vault history changed during the request. Try again.";
    case "syncIntegrity": return `Astra couldn't verify the sync data from ${server}.`;
    case "deviceRevoked": return "This device was removed from sync. Codes already on this computer still work, but it won't get new changes.";
    case "keyUpdateRequired": return "Your encryption keys were updated on another device, and Astra couldn't get the new keys yet. Try again.";
    case "rekeyPending": return "Your encryption keys are being updated on another device. Try again in a few minutes.";
    case "credentialTooWeak": return "Your encryption keys were updated. Enter your master password to finish the key update on this computer.";
    default: return "Astra couldn't complete the request. Try again.";
  }
}

function cloudErrorText(error, server) {
  switch (error) {
    case "cloudExpired": return "The Moonstead sign-in expired. Try again.";
    case "cloudDeleting": return "This Moonstead account is being deleted.";
    case "cloudDisabled": return "Astra Sync isn't turned on for this Moonstead account.";
    case "cloudLimit": return "This Moonstead account already has a sync account. Pair this computer from a device that uses it instead.";
    case "cloudUnsupported": return "This server doesn't support signing in with Moonstead.";
    case "cloudOffline": return "Astra couldn't reach Moonstead. Check your connection and try again.";
    case "cloudAlreadyLinked": return "This sync account is already linked to a different Moonstead account.";
    case "cloudRefused": return "Moonstead didn't accept the link. Try again.";
    case "cloudTimeout": return "The Moonstead sign-in timed out. Try again.";
    case "cloudBrowser": return "Astra couldn't open your web browser. Try again.";
    case "syncInvite": return "The server refused the Moonstead sign-in. Try again.";
    case "cloudFailed": return "Astra couldn't connect to Moonstead. Try again.";
    default: return syncErrorText(error, server);
  }
}

async function cancelPairing(next = welcome) {
  const current = pairing;
  pairing = null;
  clearInterval(pairingTimer);
  if (current?.id !== undefined) {
    current.modules = null;
    current.code = null;
    const canvas = document.querySelector(".pairing-qr");
    if (canvas) canvas.width = 1;
    await invoke("pairing_cancel", { id: current.id });
  }
  return next();
}

function pairingCancel(label = "Cancel") {
  const cancel = button(label, () => cancelPairing(), "txt");
  cancel.append(kbd("Esc"));
  return cancel;
}

function pairingHeading(text, description) {
  return h("h1", { class: "t1", tabindex: "-1", text, "aria-describedby": description });
}

function pairingStatus(title, message) {
  const heading = pairingHeading(title, "pairing-status");
  show(setup("transfer",
    heading,
    h("p", { id: "pairing-status", role: "status", text: message }),
    errorLine("pairing-network"),
    pairingCancel(),
  ));
  heading.focus({ focusVisible: false });
}

async function startPairing(server = DEFAULT_SERVER) {
  const current = { server };
  pairing = current;
  pairingStatus("Pair with another device", "Preparing your pairing QR code…");
  try {
    const view = await invoke("pairing_start", { server });
    if (pairing !== current) return invoke("pairing_cancel", { id: view.id });
    Object.assign(current, view);
    showPairing(current);
    while (pairing === current && !current.code) {
      try {
        const code = await invoke("pairing_code", { id: current.id });
        if (pairing !== current) return;
        if (code) {
          current.code = code;
          showPairing(current);
          break;
        }
        say(document.getElementById("pairing-network"), "");
      } catch (error) {
        if (pairing !== current) return;
        if (error !== "syncOffline") throw error;
        say(document.getElementById("pairing-network"), "Astra couldn't reach the sync server. Astra will keep checking until the QR code expires.");
      }
      await new Promise((resolve) => setTimeout(resolve, 3000));
    }
  } catch (error) {
    if (pairing !== current) return;
    if (error === "exists") return cancelPairing(route);
    await cancelPairing(() => pairingProblem(error, server));
  }
}

function changePairingServer(server) {
  pairing = { server };
  const field = textField("Server address", "pairing-server", server);
  const error = errorLine("pairing-server-error");
  field.input.setAttribute("aria-describedby", error.id);
  const submit = button("Show QR code", () => {
    const message = serverError(field.input.value);
    say(error, message);
    field.input.setAttribute("aria-invalid", String(Boolean(message)));
    if (message) return field.input.focus();
    startPairing(field.input.value);
  }, "pri");
  field.input.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    submit.click();
  });
  show(setup("server",
    h("h1", { class: "t1", text: "Sync server" }),
    field.label, field.field, error, submit,
    h("div", { class: "pairing-actions" },
      pairingCancel(),
      button("Reset to default", () => { field.input.value = DEFAULT_SERVER; field.input.focus(); }, "txt")),
  ));
  field.input.select();
  field.input.focus();
}

function showPairing(current, waiting = false) {
  clearInterval(pairingTimer);
  const canvas = h("canvas", {
    class: "pairing-qr",
    hidden: Boolean(current.code),
    width: current.width + 8, height: current.width + 8,
    role: "img", "aria-label": "Pairing QR code. Scan with Astra on your other device.",
  });
  const ink = canvas.getContext("2d");
  ink.fillStyle = "#fff";
  ink.fillRect(0, 0, canvas.width, canvas.height);
  ink.fillStyle = "#000";
  current.modules.forEach((dark, index) => {
    if (dark) ink.fillRect(index % current.width + 4, Math.floor(index / current.width) + 4, 1, 1);
  });
  const countdown = countdownNode();
  countdown.removeAttribute("aria-hidden");
  countdown.classList.add("pairing-countdown", "jump");
  const begin = button("The codes match", () =>
    passwordStep((password) => receivePairing(current, password)), "pri");
  const host = new URL(current.server).host;
  const heading = current.code
    ? pairingHeading("Compare verification codes", "pairing-instruction pairing-digits")
    : pairingHeading("Scan this QR code", "pairing-instruction");
  show(setup("pairing",
    heading,
    h("p", { id: "pairing-instruction" }, current.code
      ? "Check that this code matches the code shown on your other device before approving there."
      : ["Open Astra on your iPhone. Go to ", h("b", { text: "Settings › Sync" }), " and choose ", h("b", { text: "Pair a new device" }), "."]),
    canvas,
    current.code && h("div", { class: "pairing-code" },
      h("strong", { text: current.code, "aria-hidden": "true" }),
      h("span", { class: "sr", id: "pairing-digits", text: `Verification code: ${[...current.code.replace(/\D/g, "")].join(", ")}` })),
    countdown,
    h("p", { class: "help", role: "status", text: current.code ? "Waiting for approval on your other device…" : "Waiting for the QR code to be scanned…" }),
    errorLine("pairing-network"),
    !waiting && current.code && begin,
    h("div", { class: "pairing-actions" },
      pairingCancel(),
      h("span", { class: "cap", text: `Sync server: ${host}` }),
      !waiting && button("Change", () => cancelPairing(() => changePairingServer(current.server)), "txt")),
  ));
  heading.focus({ focusVisible: false });
  const tick = () => {
    const remaining = Math.max(0, Math.ceil((current.expiresMs - Date.now()) / 1000));
    if (!remaining) {
      announce("This pairing QR code expired.");
      return cancelPairing(() => pairingProblem("pairingExpired", current.server));
    }
    countdown.style.setProperty("--t", String(remaining / 6));
    countdown.classList.toggle("warn", remaining <= 60);
    countdown.lastChild.textContent = `Expires in ${Math.floor(remaining / 60)}:${String(remaining % 60).padStart(2, "0")}`;
    if (remaining <= 60 && !current.warned) {
      current.warned = true;
      announce("1 minute left before this pairing QR code expires.");
    }
  };
  pairingTimer = setInterval(tick, 1000);
  tick();
}

async function receivePairing(current, password) {
  if (pairing !== current) return;
  if (Date.now() >= current.expiresMs) return cancelPairing(() => pairingProblem("pairingExpired", current.server));
  showPairing(current, true);
  try {
    const pending = invoke("pairing_receive", { id: current.id, code: current.code, password });
    password = null;
    const protection = await pending;
    if (pairing !== current) return;
    clearInterval(pairingTimer);
    await refreshStatus();
    await refreshSync();
    if (pairing !== current) return;
    pairing = null;
    state.protection = protection;
    const open = button("Open your codes", () => codes(), "pri");
    show(setup("complete",
      h("h1", { class: "t1", text: "This computer is paired" }),
      h("dl", { class: "meta w" },
        syncFact("Synced vaults", state.sync?.vaults.map((vault) => vault.name).join(", ")),
        syncFact("Sync server", current.server),
        syncFact("Protection on this computer", protection === "desktopKeyring" && state.status.password
          ? `${KEYRING} and master password` : protectionLabel(protection))),
      open,
    ));
    open.focus();
  } catch (error) {
    if (pairing !== current) return;
    if (error === "exists" || error === "locked") return cancelPairing(route);
    cancelPairing(() => pairingProblem(error, current.server));
  }
}

function safeHost(server) {
  try {
    return new URL(server).host || server;
  } catch {
    return server;
  }
}

function pairingProblem(error, server) {
  const expired = error === "pairingExpired";
  const integrity = error === "syncIntegrity";
  pairing = { server };
  const retry = button("Show a new QR code", () => startPairing(server), "pri");
  const back = pairingCancel("Return to start");
  show(setup("problem",
    h("h1", { class: "t1", text: expired ? "This QR code expired" : integrity ? "Pairing couldn't be verified" : "Astra couldn't finish pairing" }),
    h("p", { role: "alert" },
      expired ? "This pairing QR code expires 10 minutes after it’s created. The new device can retrieve the encrypted pairing data once."
        : integrity ? "Astra couldn’t verify the pairing data. No vault was installed on this computer."
        : syncErrorText(error, safeHost(server))),
    retry,
    h("div", { class: "pairing-actions" }, back,
      !integrity && !expired && button("Change server", () => changePairingServer(server), "txt")),
  ));
  retry.focus();
}

function paintSyncNotice() {
  const container = document.getElementById("sync-notice");
  if (!container) return;
  const stopped = state.sync?.stopped;
  if (!stopped && state.sync?.revoked) return replace(container, revokedBanner(button("Open Sync", () => openSettings("sync"), "txt")));
  if (!stopped && ["pending", "replacingPassword"].includes(state.sync?.rotation?.kind)) return replace(container, rotationBanner());
  if (!stopped && state.sync?.keysUpdated) return replace(container, keysUpdatedNotice());
  const error = state.syncError && state.syncError !== "syncOffline" && state.syncError !== "deviceRevoked";
  const recreated = state.status?.anchorRecreated && !state.sync?.server && !state.anchorDismissed;
  if (!stopped && !error && !recreated) return replace(container);
  const body = stopped ? "Astra rejected unverified sync data. You can still use the codes stored on this computer while offline."
    : error ? "Astra couldn't sync your latest changes. Your codes still work offline."
    : `The check Astra keeps in ${WINDOWS ? KEYRING : "your desktop keyring"} was missing, so Astra created a new one. This can happen after restoring your system or resetting ${WINDOWS ? "your saved credentials" : "your keyring"}. If you didn’t restore or reset this computer, check that your recent changes are present.`;
  const action = stopped
    ? button("Review details", (event) => showSyncAlert(event.currentTarget, new URL(state.sync.server ?? DEFAULT_SERVER).host), "txt")
    : error
      ? button("Open Sync", () => openSettings("sync"), "txt")
      : button("Dismiss", () => { state.anchorDismissed = true; replace(container); main?.search.focus(); }, "txt");
  if (!stopped && !error) action.setAttribute("aria-label", "Dismiss vault history warning");
  replace(container, h("div", { class: stopped ? "warnbox bad" : "warnbox", role: stopped ? "alert" : "status" },
    icon("i-alert", false),
    h("span", {}, h("b", { text: stopped ? "Sync stopped" : error ? "Couldn't sync" : "Astra couldn't verify this vault's history" }), body, action)));
}

function showSyncAlert(opener, host) {
  confirmDialog(opener, {
    id: "sync-alert-title", title: "Sync security alert",
    sentences: [syncErrorText("syncIntegrity", host), "Astra rejected the unverified changes. You can still use the codes stored on this computer while offline."],
    cancel: { label: "Close" }, confirm: { label: "Back to codes", run: (close) => { close(false); codes(); } },
  });
}

const NO_CREDENTIAL = "This computer has no master password or saved Recovery Key, so it can't revoke devices. Revoke the device from your iPhone instead.";

function deviceName(id, name) {
  return name ?? `Device ${id.slice(0, 8)}`;
}

function seenAgo(ms) {
  const minutes = Math.floor((Date.now() - ms) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 24 * 60) return `${Math.floor(minutes / 60)} h ago`;
  if (minutes < 48 * 60) return "yesterday";
  return SHORT_DAY.format(ms);
}

function deviceDetail(device) {
  const when = !device.thisDevice && device.lastSeenMs != null ? `Last seen ${seenAgo(device.lastSeenMs)}`
    : device.enrolledMs == null ? "" : `Added ${SHORT_DAY.format(device.enrolledMs)}`;
  return [device.platform, when].filter(Boolean).join(" · ");
}

function revokedBanner(action) {
  return h("div", { class: "warnbox", role: "status" }, icon("i-alert", false),
    h("span", {}, h("b", { text: "This device was removed from sync" }), "Codes already on this computer still work, but it won't get new changes.", action));
}

function keysUpdatedNotice() {
  const dismiss = button("Dismiss", async () => {
    await invoke("dismiss_key_update").catch(() => {});
    if (state.sync) state.sync.keysUpdated = false;
    paintSyncNotice();
    main?.search.focus();
  }, "txt");
  dismiss.setAttribute("aria-label", "Dismiss device removed notice");
  return h("div", { class: "warnbox info", role: "status" }, icon("i-info", false),
    h("span", {}, h("b", { text: "A device was removed from sync" }), "Your personal vaults have new encryption keys.", dismiss));
}

function rotationBanner() {
  const revoking = state.sync.rotation.revoking;
  const resume = button("Resume", (event) => state.sync?.rotation?.kind === "replacingPassword"
    ? openNewPassword({ resume: true })
    : openKeyDialog(event.currentTarget, { name: revoking ? deviceName(revoking) : null }, "progress"));
  const node = h("div", { class: "warnbox", id: "rotation-banner", role: state.rotationAnnounced ? null : "status" }, icon("i-alert", false),
    h("span", {}, h("b", { text: "Key update not finished" }),
      `Astra started replacing your encryption keys but didn't finish. Your codes still work. ${revoking ? `Resume to finish revoking ${deviceName(revoking)}.` : "Resume to finish."}`,
      resume,
      state.resumeFailed ? h("span", { class: "err", role: "alert" }, icon("i-alert", false), "Couldn't finish the key update. Check your connection and try again.") : null));
  state.rotationAnnounced = true;
  return node;
}

async function repaintSync(focus) {
  await refreshSync();
  const pane = document.querySelector(".sync-pane");
  if (pane) {
    pane.replaceWith(syncPane());
    if (focus) document.querySelector(`.sync-pane ${focus}`)?.focus();
  }
  paintSyncNotice();
}

async function loadDevices() {
  state.devices = "loading";
  paintDevices();
  try {
    state.devices = await invoke("sync_devices");
  } catch (failure) {
    if (failure === "locked" || failure === "stale") return route();
    state.devices = "error";
  }
  paintDevices();
}

function showDevicesToast(text) {
  clearTimeout(devicesToastTimer);
  state.devicesToast = text;
  paintDevices();
  devicesToastTimer = setTimeout(() => {
    state.devicesToast = null;
    document.querySelector("#devices > .toast")?.remove();
  }, 6000);
}

function paintDevices(container = document.getElementById("devices")) {
  if (!container) return;
  const devices = state.devices;
  const host = safeHost(state.sync.server ?? DEFAULT_SERVER);
  const toast = state.devicesToast ? h("div", { class: "toast", role: "status" }, icon("i-check"), state.devicesToast) : null;
  if (devices === "error") {
    const error = errorLine("devices-error", "Astra couldn't load your devices. Check your connection and try again.");
    error.hidden = false;
    return replace(container, toast, error, button("Try again", () => loadDevices(), "txt"));
  }
  if (!Array.isArray(devices)) {
    return replace(container, toast, h("div", { class: "facts" }, h("div", { role: "status" }, "Loading devices…", h("button", { class: "btn txt d busy", type: "button", disabled: true, tabindex: "-1", "aria-hidden": "true" }))));
  }
  const pending = ["pending", "replacingPassword"].includes(state.sync.rotation?.kind);
  const credential = state.status.password || state.status.recoveryKeySaved;
  const rows = devices.map((device) => {
    const name = deviceName(device.id, device.name);
    const detail = deviceDetail(device);
    const reasonId = `revoke-reason-${device.id.slice(0, 8)}`;
    const text = h("div", { class: "sl" }, name, detail ? h("small", { text: detail }) : null,
      !device.thisDevice && !pending && !credential ? h("small", { id: reasonId, text: NO_CREDENTIAL }) : null);
    if (device.thisDevice) return h("div", {}, text, h("small", { text: "This device" }));
    const blocked = pending || !credential;
    const revoke = h("button", { class: "btn sec d", type: "button", "aria-label": `Revoke ${name}`, "aria-disabled": blocked ? "true" : null, "aria-describedby": pending ? "rotation-banner" : !credential ? reasonId : null }, "Revoke…");
    if (blocked) revoke.classList.add("off");
    revoke.addEventListener("click", () => !blocked && openRevoke(device, revoke));
    return h("div", {}, text, revoke);
  });
  replace(container, toast, h("div", { class: "facts" }, rows),
    devices.length <= 1
      ? h("p", { class: "help", text: "Only this computer uses this account. To add another, pair it from your iPhone." })
      : h("p", { class: "help", text: `Last seen times are approximate and come from ${host}.` }));
}

function openRevoke(device, opener) {
  const name = deviceName(device.id, device.name);
  confirmDialog(opener, {
    id: "revoke-title",
    title: `Revoke ${name}?`,
    sentences: [
      `${name} will stop syncing, and Astra will replace the encryption keys for all your personal vaults.`,
      `Codes already on ${name} stay there and keep working until it's wiped. It won't get any new changes.`,
      "Your other devices that use a master password will ask for it once after the update.",
    ],
    cancel: { label: "Cancel" },
    confirm: { label: "Revoke device", danger: true, run: () => openKeyDialog(opener, { name, device: device.id }, state.status.password ? "password" : "key") },
  });
}

function openKeyDialog(opener, target, mode) {
  const { name, device, replacement } = target;
  openDialog(opener, (close) => {
    const useKey = mode === "key";
    const field = useKey ? recoveryKeyField("verify-key", "verify-error") : passwordField("Master password", "verify-password");
    const error = errorLine("verify-error", "");
    const heading = h("h2", { id: "verify-title", tabindex: "-1" });
    const esc = h("button", { class: "esc", type: "button", tabindex: "-1", "aria-label": "Cancel", onclick: () => node.cancel ? null : close() }, kbd("Esc"));
    const lead = h("p");
    const form = h("div", { class: "pbody" }, lead, field.label, useKey ? field.box : null, field.field, error);
    const progressText = "Updating the encryption keys for your personal vaults. You can keep Astra open or close it; Astra finishes next time it opens.";
    const progress = h("div", { class: "pbody", hidden: true, "aria-busy": "true" }, h("p", { text: progressText }));
    const submit = h("button", { type: "button" }, kbd("Enter"), "Continue");
    const other = !useKey && device && state.status.recoveryKeySaved
      ? h("button", { type: "button", onclick: () => openKeyDialog(opener, target, "key") }, "Use your Recovery Key instead")
      : null;
    const foot = h("div", { class: "pfoot" }, submit, other, h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc")));
    const spinner = h("div", { class: "pfoot", hidden: true, "aria-hidden": "true" }, h("span", { class: "busy" }));
    const node = h("div", { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "verify-title" },
      h("div", { class: "ptitle" }, heading, esc), form, progress, foot, spinner);
    const showForm = (message) => {
      node.cancel = undefined;
      heading.textContent = useKey ? "Enter your Recovery Key" : "Enter your master password";
      lead.textContent = replacement === "recovery" ? "Your current key stays active until you confirm you saved the replacement."
        : replacement === "password" ? "Enter your Recovery Key to replace the leaked password."
        : !device ? "Finishing the key update needs your master password on this computer."
        : useKey ? "Revoking a device needs your Recovery Key on this computer. Astra doesn't save the key you type."
        : "Revoking a device needs your master password on this computer.";
      form.hidden = false;
      foot.hidden = false;
      esc.hidden = false;
      progress.hidden = true;
      spinner.hidden = true;
      say(error, message);
      if (useKey) field.bad(Boolean(message));
      else field.field.classList.toggle("bad", Boolean(message));
      field.input.focus();
    };
    const showProgress = () => {
      node.cancel = () => {};
      heading.textContent = device ? `Revoking ${name}` : name ? `Revoking ${name}` : "Updating encryption keys";
      form.hidden = true;
      foot.hidden = true;
      esc.hidden = true;
      progress.hidden = false;
      spinner.hidden = false;
      heading.focus();
    };
    const clear = () => (useKey ? field.clear() : (field.input.value = ""));
    let running = false;
    const run = async (withSecret) => {
      if (running) return;
      const secret = withSecret ? field.input.value : null;
      if (withSecret && !secret.trim()) return field.input.focus();
      if (replacement === "password") {
        close(false);
        return openNewPassword({ recoveryKey: secret });
      }
      running = true;
      showProgress();
      let failure = null;
      try {
        if (replacement === "recovery") {
          await invoke("begin_recovery_replacement", { recoveryKey: secret });
          close(false);
          return route();
        }
        await (device
          ? invoke("revoke_device", { device, password: useKey ? null : secret, recoveryKey: useKey ? secret : null })
          : invoke("continue_rotation", { password: secret }));
      } catch (code) {
        failure = code;
      }
      clear();
      running = false;
      if (failure === "locked" || failure === "stale") {
        close(false);
        return route();
      }
      if (failure === "wrongPassword" || failure === "passwordRequired") return showForm("That password isn't right.");
      if (failure === "recoveryKeyWrong" || failure === "recoveryKeyMistyped") return showForm("That Recovery Key isn't right. Check each group against your copy.");
      if (failure === "credentialTooWeak" && !device && mode === "progress") return showForm(null);
      if (replacement) return showForm("The Recovery Key hasn't changed. Try again.");
      close(false);
      state.resumeFailed = Boolean(failure) && !device;
      state.recoveryLater = false;
      if ((await refreshStatus()).recoveryPending) return recoveryStep();
      if (!failure) {
        state.syncError = null;
        await repaintSync(state.view === "settings" ? "#devices-title" : null);
        const done = name ? `${name} revoked. Encryption keys updated.` : "Encryption keys updated.";
        if (document.getElementById("devices")) {
          showDevicesToast(done);
          loadDevices();
        } else showToast(done);
        return;
      }
      await repaintSync();
      if (["pending", "replacingPassword"].includes(state.sync?.rotation?.kind) || failure === "deviceRevoked" || !device) {
        return (document.querySelector("#rotation-banner button") ?? opener)?.focus();
      }
      const retry = failure === "syncRateLimited" ? "Too many changes right now. Try again in a few minutes." : "Check your connection and try again.";
      confirmDialog(opener, {
        id: "revoke-failed-title",
        title: `Couldn't revoke ${name}`,
        sentences: state.sync?.rotation?.kind === "idle"
          ? [`Nothing was changed. ${name} can still sync.`, retry]
          : [`Astra couldn't check whether ${name} was revoked. Open Sync again to see.`, retry],
        cancel: { label: "Cancel" },
        confirm: { label: "Try again", run: () => openKeyDialog(opener, target, state.status.password ? "password" : "key") },
      });
    };
    submit.addEventListener("click", () => run(true));
    form.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        run(true);
      }
    });
    if (useKey) field.input.addEventListener("input", () => field.bad(false));
    if (mode === "progress") {
      queueMicrotask(() => run(false));
      showProgress();
    } else showForm(null);
    return { node, focus: mode === "progress" ? heading : field.input, cleanup: clear };
  });
}

function syncPane() {
  const sync = state.sync;
  if (!sync) return h("p", { role: "status", text: "Astra couldn't read sync status." });
  const server = sync.server ?? DEFAULT_SERVER;
  const host = new URL(server).host;
  const status = h("p", { role: "status", class: "help" });
  const error = errorLine("sync-error", state.syncError ? syncErrorText(state.syncError, host) : "");
  error.hidden = !state.syncError || sync.stopped;
  const wrap = h("div", { class: "sync-pane" }, h("h2", { class: "t2", text: "Sync" }));
  const repaint = async (focus) => {
    if (!wrap.isConnected) return;
    await refreshSync();
    if (!wrap.isConnected) return;
    wrap.replaceWith(syncPane());
    const pane = document.querySelector(".sync-pane");
    (pane?.querySelector(focus) ?? document.querySelector(".cat .nav.on"))?.focus();
  };
  const cloudStatus = h("p", { role: "status", class: "help" });
  const cloudError = errorLine("cloud-error", state.cloudError ? cloudErrorText(state.cloudError, host) : "");
  cloudError.hidden = !state.cloudError;
  const cloudCancel = button("Cancel", () => invoke("cloud_cancel"), "txt");
  cloudCancel.hidden = true;
  const connectCloud = async (control) => {
    if (state.settings.lockAfter === 0) {
      return confirmDialog(control, {
        id: "cloud-lock-title",
        title: "Astra will cancel sign-in",
        sentences: [
          "Lock after is set to Immediately. Switching to your browser will lock Astra and cancel Moonstead sign-in.",
          "Choose a longer delay, then try again.",
        ],
        cancel: { label: "Cancel" },
        confirm: { label: "Change lock delay", run: () => openLockAfter(control) },
      });
    }
    const linking = sync.registered;
    const done = busy(control);
    control.disabled = true;
    for (const other of wrap.querySelectorAll(".sync-action")) other.disabled = true;
    cloudCancel.hidden = false;
    cloudStatus.textContent = "Finish signing in to Moonstead in your browser, then return here.";
    say(cloudError, "");
    say(error, "");
    let failure = null;
    try {
      await invoke("cloud_connect");
    } catch (reason) {
      failure = reason;
    } finally {
      done();
    }
    if (failure === "locked" || failure === "stale") {
      state.notice = failure === "locked" ? "cloudLocked" : "stale";
      return route();
    }
    state.cloudError = failure === "cloudCancelled" ? null : failure;
    if (!failure) {
      state.cloudLinked = true;
      state.syncError = null;
    }
    await repaint(".cloud-action");
    announce(failure === "cloudCancelled" ? "Moonstead sign-in cancelled." : failure ? cloudErrorText(failure, host) : linking ? "Linked to Moonstead." : "Sync is on.");
  };
  const action = async (control, command, args, text) => {
    const done = busy(control);
    control.disabled = true;
    status.textContent = text;
    say(error, "");
    try {
      const request = invoke(command, args);
      if (args) args.invite = null;
      await request;
      state.syncError = null;
    } catch (failure) {
      if (failure === "locked" || failure === "stale") return route();
      state.syncError = failure;
    } finally {
      done();
    }
    if (recoveryDue(await refreshStatus())) return recoveryStep();
    await repaint(state.syncError === "syncInvite" ? "#sync-token" : ".sync-action");
    if (!state.syncError) announce("Sync complete.");
  };
  if (sync.registered || sync.stopped) {
    const syncNow = button(state.syncError && !sync.stopped ? "Try again" : "Sync now", (event) =>
      state.syncError === "credentialTooWeak"
        ? openKeyDialog(event.currentTarget, { name: null }, "password")
        : action(event.currentTarget, "sync_now", undefined, `Checking ${host} for changes…`));
    syncNow.classList.add("sync-action");
    syncNow.disabled = sync.stopped;
    const review = button("Review details", (event) => showSyncAlert(event.currentTarget, host), "txt");
    const cloud = h("div", { class: "sync-fields", hidden: true });
    const paintCloud = () => {
      cloud.hidden = state.cloudLinked == null || sync.stopped || sync.revoked;
      if (state.cloudLinked) {
        return replace(cloud, [h("h3", { class: "slabel", text: "Moonstead" }),
          h("dl", { class: "meta w" }, syncFact("Linked to Moonstead", "This sync account belongs to your Moonstead account."))]);
      }
      const link = button("Link to Moonstead", (event) => connectCloud(event.currentTarget));
      link.classList.add("cloud-action");
      replace(cloud, [h("h3", { class: "slabel", text: "Moonstead" }),
        h("p", { class: "help", text: "Your vaults and codes stay as they are. Only the account link is added." }),
        link, cloudStatus, cloudCancel, cloudError]);
    };
    if (server === DEFAULT_SERVER) {
      paintCloud();
      invoke("cloud_status").then((linked) => {
        if (!cloud.isConnected || cloud.contains(document.activeElement)) return;
        state.cloudLinked = linked;
        paintCloud();
      }, () => {});
    }
    const devices = h("div", { id: "devices" });
    const showDevices = !sync.stopped && !sync.revoked;
    if (showDevices) paintDevices(devices);
    if (sync.revoked) error.hidden = true;
    const copyAccountId = button("Copy", async () => {
      try {
        await invoke("copy_sync_account_id");
        announce("Account ID copied.");
      } catch (failure) {
        if (failure === "locked" || failure === "stale") return route();
      }
    }, "txt");
    const runDeleteAccount = async (control) => {
      const done = busy(control);
      control.disabled = true;
      for (const other of wrap.querySelectorAll(".sync-action")) other.disabled = true;
      status.textContent = `Deleting sync account on ${host}…`;
      say(error, "");
      try {
        await invoke("delete_sync_account");
        state.syncError = null;
        state.cloudLinked = null;
        state.cloudError = null;
        state.devices = null;
        state.devicesError = null;
      } catch (failure) {
        if (failure === "locked" || failure === "stale") return route();
        state.syncError = failure === "syncUnsupported" ? "syncDeleteUnsupported" : failure;
      } finally {
        done();
      }
      if (recoveryDue(await refreshStatus())) return recoveryStep();
      await repaint(".sync-action");
      if (!state.syncError) announce("Sync account deleted. Your vault stays on this device.");
    };
    const deleteAccount = button("Delete sync account", (event) => {
      confirmDialog(event.currentTarget, {
        id: "delete-sync-account-title",
        title: "Delete sync account?",
        sentences: [
          `This deletes your sync account on ${host} and stops syncing across your devices.`,
          "Your vault, codes, and folders stay on this device.",
          "Your current Recovery Key stops working, and Astra creates a new one for you to save.",
        ],
        cancel: "Cancel",
        confirm: {
          label: "Delete sync account",
          danger: true,
          run: (close) => {
            close();
            runDeleteAccount(deleteAccount);
          },
        },
      });
    }, "danger");
    deleteAccount.classList.add("sync-action");
    wrap.append(
      ...(!sync.stopped && ["pending", "replacingPassword"].includes(sync.rotation?.kind) ? [rotationBanner()] : []),
      sync.revoked && !sync.stopped ? revokedBanner(null) : h("div", { class: sync.stopped ? "warnbox bad" : "sync-state", role: sync.stopped ? "alert" : "status" },
        icon(sync.stopped || state.syncError ? "i-alert" : "i-check", false),
        h("strong", { text: sync.stopped ? "Sync stopped" : state.syncError ? "Couldn't sync" : "Sync is on" }),
        sync.stopped ? review : syncNow),
      status, error,
      h("h3", { class: "slabel", text: "Vaults" }),
      h("dl", { class: "meta w" }, sync.vaults.map((vault) => syncFact(vault.name, vault.lastSyncedMs == null
        ? "Not synced yet" : `Last synced ${new Date(vault.lastSyncedMs).toLocaleString()}`))),
      h("p", { class: "help", text: `Each vault’s ‘Last synced’ time comes from a signed receipt from ${host}. This time can stay the same when there are no changes.` }),
      ...(showDevices ? [h("h3", { class: "slabel", id: "devices-title", tabindex: "-1", text: "Devices" }), devices] : []),
      cloud,
      h("h3", { class: "slabel", text: "Connection" }),
      h("dl", { class: "meta w" },
        syncFact("Sync server", h("code", { text: server })),
        sync.accountId ? h("div", {}, h("dt", { text: "Account ID" }), h("dd", {}, h("code", { text: sync.accountId }), copyAccountId)) : null),
      ...(sync.registered ? [
        h("h3", { class: "slabel", text: "Sync account" }),
        h("div", { class: "sync-fields" },
          h("p", { class: "help", text: "Delete your sync account on the server. Your vault stays on this device." }),
          deleteAccount),
      ] : []),
    );
    return wrap;
  }
  const inviteRequired = state.syncError === "syncInvite";
  const token = passwordField("Invite token", "sync-token");
  token.field.classList.add("keyf");
  token.input.setAttribute("aria-describedby", "sync-error sync-token-help");
  if (inviteRequired) {
    token.input.setAttribute("aria-invalid", "true");
    token.field.classList.add("bad");
  }
  const tokenBox = h("div", { hidden: !inviteRequired, class: "sync-fields" },
    token.label, token.field,
    h("p", { class: "help", id: "sync-token-help", text: "Enter the invite token from your server operator if this server requires one." }));
  const showInvite = button("Have an invite token?", () => {
    tokenBox.hidden = false;
    showInvite.hidden = true;
    token.input.focus();
  }, "txt");
  if (inviteRequired) showInvite.hidden = true;
  const address = textField("Server address", "sync-server", server);
  address.input.setAttribute("aria-describedby", "sync-address-help");
  const addressBox = h("div", { hidden: true, class: "sync-fields" }, address.label, address.field,
    h("p", { class: "help", id: "sync-address-help", text: "Enter an address starting with https://. Once Astra saves the server address for this account, it stays fixed in this version." }),
    button("Reset to default", () => { address.input.value = DEFAULT_SERVER; check(); address.input.focus(); }, "txt"));
  const change = button("Use another server", () => { addressBox.hidden = false; change.hidden = true; address.input.focus(); address.input.select(); }, "txt");
  const submit = button(sync.server ? "Finish setting up sync" : "Turn on sync", () => {
    const message = serverError(address.input.value);
    if (message) {
      say(error, message);
      address.input.setAttribute("aria-invalid", "true");
      return address.input.focus();
    }
    const args = { server: address.input.value, invite: token.input.value || null };
    token.input.value = "";
    token.field.inert = true;
    addressBox.inert = true;
    change.disabled = true;
    showInvite.disabled = true;
    action(submit, "turn_on_sync", args, `Connecting to ${safeHost(args.server)}…`);
  }, "pri");
  submit.classList.add("sync-action");
  const connect = button("Continue with Moonstead", (event) => connectCloud(event.currentTarget), "pri");
  connect.classList.add("cloud-action");
  connect.disabled = !sync.ready;
  const cloud = h("div", { class: "sync-fields" }, connect,
    h("p", { class: "help", text: "Sign in or create a Moonstead account. The codes already in this vault stay as they are and keep working." }),
    cloudStatus, cloudCancel, cloudError);
  const check = () => {
    const onCloud = (sync.server ?? address.input.value) === DEFAULT_SERVER;
    cloud.hidden = !onCloud;
    submit.classList.toggle("pri", !onCloud);
    submit.classList.toggle("sec", onCloud);
    submit.disabled = !sync.ready || (inviteRequired && !token.input.value);
    address.input.removeAttribute("aria-invalid");
    token.input.removeAttribute("aria-invalid");
    token.field.classList.remove("bad");
  };
  address.input.addEventListener("input", check);
  token.input.addEventListener("input", check);
  check();
  submit.disabled = !sync.ready || inviteRequired;
  wrap.append(
    h("h3", { class: "t2", text: "Sync your vaults" }),
    h("p", { text: "Keep your personal vaults in sync across your devices. Your accounts, setup keys and folder names are encrypted on this computer before they leave it." }),
    h("dl", { class: "meta w" },
      syncFact("End-to-end encrypted", "The sync server can’t read your account details, setup keys or folder names."),
      syncFact("Password and Recovery Key", "Astra Sync doesn’t send your master password or Recovery Key to the server."),
      syncFact("What the server sees", "Sync metadata, including account, device and vault IDs, public keys, vault and record counts, padded record sizes, when records change, sync timing and your IP address."),
      syncFact("Sync server", h("code", { text: server }))),
    !sync.server ? change : h("p", { class: "help", text: "Astra saved this server address. Finish setting up sync with the same server." }),
    addressBox, showInvite, tokenBox,
    !sync.ready ? h("p", { class: "warnbox", text: syncErrorText(sync.blocked, host) }) : "",
    status, error, cloud, submit,
    h("p", { class: "help", text: "On the first compatible connection, Astra saves the server’s receipt-signing key." }),
  );
  return wrap;
}

function lockAfterLabel(seconds) {
  return LOCK_CHOICES.find(([value]) => value === seconds)?.[1] ?? "5 minutes";
}

function securityPane() {
  const change = h("button", { class: "btn sec d", type: "button" }, "Change");
  change.addEventListener("click", () => openLockAfter(change));
  const status = state.status;
  const keyringOnly = status.keyring && !status.password;
  const canSet = keyringOnly && status.recoveryKeySaved;
  const setOne = canSet ? h("button", { class: "btn sec d", type: "button" }, "Set one") : null;
  setOne?.addEventListener("click", () => openSetPassword(setOne));
  const canReplace = state.sync?.registered && state.sync.rotation.kind === "idle" && status.recoveryKeySaved;
  const leaked = canReplace && status.password ? button("Replace leaked password", (event) => openKeyDialog(event.currentTarget, { replacement: "password" }, "key"), "sec") : null;
  const recovery = canReplace ? button("Replace Recovery Key", (event) => openKeyDialog(event.currentTarget, { replacement: "recovery" }, "key"), "sec") : null;
  return [
    h("h2", { class: "t2", text: "Security" }),
    keyringOnly
      ? h(
          "div",
          { class: "warnbox" },
          icon("i-alert", false),
          h(
            "span",
            {},
            h("b", { text: "No master password is set" }),
            canSet
              ? "Anyone signed in to this computer account can open Astra. Set a master password to stop a person at this computer from opening it. A master password doesn't stop a program running in this account."
              : "Anyone signed in to this computer account can open Astra. Setting a master password needs a saved Recovery Key, and this vault has none.",
          ),
        )
      : null,
    h("h3", { class: "slabel", text: "Unlock" }),
    h(
      "dl",
      { class: "meta w" },
      h("div", {}, h("dt", { text: "Master password" }), h("dd", {}, status.password ? "Set" : "Not set", setOne, leaked)),
      recovery ? h("div", {}, h("dt", { text: "Recovery Key" }), h("dd", {}, recovery)) : null,
      h("div", {}, h("dt", { text: "Lock after" }), h("dd", {}, lockAfterLabel(state.settings.lockAfter), change)),
      h("div", {}, h("dt", { text: "Lock when the screen locks" }), state.screenLockAvailable
        ? h("dd", { text: WINDOWS ? "When Windows reports it" : "When the desktop reports it" })
        : h("dd", { class: "flag", text: "Not available on this desktop" })),
    ),
    h("h3", { class: "slabel", text: "Codes" }),
    h(
      "dl",
      { class: "meta w" },
      h("div", {}, h("dt", {}, "Clear clipboard after", h("small", { text: WINDOWS ? "Unless you copy something else first. Codes stay out of clipboard history." : "Astra will try. Linux can't guarantee it." })), h("dd", { text: `${state.settings.clearAfter} seconds` })),
    ),
    h("h3", { class: "slabel", text: "Device" }),
    h("dl", { class: "meta w" }, h("div", {}, h("dt", { text: "Protection on this computer" }), h("dd", { text: protectionLabel(state.protection) }))),
  ];
}

function openSetPassword(opener, reentry = false) {
  openDialog(opener, (close) => {
    const recovery = recoveryKeyField("set-recovery", "set-recovery-help set-error");
    const first = passwordField("Master password", "set-password");
    const again = passwordField("Type it again", "set-again");
    const meter = strengthMeter();
    const error = errorLine("set-error", "");
    let strength = "weak";
    const check = async () => {
      strength = first.input.value ? await invoke("password_strength", { password: first.input.value }) : "weak";
      meter.paint(first.input.value ? strength : null);
    };
    first.input.addEventListener("input", check);
    let working = false;
    const cancel = async () => {
      if (working) return;
      close();
      if (reentry) {
        await invoke("lock");
        await route();
      }
    };
    const save = async () => {
      if (working) return;
      if (strength === "weak") return say(error, "Use at least 8 characters with 5 different characters.");
      if (first.input.value !== again.input.value) return say(error, "These don't match. Type the same password in both fields.");
      working = true;
      try {
        await invoke("set_master_password", { recoveryKey: recovery.input.value, password: first.input.value, leaked: false });
      } catch (code) {
        working = false;
        if (code === "locked") return route();
        return say(error, unlockErrors.words(code));
      }
      first.input.value = "";
      again.input.value = "";
      recovery.clear();
      close(false);
      if (reentry) return route();
      await openSettings("security");
    };
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "set-title" },
      titleBar("set-title", "Set a master password", cancel),
      h(
        "div",
        { class: "pbody" },
        h("p", { text: reentry ? "Your encryption keys were updated. Set your master password to see your codes." : "With one, Astra asks for it every time you unlock on this computer. Nobody can reset it, not Astra and not Scala Studios." }),
        recovery.label,
        recovery.box,
        recovery.field,
        h("span", { class: "help", id: "set-recovery-help", text: "Astra asks for your Recovery Key to check it's you." }),
        first.label,
        first.field,
        meter.node,
        again.label,
        again.field,
        error,
      ),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: save }, kbd("Enter"), "Set master password"), h("span", { class: "grow" }), h("button", { type: "button", onclick: cancel }, "Cancel", kbd("Esc"))),
    );
    node.cancel = cancel;
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && event.target.tagName !== "BUTTON") {
        event.preventDefault();
        save();
      }
    });
    return {
      node,
      focus: recovery.input,
      cleanup: () => {
        recovery.clear();
        first.input.value = "";
        again.input.value = "";
      },
    };
  });
}

function radioGroup(label, choices, current, onPick) {
  const buttons = choices.map(([value, text, detail]) =>
    h(
      "button",
      { class: "opt", type: "button", role: "radio", "aria-checked": String(value === current), tabindex: value === current ? "0" : "-1", dataset: { value: String(value) }, onclick: () => onPick(value) },
      h("span", { class: "radio", "aria-hidden": "true" }),
      h("span", { class: "sl" }, text, detail ? h("small", { text: detail }) : null),
    ),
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
  const shortcut = state.shortcut;
  const copyCommand = h("button", { class: "btn sec d", type: "button" }, "Copy command");
  copyCommand.addEventListener("click", async () => {
    await invoke("copy_command");
    announce("Command copied.");
  });
  const quit = h("button", { class: "btn sec d", type: "button", onclick: () => invoke("quit") }, "Quit Astra", kbd("Ctrl Q"));
  return [
    h("h2", { class: "t2", text: "App settings" }),
    h("h3", { class: "slabel", text: "Appearance" }),
    group,
    h("h3", { class: "slabel", text: "Quick search" }),
    shortcut?.portal
      ? h("dl", { class: "meta w" }, h("div", {}, h("dt", { text: "Shortcut" }), h("dd", { text: shortcut.keys ?? "Not set" })))
      : WINDOWS
        ? h("dl", { class: "meta w" }, h("div", {}, h("dt", { text: "Open quick search" }), h("dd", { text: "From the Astra icon by the clock" })))
        : h(
          "dl",
          { class: "meta w" },
          h("div", {}, h("dt", {}, "Shortcut", h("small", { text: "Set in your desktop's keyboard settings, not in Astra." })), h("dd", {}, h("span"), copyCommand)),
          h("div", {}, h("dt", { text: "Command to run" }), h("dd", {}, h("code", { text: "astra-desktop --quick-search" }))),
        ),
    h("h3", { class: "slabel", text: "This computer" }),
    h("dl", { class: "meta w" }, h("div", {}, h("dt", {}, "Quit Astra", h("small", { text: "Stops quick search until you open Astra again." })), h("dd", {}, h("span"), quit))),
    h("h3", { class: "slabel", text: "About" }),
    h(
      "dl",
      { class: "meta w" },
      h("div", {}, h("dt", { text: "Version" }), h("dd", { text: state.version })),
      h("div", {}, h("dt", { text: "Report a security problem" }), h("dd", { text: "security@scala.gg" })),
      h("div", {}, h("dt", {}, "Service icons", h("small", { text: "Names and logos are trademarks of their owners." })), h("dd", { text: "Simple Icons" })),
    ),
  ];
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
      if (state.pane === "sync") return close();
      close(false);
      await openSettings("security");
    };
    const screenLock = state.screenLockAvailable
      ? WINDOWS ? "Astra also locks when Windows reports a screen lock or sleep." : "Astra also locks when the desktop reports a screen lock or sleep. Some screen lockers don't report it."
      : "Astra can't detect screen locks on this desktop. Lock Astra before you step away.";
    const node = h(
      "div",
      { class: "pop", role: "dialog", "aria-modal": "true", "aria-labelledby": "lock-title", "aria-describedby": "lock-help" },
      titleBar("lock-title", "Lock after", () => close()),
      h("div", { class: "pbody" }, group, h("span", { class: "help", id: "lock-help", text: `Timed delays count from your last key press or click in Astra, including time asleep. ${screenLock}` })),
      h("div", { class: "pfoot" }, h("button", { type: "button", onclick: done }, kbd("Enter"), "Done"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Cancel", kbd("Esc"))),
    );
    node.addEventListener("keydown", (event) => {
      if (event.key === "Enter" && group.contains(event.target)) {
        event.preventDefault();
        done();
      }
    });
    return { node, focus: buttons.find((button) => button.getAttribute("aria-checked") === "true") };
  });
}

function keepRunningNotice() {
  confirmDialog(document.activeElement, {
    id: "running-title",
    title: "Astra keeps running",
    sentences: [
      "Closing this window locks your vault and leaves Astra running, so your quick search shortcut still works. Quick search asks you to unlock first.",
      "To stop Astra, choose Quit Astra. Later, Quit Astra is in Settings and on Ctrl Q.",
    ],
    cancel: { label: "Quit Astra", run: () => invoke("quit") },
    confirm: { label: "Keep running", key: true, focus: true, run: (close) => { close(false); invoke("keep_running"); } },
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

const KEY_NAMES = { ArrowUp: "↑", ArrowDown: "↓", Escape: "Esc" };

function chord(event) {
  const base = KEY_NAMES[event.key] ?? (event.key.length === 1 ? event.key.toUpperCase() : event.key);
  const shift = event.shiftKey && !(event.key.length === 1 && !/\p{L}/u.test(event.key));
  return [event.ctrlKey && "Ctrl", event.altKey && "Alt", shift && "Shift", base].filter(Boolean).join(" ");
}

function menuKey() {
  const focused = document.activeElement;
  if (focused?.openMenu) return focused.openMenu();
  if (main) rowMenu(selectedRow(), focused);
}

const UNLOCKED_KEYS = {
  "Ctrl L": () => invoke("lock"),
  "Ctrl ,": () => openSettings(),
  "Ctrl /": () => openShortcuts(document.activeElement),
};

const LIST_KEYS = {
  "Ctrl K": () => {
    main.search.focus();
    main.search.select();
  },
  "Ctrl N": () => state.filter.kind !== "trash" && openAdd(document.activeElement),
  "Ctrl D": () => toggleFavourite(selectedRow()),
  F2: () => (document.activeElement?.folderKeys ? document.activeElement.folderKeys.F2() : openEdit(selectedRow(), document.activeElement)),
  "Ctrl Shift M": () => openMove(selectedRow(), document.activeElement),
  "Alt ↑": () => reorder(selectedRow(), "up"),
  "Alt ↓": () => reorder(selectedRow(), "down"),
  "Shift F10": menuKey,
  ContextMenu: menuKey,
  Delete: (typing) => {
    if (typing) return false;
    if (document.activeElement?.folderKeys) return document.activeElement.folderKeys.Delete();
    confirmTrash(selectedRow(), document.activeElement);
  },
};

const ELSEWHERE_KEYS = ["↑", "↓", "Enter", "Esc", "F6", "Ctrl Q"];

const SHORTCUTS = [
  [
    ["Find and copy", [["Focus search", ["Ctrl K"]], ["Move through the list", ["↑", "↓"]], ["Copy the selected code", ["Enter"]], ["Clear search, close a dialog", ["Esc"]]]],
    ["Astra", [["Next pane", ["F6"]], ["Settings", ["Ctrl ,"]], ["Lock the vault", ["Ctrl L"]], ["Show this list", ["Ctrl /"]], ["Quit Astra", ["Ctrl Q"]]]],
  ],
  [
    [
      "Accounts",
      [
        ["Add account", ["Ctrl N"]],
        ["Add to or remove from Favourites", ["Ctrl D"]],
        ["Edit", ["F2"]],
        ["Move to a folder or vault", ["Ctrl Shift M"]],
        ["Move up or down", ["Alt ↑", "Alt ↓"]],
        ["Move to Trash", ["Delete"]],
        ["Open the row menu", ["Shift F10"]],
      ],
    ],
  ],
];

function works(keys) {
  return keys.every((name) => name in UNLOCKED_KEYS || name in LIST_KEYS || ELSEWHERE_KEYS.includes(name));
}

function openShortcuts(opener) {
  openDialog(opener, (close) => {
    const quick = state.shortcut?.portal && state.shortcut.keys;
    const columns = SHORTCUTS.map((groups, index) =>
      h(
        "div",
        { class: "facts" },
        groups.map(([heading, rows]) => [
          h("h3", { class: "lab", text: heading }),
          rows.filter(([, keys]) => works(keys)).map(([label, keys]) => h("div", {}, label, h("span", {}, keys.map((name) => h("kbd", { class: "kbd", text: name }))))),
        ]),
        index === SHORTCUTS.length - 1
          ? [h("h3", { class: "lab", text: "From anywhere" }), h("div", {}, "Quick search", quick ? h("span", {}, h("kbd", { class: "kbd", text: quick })) : h("small", { text: "Set in your desktop's settings" }))]
          : null,
      ),
    );
    const node = h(
      "div",
      { class: "pop wide", role: "dialog", "aria-modal": "true", "aria-labelledby": "keys-title" },
      titleBar("keys-title", "Keyboard shortcuts", () => close()),
      h("div", { class: "pbody" }, h("div", { class: "two keys" }, columns)),
      h("div", { class: "pfoot" }, h("span"), h("span", { class: "grow" }), h("button", { type: "button", onclick: () => close() }, "Close", kbd("Esc"))),
    );
    return { node, focus: node.querySelector(".pfoot button") };
  });
}

function onKey(event) {
  const name = chord(event);
  if (name === "Ctrl Q") {
    event.preventDefault();
    invoke("quit");
    return;
  }
  if (menu) return;
  if (event.key === "Escape" && dialog) {
    event.preventDefault();
    const cancel = dialog.scrim.firstChild.cancel;
    if (cancel) cancel();
    else dialog.close();
    return;
  }
  if (dialog) return;
  const firstAccount = main?.empty.querySelector(".first-account");
  if (firstAccount && !UNLOCKED_KEYS[name]) {
    if (event.key === "Escape") firstAccount.cancel();
    if (name === "Ctrl N" || name === "Ctrl K") event.preventDefault();
    return;
  }
  if (!pairing && event.key === "Escape" && root.querySelector(".password .back")) {
    root.querySelector(".password .back").click();
    return;
  }
  if (pairing && event.key === "Escape") {
    event.preventDefault();
    cancelPairing();
    return;
  }
  const typing = ["INPUT", "SELECT", "TEXTAREA"].includes(document.activeElement?.tagName);
  const unlocked = Boolean(state.library) && (main || state.view === "settings");
  if (event.key === "F6") {
    event.preventDefault();
    return cyclePane(event.shiftKey);
  }
  if (!unlocked) return;
  const run = UNLOCKED_KEYS[name] ?? (main ? LIST_KEYS[name] : null);
  if (run) {
    if (run(typing) !== false) event.preventDefault();
  } else if (event.key === "Escape" && state.view === "settings") {
    event.preventDefault();
    codes();
  }
}

start();
