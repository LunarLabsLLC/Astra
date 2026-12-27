import { h, icon, WINDOWS } from "./dom.js";

export function passwordField(labelText, id) {
  const input = h("input", { id, type: "password", autocomplete: "off", spellcheck: "false" });
  const caps = h("span", { class: "cap", role: "status", hidden: true, text: "Caps Lock" });
  const detect = (event) => { caps.hidden = !event.getModifierState("CapsLock"); };
  input.addEventListener("keydown", detect);
  input.addEventListener("keyup", detect);
  input.addEventListener("blur", () => { caps.hidden = true; });
  const reveal = h("button", { class: "reveal", type: "button", "aria-label": "Show password", "aria-pressed": "false" }, icon("i-eye"));
  const show = (shown) => {
    input.type = shown ? "text" : "password";
    reveal.setAttribute("aria-pressed", String(shown));
    reveal.setAttribute("aria-label", shown ? "Hide password" : "Show password");
  };
  reveal.addEventListener("click", () => {
    show(input.type === "password");
    input.focus();
  });
  return {
    input,
    hide: () => show(false),
    label: h("label", { class: "flabel", for: id, text: labelText }),
    field: h("div", { class: "dfield" }, icon("i-lock"), input, caps, reveal),
  };
}

export function recoveryKeyField(id, describedBy) {
  const input = h("input", { id, type: "text", spellcheck: "false", autocomplete: "off", "aria-describedby": describedBy });
  const groups = Array.from({ length: 14 }, () => h("span"));
  const box = h("div", { class: "rkey entry", "aria-hidden": "true", onclick: () => input.focus() }, groups);
  const field = h("div", { class: "dfield keyf" }, icon("i-key"), input);
  const paint = () => {
    const text = input.value.toUpperCase().replace(/[\s-]/g, "");
    groups.forEach((group, index) => (group.textContent = text.slice(index * 4, index * 4 + 4)));
  };
  input.addEventListener("input", paint);
  return {
    input,
    box,
    field,
    label: h("label", { class: "flabel", for: id, text: "Recovery Key" }),
    bad(on) {
      box.classList.toggle("bad", on);
      field.classList.toggle("bad", on);
      input.setAttribute("aria-invalid", String(on));
    },
    clear() {
      input.value = "";
      paint();
    },
  };
}

const LEVELS = { weak: [1, "Weak"], fair: [2, "Fair"], strong: [3, "Strong"], veryStrong: [4, "Very strong"] };

export function strengthMeter() {
  const bars = [0, 1, 2, 3].map(() => h("i"));
  const word = h("span");
  const node = h("div", { class: "meter", role: "status", hidden: true }, bars, word);
  return {
    node,
    paint(strength) {
      node.hidden = !strength;
      if (!strength) return;
      const [level, text] = LEVELS[strength];
      bars.forEach((bar, index) => bar.classList.toggle("on", index < level));
      word.textContent = text;
    },
  };
}

export const unlockErrors = {
  words(code) {
    if (code === "wrongPassword" || code === "passwordRequired") return "That isn't your master password. The vault is still locked.";
    if (code === "damaged") return "This vault is damaged. The vault on this computer can't be read.";
    if (code === "storage") return "Astra can't read the vault file on this computer.";
    if (code === "recoveryKeyMistyped") return "That Recovery Key is mistyped. Check each group against your copy. The vault is still locked.";
    if (code === "recoveryKeyWrong") return "That Recovery Key doesn't open this vault. The vault is still locked.";
    if (code === "weakPassword") return "Use at least 8 characters with 5 different characters.";
    return "Astra couldn't unlock the vault. It is still locked.";
  },
  keyMissing() {
    return h("div", { class: "warnbox" }, icon("i-alert", false), h("span", {}, h("b", { text: "The key to this vault is missing" }), "This computer no longer has the key that opens your vault. Your accounts are still here, locked."));
  },
  keyring() {
    return h("div", { class: "warnbox" }, icon("i-alert", false), h("span", {}, ...(WINDOWS
      ? [h("b", { text: "Astra couldn't reach Windows Credential Manager" }), "It holds the key that opens your vault. Restart your computer, then try again. Your accounts are still here, locked."]
      : [h("b", { text: "Astra couldn't reach this computer's keyring" }), "The keyring holds the key that opens your vault. Unlock the keyring, then try again. Your accounts are still here, locked."])));
  },
  damaged() {
    return h("div", { class: "warnbox" }, icon("i-alert", false), h("span", {}, h("b", { text: "This vault is damaged" }), "The vault on this computer can't be read."));
  },
};
