import { h, icon } from "./dom.js";
import { invoke } from "./ipc.js";

export const EXPIRING = 5;
export const COPIED = (seconds) => `Copied. Astra will try to clear it after ${seconds} seconds.`;

export const title = (row) => row.name || row.issuer || row.account;

export function subtitle(row) {
  if (row.name) return [row.issuer, row.account].filter(Boolean).join(" · ");
  return row.issuer ? row.account : "";
}

export const place = (row) => (row.folderName ? `${row.vaultName} › ${row.folderName}` : row.vaultName);

export const monogram = (row) => Array.from(title(row).trim())[0]?.toLocaleUpperCase() ?? "?";

export const ref = (row) => ({ vault: row.vault, id: row.id });

export const key = (row) => `${row.vault}:${row.id}`;

export function highlight(text, query) {
  const needle = query.trim().toLocaleLowerCase();
  if (!needle) return [text];
  const index = text.toLocaleLowerCase().indexOf(needle);
  if (index < 0) return [text];
  return [text.slice(0, index), h("u", { text: text.slice(index, index + needle.length) }), text.slice(index + needle.length)];
}

export function codeNode(className = "code") {
  return h("span", { class: className, "aria-hidden": "true" });
}

export function countdownNode() {
  const node = h("span", { class: "cd", "aria-hidden": "true" }, h("i"), h("b"));
  node.style.setProperty("--t", "100");
  return node;
}

function paintCode(node, code) {
  if (!code) {
    node.className = "code hid";
    node.replaceChildren(h("s"));
    return;
  }
  const half = Math.floor(code.code.length / 2);
  node.className = code.remaining <= EXPIRING ? "code warn" : "code";
  node.replaceChildren(code.code.slice(0, half), h("i", { text: code.code.slice(half) }));
}

function paintCountdown(node, code) {
  node.hidden = !code;
  if (!code) return;
  const t = (code.remaining / code.period) * 100;
  const previous = Number(node.style.getPropertyValue("--t"));
  node.classList.toggle("jump", t > previous);
  node.classList.toggle("warn", code.remaining <= EXPIRING);
  node.style.setProperty("--t", String(t));
  node.lastChild.textContent = `${code.remaining} s`;
}

export function spoken(row, code) {
  const parts = [title(row), subtitle(row)];
  if (row.differentKey) parts.push("Same account, different key");
  parts.push(row.vaultName);
  if (row.folderName) parts.push(row.folderName);
  if (row.trashed) parts.push("in Trash");
  else if (code) parts.push(`code ${Array.from(code.code).join(" ")}`, `${code.remaining} seconds left`);
  else parts.push("code hidden");
  return parts.filter(Boolean).join(", ");
}

export function rowNode(row, query, { onSelect, onCopy }) {
  const where = row.trashed
    ? h("span", { class: "rwhere" }, icon("i-undo"), `Restores to ${place(row)}`)
    : row.differentKey
      ? h("span", { class: "rwhere flag" }, icon("i-alert"), "Same account, different key")
      : h("span", { class: "rwhere" }, icon("i-person"), place(row));
  const code = codeNode();
  const countdown = countdownNode();
  const node = h(
    "li",
    {
      class: "drow",
      role: "listitem",
      tabindex: "-1",
      dataset: { key: key(row) },
      onclick: () => onSelect(row, node),
      ondblclick: () => onCopy?.(row),
    },
    h("span", { class: "mono", "aria-hidden": "true", text: monogram(row) }),
    h(
      "span",
      { class: "rtext", "aria-hidden": "true" },
      h("span", { class: "rtitle" }, highlight(title(row), query)),
      subtitle(row) ? h("span", { class: "rsub" }, highlight(subtitle(row), query)) : null,
      where,
    ),
    row.trashed ? null : h("span", { class: "rcode", "aria-hidden": "true" }, code, countdown),
  );
  node.setAttribute("aria-label", spoken(row, null));
  return { node, code, countdown };
}

export class Board {
  constructor() {
    this.items = new Map();
    this.timer = null;
  }

  clear() {
    this.items.clear();
  }

  track(row, parts, extra = []) {
    if (row.trashed) return;
    const existing = this.items.get(key(row));
    const entry = existing ?? { row, views: [] };
    entry.row = row;
    entry.views.push({ ...parts, extra });
    this.items.set(key(row), entry);
  }


  start() {
    if (this.timer) return;
    const tick = () => this.tick().catch(() => {});
    tick();
    this.timer = setInterval(tick, 1000);
  }

  stop() {
    clearInterval(this.timer);
    this.timer = null;
    this.items.clear();
  }

  async tick() {
    const entries = [...this.items.values()];
    if (!entries.length) return;
    const codes = await invoke("codes", { entries: entries.map((entry) => ref(entry.row)) });
    entries.forEach((entry, index) => {
      const code = codes[index];
      for (const view of entry.views) {
        if (view.code) paintCode(view.code, code);
        if (view.countdown) paintCountdown(view.countdown, code);
        if (view.node) view.node.setAttribute("aria-label", spoken(entry.row, code));
        for (const extra of view.extra) {
          paintCode(extra.code, code);
          paintCountdown(extra.countdown, code);
        }
      }
    });
  }
}
