import { h, icon } from "./dom.js";
import { invoke } from "./ipc.js";
import { serviceIcon } from "./services.js";

export const EXPIRING = 5;
export const COPIED = (seconds) => `Copied. Astra will try to clear it after ${seconds} seconds.`;

export const title = (row) => row.name || row.issuer || row.account;

export function subtitle(row) {
  if (row.name) return [row.issuer, row.account].filter(Boolean).join(" · ");
  return row.issuer ? row.account : "";
}

export const place = (row) => (row.folderName ? `${row.vaultName} › ${row.folderName}` : row.vaultName);

const SHORT_DAY = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short" });

export const deletedLine = (row) => `${place(row)} · deleted ${SHORT_DAY.format(new Date(row.trashedAt * 1000))}`;

export function monogram(row) {
  const service = serviceIcon(row);
  if (service) return service;
  const name = title(row).trim();
  const tone = ((name.codePointAt(0) ?? 0) + (name.codePointAt(1) ?? 0) + name.length) % 6;
  return h("span", { class: `mono tone-${tone}`, "aria-hidden": "true", text: Array.from(name)[0]?.toLocaleUpperCase() ?? "?" });
}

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
    node.replaceChildren(h("s"), h("s"));
    return;
  }
  const half = Math.floor(code.code.length / 2);
  node.className = code.period && code.remaining <= EXPIRING ? "code warn" : "code";
  node.replaceChildren(code.code.slice(0, half), h("i", { text: code.code.slice(half) }));
}

function paintCountdown(node, code) {
  node.hidden = !code?.period;
  if (!code?.period) return;
  const t = (code.remaining / code.period) * 100;
  const previous = Number(node.style.getPropertyValue("--t"));
  node.classList.toggle("jump", t > previous);
  node.classList.toggle("warn", code.remaining <= EXPIRING);
  node.style.setProperty("--t", String(t));
  node.lastChild.textContent = `${code.remaining} s`;
}

export function spoken(row, code, actions = false) {
  const parts = [title(row), subtitle(row)];
  if (row.differentKey) parts.push("Same account, different key");
  parts.push(row.vaultName);
  if (row.folderName) parts.push(row.folderName);
  if (row.trashed) parts.push("in Trash");
  else if (code) parts.push(`code ${Array.from(code.code).join(" ")}`, code.period ? `${code.remaining} seconds left` : null);
  else parts.push("code hidden");
  if (actions && !row.trashed) parts.push("Actions available");
  return parts.filter(Boolean).join(", ");
}

export function rowNode(row, query, { onSelect, onCopy, onFocus, onMenu }) {
  const where = row.trashed
    ? h("span", { class: "rwhere" }, icon("i-person"), deletedLine(row))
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
      onfocus: (event) => onFocus?.(event.currentTarget),
      oncontextmenu: (event) => {
        event.preventDefault();
        onMenu?.(row, node);
      },
    },
    monogram(row),
    h(
      "span",
      { class: "rtext", "aria-hidden": "true" },
      h("span", { class: "rtitle" }, highlight(title(row), query)),
      subtitle(row) ? h("span", { class: "rsub" }, highlight(subtitle(row), query)) : null,
      where,
    ),
    row.trashed ? null : h("span", { class: "rcode", "aria-hidden": "true" }, code, countdown),
  );
  node.setAttribute("aria-label", spoken(row, null, Boolean(onMenu)));
  return { node, code, countdown };
}

export class Board {
  constructor() {
    this.items = new Map();
    this.latest = new Map();
    this.timer = null;
    this.onCounter = null;
    this.actions = false;
  }

  speak(row, node) {
    node.setAttribute("aria-label", spoken(row, this.latest.get(key(row)) ?? null, this.actions));
  }

  clear() {
    this.items.clear();
  }

  track(row, parts) {
    if (row.trashed) return;
    const existing = this.items.get(key(row));
    const entry = existing ?? { row, views: [] };
    entry.row = row;
    entry.views.push(parts);
    this.items.set(key(row), entry);
    if (this.latest.has(key(row))) {
      const code = this.latest.get(key(row));
      if (parts.code) paintCode(parts.code, code);
      if (parts.countdown) {
        parts.countdown.style.setProperty("--t", "0");
        paintCountdown(parts.countdown, code);
      }
    }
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
    this.latest.clear();
  }

  async tick() {
    const entries = [...this.items.values()];
    if (!entries.length) return;
    const codes = await invoke("codes", { entries: entries.map((entry) => ref(entry.row)) });
    let counterChanged = false;
    entries.forEach((entry, index) => {
      const code = codes[index];
      const previous = this.latest.get(key(entry.row));
      const changed = previous?.code !== code?.code || !this.latest.has(key(entry.row));
      if (changed && !entry.row.period && this.latest.has(key(entry.row))) counterChanged = true;
      this.latest.set(key(entry.row), code);
      for (const view of entry.views) {
        if (view.code) paintCode(view.code, code);
        if (view.countdown) paintCountdown(view.countdown, code);
        if (view.node && changed) view.node.setAttribute("aria-label", spoken(entry.row, code, this.actions));
      }
    });
    if (counterChanged) this.onCounter?.();
  }
}
