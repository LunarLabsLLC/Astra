import { h, svg } from "./dom.js";
import { invoke } from "./ipc.js";

const DRAW = [["M", 2], ["L", 2], ["Q", 4], ["C", 6], ["Z", 0]];
let catalog = null;

export async function loadServiceIcons() {
  catalog = await invoke("service_icons").catch(() => null);
}

const own = (map, name) => (Object.hasOwn(map, name) ? map[name] : undefined);

const normalise = (text) => text.normalize("NFKD").toLowerCase().replace(/[^a-z0-9]/g, "");

function slugForDomain(issuer) {
  for (const token of issuer.toLowerCase().split(/[\s()[\]<>,;|]+/)) {
    if (token.includes("@")) continue;
    let host = token.replace(/^.*?:\/\//, "").split(/[/:?#]/)[0].replace(/^\.+|\.+$/g, "");
    if (/[^a-z0-9.-]/.test(host)) continue;
    while (host.includes(".")) {
      const slug = own(catalog.domains, host);
      if (slug) return slug;
      host = host.slice(host.indexOf(".") + 1);
    }
  }
  return null;
}

function serviceFor({ issuer, name }) {
  if (!catalog) return null;
  for (const text of [issuer, name]) {
    const slug = text && own(catalog.names, normalise(text));
    if (slug) return catalog.icons[slug];
  }
  return issuer ? catalog.icons[slugForDomain(issuer)] : null;
}

function outline(commands) {
  let path = "";
  for (let at = 0; at < commands.length; ) {
    const [letter, count] = DRAW[commands[at]];
    path += letter + commands.slice(at + 1, at + 1 + count).join(" ");
    at += 1 + count;
  }
  return path;
}

export function serviceIcon(row) {
  const service = serviceFor(row);
  if (!service) return null;
  const glyph = svg("svg", { viewBox: "0 0 24 24" });
  glyph.append(svg("path", { d: outline(service.path) }));
  const node = h("span", { class: "mono service", "aria-hidden": "true" }, glyph);
  if (service.light) node.style.setProperty("--brand-light", `#${service.light}`);
  if (service.dark) node.style.setProperty("--brand-dark", `#${service.dark}`);
  return node;
}
