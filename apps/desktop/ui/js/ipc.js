const tauri = window.__TAURI__;

export const invoke = (command, args) => tauri.core.invoke(command, args);
export const listen = (event, handler) => tauri.event.listen(event, (message) => handler(message.payload));

let lastActivity = 0;
export function watchActivity() {
  const report = () => {
    const now = Date.now();
    if (now - lastActivity < 5000) return;
    lastActivity = now;
    invoke("activity").catch(() => {});
  };
  for (const type of ["keydown", "pointerdown", "wheel"]) {
    window.addEventListener(type, report, { capture: true, passive: true });
  }
}

export async function applyTheme() {
  const system = matchMedia("(prefers-color-scheme: dark)");
  let theme = "system";
  const paint = () => {
    const dark = theme === "dark" || (theme === "system" && system.matches);
    document.documentElement.classList.toggle("t-dark", dark);
    document.documentElement.classList.toggle("t-light", !dark);
  };
  const settings = await invoke("settings");
  theme = settings.theme;
  paint();
  system.addEventListener("change", paint);
  await listen("astra://settings", (updated) => {
    theme = updated.theme;
    paint();
  });
  return settings;
}
