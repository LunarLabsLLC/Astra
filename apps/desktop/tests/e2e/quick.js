(async () => {
  const invoke = (command, args) => window.__TAURI__.core.invoke(command, args);
  const report = (step, detail = "") => invoke("e2e_report", { step, detail });
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const until = async (probe, what, ms = 20000) => {
    const started = Date.now();
    while (Date.now() - started < ms) {
      const value = probe();
      if (value) return value;
      await sleep(100);
    }
    throw new Error(`timed out waiting for ${what}`);
  };
  const shot = async (name) => {
    await sleep(500);
    await report("wait", `shot-${name} ${window.screenX} ${window.screenY} ${window.innerWidth} ${window.innerHeight}`);
  };
  const press = (key) => document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true }));
  try {
    await until(() => document.querySelector(".psearch"), "quick search");
    if (document.querySelector(".psearch.locked")) {
      await report(document.querySelector(".drow") ? "fail" : "ok", "locked quick search shows nothing from the vault");
      await shot("quick-locked");
      const config = JSON.parse(await report("config"));
      if (config.mode === "password") {
        const field = document.getElementById("quick-password");
        field.value = "violet harbour lantern quietly 42";
        press("Enter");
      } else {
        [...document.querySelectorAll("button")].find((node) => node.textContent.trim().startsWith("Unlock")).click();
      }
      await until(() => document.querySelector(".psearch input"), "quick search unlocked", 30000);
      await report("ok", "quick search unlocks the vault");
      await report("ack", "quicklocked");
      press("Escape");
      return;
    }
    for (const command of ["library", "take_recovery_key", "add_account", "replace_master_password", "delete_forever", "move_entry", "pairing_start", "sync_status", "sync_now", "screen_lock_available", "reset_unsupported_vault"]) {
      const error = await invoke(command, {}).then(() => "", (reason) => String(reason).split("\n")[0]);
      await report(/not allowed/i.test(error) ? "ok" : "fail", `the quick window may not call ${command}: ${error}`);
    }
    const input = document.querySelector(".psearch input");
    const config = JSON.parse(await report("config"));
    if (config.quick === "reentry") {
      const { showStatus } = await import("/js/quick.js");
      showStatus({ unlocked: true, passwordReentry: true }, true);
      const open = document.activeElement;
      const description = open.getAttribute("aria-describedby").split(" ").map((id) => document.getElementById(id).textContent).join(" ");
      const ready = !document.querySelector("input, .drow, .code") && open.textContent.startsWith("Open Astra");
      await report(ready && description.includes("master password") && description.includes("Recovery Key") ? "ok" : "fail", "password re-entry replaces quick search with a focused, described Open Astra action");
      await shot("quick-reentry");
      await report("ack", "quickreentry");
      open.click();
      return;
    }
    if (config.quick === "bank") {
      input.value = "bank";
      input.dispatchEvent(new Event("input", { bubbles: true }));
      await until(() => document.querySelectorAll(".drow").length === 1 && /^\d{6}$/.test(document.querySelector(".drow.sel .code").textContent), "counter result");
      await report("ack", "quickbank");
      press("Enter");
      return;
    }
    input.value = "git";
    input.dispatchEvent(new Event("input", { bubbles: true }));
    await until(() => document.querySelectorAll(".drow").length === 2 && /^\d{6}$/.test(document.querySelector(".drow.sel .code").textContent), "results");
    await shot("quick");
    await report("ack", "quickdone");
    press("Enter");
  } catch (error) {
    await report("fail", String(error.message ?? error));
    await report("ack", "quickdone");
    await report("ack", "quicklocked");
    await report("ack", "quickreentry");
  }
})();
