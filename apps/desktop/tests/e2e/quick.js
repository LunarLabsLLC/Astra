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
      await report("ack", "quicklocked");
      press("Escape");
      return;
    }
    const input = document.querySelector(".psearch input");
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
  }
})();
