(async () => {
  const invoke = (command, args) => window.__TAURI__.core.invoke(command, args);
  const report = (step, detail = "") => invoke("e2e_report", { step, detail });
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const until = async (probe, what, ms = 20000) => {
    const started = Date.now();
    while (Date.now() - started < ms) {
      try {
        const value = probe();
        if (value) return value;
      } catch {}
      await sleep(100);
    }
    throw new Error(`timed out waiting for ${what}`);
  };
  const live = (node) => node && !node.closest("[inert]") && !node.disabled;
  const button = (text, scope = document) => [...scope.querySelectorAll("button")].find((node) => node.textContent.trim().startsWith(text) && live(node));
  const heading = (text) => [...document.querySelectorAll("h1, h2")].find((node) => node.textContent.trim() === text);
  const type = (input, text) => {
    input.focus();
    input.value = text;
    input.dispatchEvent(new Event("input", { bubbles: true }));
  };
  const press = (key, options = {}) => (document.activeElement ?? document.body).dispatchEvent(new KeyboardEvent("keydown", { key, bubbles: true, ...options }));
  const shot = async (name) => {
    await sleep(500);
    await report("wait", `shot-${name} ${window.screenX} ${window.screenY} ${window.innerWidth} ${window.innerHeight}`);
  };
  const rows = () => [...document.querySelectorAll(".lpane .drow")];
  const config = JSON.parse(await report("config"));
  const password = "violet harbour lantern quietly 42";
  try {
    await shot("welcome");
    await report("wait", "identity");
    (await until(() => button("Create your vault"), "welcome")).click();
    if (config.mode === "keyring") {
      await until(() => heading("Add a master password?"), "optional password step");
      await shot("create-optional");
      type(document.getElementById("create-password"), "short");
      await until(() => !document.getElementById("create-weak").hidden, "weak refusal");
      await shot("create-weak");
      button("Skip").click();
    } else {
      await until(() => heading("Set a master password"), "required password step");
      type(document.getElementById("create-password"), password);
      type(document.getElementById("create-again"), password);
      const create = await until(() => button("Create vault"), "create enabled");
      await shot("create-required");
      create.click();
    }
    await until(() => heading("Save your Recovery Key"), "recovery key");
    const keyText = () => [...document.querySelectorAll(".rkey span")].map((node) => node.textContent).join("-");
    const recoveryKey = keyText();
    const groups = document.querySelectorAll(".rkey span").length;
    await report(groups === 14 ? "ok" : "fail", `the Recovery Key shows ${groups} groups`);
    await invoke("lock");
    await until(() => heading("Vault locked"), "locked during the Recovery Key step");
    await report(document.querySelector(".rkey") ? "fail" : "ok", "the locked window no longer shows the Recovery Key");
    await report("wait", "pendingslot");
    if (config.mode === "password") {
      type(document.getElementById("unlock-password"), password);
      press("Enter");
    } else {
      button("Unlock").click();
    }
    await until(() => heading("Save your Recovery Key"), "recovery key again", 30000);
    await report(keyText() === recoveryKey ? "ok" : "fail", "after the lock the same Recovery Key comes back from the store");
    await shot("recovery-key");
    button("Copy").click();
    await until(() => document.querySelector(".col [role=status]")?.textContent.startsWith("Copied."), "copied line");
    document.querySelector("[role=checkbox]").click();
    (await until(() => button("Continue"), "continue")).click();
    await until(() => heading("Your vault is ready"), "ready");
    await report("wait", "nopendingslot");
    await shot("ready");
    button("Add your first account").click();
    await until(() => document.getElementById("add-setup"), "add dialog");
    press("Escape");
    await until(() => !document.querySelector(".scrim") && heading("No accounts yet"), "empty list");
    await shot("empty");
    press("n", { ctrlKey: true });
    const setup = await until(() => document.getElementById("add-setup"), "add dialog");
    type(setup, `otpauth://totp/GitHub:mira%40scala.gg?secret=JBSWY3DPEHPK3PXP&issuer=GitHub`);
    await until(() => document.getElementById("add-service").value === "GitHub", "link fills the service");
    await shot("add-link");
    press("Enter");
    await until(() => rows().length === 1 && document.querySelector(".toast"), "added row");
    await report("ok", "an otpauth link adds an account");
    const remaining = () => Number(document.querySelector(".dcode .cd b").textContent.replace(" s", ""));
    await until(() => /^\d{6}$/.test(document.querySelector(".dcode .code").textContent) && remaining() > 4, "a fresh code", 40000);
    await shot("main");
    await report("wait", "a11y");
    const shown = document.querySelector(".dcode .code").textContent;
    button("Copy code").click();
    await until(() => document.querySelector(".toast")?.textContent.startsWith("Copied."), "copied toast");
    await report("wait", `copied ${shown}`);
    if (config.long) await report("wait", "cleared");
    press("n", { ctrlKey: true });
    type(await until(() => document.getElementById("add-setup"), "second add"), "GEZD GNBV GY3T QOJQ");
    type(document.getElementById("add-service"), "GitLab");
    type(document.getElementById("add-account"), "mira.okafor");
    press("Enter");
    await until(() => rows().length === 2, "second row");
    press("n", { ctrlKey: true });
    type(await until(() => document.getElementById("add-setup"), "third add"), "JBSW Y3DP EHPK 3PX8");
    await until(() => !document.getElementById("add-error").hidden, "invalid key message");
    await report("ok", "an invalid setup key is refused");
    await shot("add-invalid");
    press("Escape");
    await until(() => !document.querySelector(".scrim"), "dialog closed");
    const search = document.querySelector(".dsearch input");
    type(search, "git");
    await until(() => document.querySelectorAll(".lpane .drow u").length === 2, "search matches");
    await shot("search");
    type(search, "lab");
    await until(() => rows().length === 1, "narrowed search");
    type(search, "");
    await until(() => rows().length === 2, "all rows");
    rows().find((node) => node.textContent.includes("GitHub")).click();
    button("Edit").click();
    type(await until(() => document.getElementById("edit-name"), "edit dialog"), "Work GitHub");
    await shot("edit");
    press("Enter");
    await until(() => rows().some((node) => node.querySelector(".rtitle").textContent === "Work GitHub"), "renamed row");
    await report("ok", "a custom name is saved");
    button("Add to Favourites").click();
    await until(() => button("Remove from Favourites"), "favourite");
    await report("ok", "an account joins Favourites");
    button("Move to Trash").click();
    await until(() => heading("Move Work GitHub to Trash?"), "trash confirmation");
    await shot("trash-confirm");
    button("Move to Trash", document.querySelector(".scrim")).click();
    await until(() => rows().length === 1, "row left the list");
    button("Trash").click();
    await until(() => rows().length === 1 && button("Restore"), "trash view");
    await shot("trash");
    button("Restore").click();
    await until(() => rows().length === 0, "restored out of trash");
    button("All vaults").click();
    await until(() => rows().length === 2, "both rows back");
    await report("ok", "an account goes to Trash and comes back");
    press(",", { ctrlKey: true });
    await until(() => heading("Security"), "settings");
    await shot("settings-security");
    button("Change").click();
    await until(() => heading("Lock after"), "lock after");
    await shot("lock-after");
    press("Escape");
    button("App settings").click();
    await until(() => heading("App settings"), "app settings");
    await shot("settings-app");
    press("Escape");
    await until(() => rows().length === 2, "codes again");
    await report("quick");
    await report("wait", "quickdone");
    await report("ok", "quick search copies a code");
    press("l", { ctrlKey: true });
    await until(() => heading("Vault locked"), "locked");
    await report("wait", "lockcleared");
    await report(document.querySelector(".drow, .code") ? "fail" : "ok", "the locked window holds no rows or codes");
    await shot("unlock");
    await report("quick");
    await report("wait", "quicklocked");
    await until(() => rows().length === 2, "main follows the quick unlock", 30000);
    await report("ok", "the main window follows an unlock from quick search");
    press("l", { ctrlKey: true });
    await until(() => heading("Vault locked"), "locked again");
    const unlock = async () => {
      if (config.mode === "password") {
        type(document.getElementById("unlock-password"), "not the right password at all");
        press("Enter");
        await until(() => !document.getElementById("unlock-error").hidden, "wrong password");
        await shot("unlock-wrong");
        type(document.getElementById("unlock-password"), password);
        press("Enter");
      } else {
        button("Unlock").click();
      }
      await until(() => rows().length === 2, "unlocked list", 30000);
    };
    await unlock();
    await report("ok", "the vault unlocks again");
    await report("wait", "screenlock");
    await until(() => heading("Vault locked"), "screen lock locks the vault");
    await report("ok", "a screen lock signal locks the vault");
    await unlock();
    press("n", { ctrlKey: true });
    type(await until(() => document.getElementById("add-setup"), "counter add"), "otpauth://hotp/Bank:mira?secret=GEZDGNBVGY3TQOJQGEZA&counter=0&issuer=Bank");
    await until(() => document.getElementById("add-service").value === "Bank", "counter link read");
    press("Enter");
    await until(() => rows().length === 3 && button("Next code") && document.querySelector(".dcode .code.hid"), "counter row hidden");
    await report("ok", "a counter-based account shows no code until Next code");
    await shot("counter-hidden");
    button("Next code").click();
    await until(() => /^\d{6}$/.test(document.querySelector(".dcode .code").textContent) && button("Copy code"), "counter code shown");
    const counterCode = document.querySelector(".dcode .code").textContent;
    button("Copy code").click();
    await sleep(300);
    await report(document.querySelector(".dcode .code").textContent === counterCode ? "ok" : "fail", "Copy code keeps the counter code, only Next code makes another");
    await shot("counter");
    if (config.mode === "keyring") {
      await report("wait", "killkeyring");
      press("l", { ctrlKey: true });
      (await until(() => button("Unlock"), "unlock button")).click();
      await until(() => button("Try again"), "keyring error", 30000);
      await report("ok", "an unreachable keyring says so and offers Try again");
      await shot("keyring-error");
      await report("wait", "startkeyring");
      button("Try again").click();
      await until(() => rows().length === 3, "unlocked after the keyring returned", 30000);
      await report("ok", "Try again unlocks once the keyring is back");
      await report("wait", "forgetkey");
      press("l", { ctrlKey: true });
      (await until(() => button("Unlock"), "unlock button")).click();
      const field = await until(() => document.getElementById("recovery-key"), "key missing", 30000);
      await shot("key-missing");
      type(field, "AAAA-BBBB");
      press("Enter");
      await until(() => !document.getElementById("recovery-error").hidden, "mistyped key");
      type(field, recoveryKey.toLowerCase().replaceAll("-", " "));
      press("Enter");
      await until(() => rows().length === 3, "unlocked with the Recovery Key", 30000);
      await report("ok", "the Recovery Key opens a vault whose keyring item is gone");
      press("l", { ctrlKey: true });
      (await until(() => button("Unlock"), "unlock button")).click();
      await until(() => rows().length === 3, "keyring re-enrolled", 30000);
      await report("ok", "after a Recovery Key unlock the keyring opens the vault again");
      press(",", { ctrlKey: true });
      (await until(() => button("Security"), "security category")).click();
      (await until(() => button("Set one"), "set one")).click();
      type(await until(() => document.getElementById("set-recovery"), "set password dialog"), recoveryKey);
      type(document.getElementById("set-password"), password);
      type(document.getElementById("set-again"), password);
      await shot("set-password");
      press("Enter");
      await until(() => heading("Security") && !document.querySelector(".scrim") && !document.querySelector(".dpane .warnbox"), "master password set", 30000);
      await report("ok", "a master password can be set with the Recovery Key");
      press("l", { ctrlKey: true });
      type(await until(() => document.getElementById("unlock-password"), "password asked", 30000), password);
      press("Enter");
      await until(() => rows().length === 3, "unlocked with the new master password", 30000);
      await report("ok", "with a master password set the keyring unlock asks for it");
    }
    if (config.long) {
      press(",", { ctrlKey: true });
      (await until(() => button("Security"), "security category")).click();
      (await until(() => button("Change"), "lock after row")).click();
      (await until(() => [...document.querySelectorAll("[role=radio]")].find((node) => node.textContent.trim() === "30 seconds"), "30 seconds")).click();
      press("Enter");
      await until(() => heading("Security") && !document.querySelector(".scrim"), "lock after saved");
      await until(() => heading("Vault locked"), "auto-lock", 60000);
      await report("ok", "auto-lock locks after 30 seconds without input");
    }
    await report("done");
  } catch (error) {
    await report("fail", String(error.message ?? error));
    await report("done");
  }
})();
