const { invoke } = window.__TAURI__.core;
const status = document.getElementById("status");
for (const button of document.querySelectorAll("#accounts button")) {
  button.addEventListener("click", async () => {
    const hint = button.dataset.hint === "1";
    await invoke("copy_code", { text: String(Math.floor(Math.random() * 1e6)).padStart(6, "0"), hint });
    status.textContent = "Copied. Astra will try to clear it after 30 seconds.";
  });
}
document.getElementById("quick").addEventListener("click", () => invoke("open_quick"));
