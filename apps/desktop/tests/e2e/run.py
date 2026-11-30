import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SECRET = "JBSWY3DPEHPK3PXP"
BUS_CONFIG = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:dir={run}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow send_destination="*" eavesdrop="true"/>
    <allow eavesdrop="true"/>
    <allow own="*"/>
  </policy>
</busconfig>
"""


def totp(secret, at):
    key = base64.b32decode(secret)
    digest = hmac.new(key, struct.pack(">Q", int(at) // 30), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{value % 1000000:06d}"


class Run:
    def __init__(self, args):
        self.args = args
        self.root = Path(tempfile.mkdtemp(prefix="ae-", dir=args.scratch))
        self.out = Path(args.out).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self.processes = []
        self.failures = []
        self.steps = []
        self.mode = "skipped" if args.skipped else "keyring" if args.keyring else "password"

    def path(self, name):
        target = self.root / name
        target.mkdir(parents=True, exist_ok=True)
        return target

    def base_env(self):
        run = self.path("run")
        run.chmod(0o700)
        return {
            "PATH": "/usr/bin:/bin",
            "HOME": str(self.path("home")),
            "XDG_RUNTIME_DIR": str(run),
            "XDG_DATA_HOME": str(self.path("data")),
            "XDG_CONFIG_HOME": str(self.path("config")),
            "XDG_CACHE_HOME": str(self.path("cache")),
            "XDG_STATE_HOME": str(self.path("state")),
            "LANG": "C.UTF-8",
            "DISPLAY": f":{self.args.display}",
            "GDK_BACKEND": "x11",
            "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
        }

    def spawn(self, command, env, **kwargs):
        process = subprocess.Popen(command, env=env, **kwargs)
        self.processes.append(process)
        return process

    def start(self):
        env = self.base_env()
        self.spawn(["Xvfb", env["DISPLAY"], "-screen", "0", "1280x900x24", "-nolisten", "tcp"], env, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        config = self.root / "bus.conf"
        config.write_text(BUS_CONFIG.format(run=env["XDG_RUNTIME_DIR"]))
        bus = self.spawn(["dbus-daemon", f"--config-file={config}", "--nofork", "--print-address=1"], env, stdout=subprocess.PIPE, text=True)
        env["DBUS_SESSION_BUS_ADDRESS"] = bus.stdout.readline().strip()
        env["DBUS_SYSTEM_BUS_ADDRESS"] = env["DBUS_SESSION_BUS_ADDRESS"]
        if self.args.keyring:
            self.keyring = self.start_keyring(env)
        if self.args.a11y:
            self.spawn(["/usr/lib/at-spi-bus-launcher", "--launch-immediately"], env, stderr=subprocess.DEVNULL)
            time.sleep(1.5)
            subprocess.run(["gdbus", "call", "--session", "-d", "org.a11y.Bus", "-o", "/org/a11y/bus", "-m", "org.freedesktop.DBus.Properties.Set", "org.a11y.Status", "IsEnabled", "<true>"], env=env, check=True, stdout=subprocess.DEVNULL)
            self.spawn(["/usr/lib/at-spi2-registryd"], env, stderr=subprocess.DEVNULL)
            time.sleep(1)
        settings = Path(env["XDG_CONFIG_HOME"]) / "gg.scala.astra" / "settings.json"
        settings.parent.mkdir(parents=True, exist_ok=True)
        settings.write_text(json.dumps({"theme": self.args.theme, "lockAfter": 300, "clearAfter": 30}))
        self.env = env
        return env

    def start_keyring(self, env):
        keyring = self.spawn(["gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets"], env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        keyring.stdin.write(b"e2e-only-keyring-password")
        keyring.stdin.close()
        time.sleep(2)
        return keyring

    def ack(self, name):
        (self.root / f"ack-{name}").touch()

    def shot(self, detail):
        name, *box = detail.split()
        if not self.args.shots:
            return
        x, y, w, h = (int(float(value)) for value in box)
        raw = self.root / "screen.png"
        subprocess.run(["import", "-display", self.env["DISPLAY"], "-window", "root", str(raw)], check=True, env=self.env)
        target = self.out / f"{self.mode}-{name}-{self.args.theme}.png"
        subprocess.run(["magick", str(raw), "-crop", f"{w}x{h}+{x}+{y}", "+repage", str(target)], check=True)

    def clipboard(self):
        reply = subprocess.run([sys.executable, "-I", str(HERE / "clipboard.py")], env=self.env, capture_output=True, text=True, timeout=20)
        return json.loads(reply.stdout or "{}")

    def accessibility(self):
        reply = subprocess.run([sys.executable, "-I", str(HERE / "atspi.py"), "astra"], env=self.env, capture_output=True, text=True, timeout=60)
        nodes = json.loads(reply.stdout or "[]")
        (self.out / "atspi-main.json").write_text(json.dumps(nodes, indent=1))
        has = lambda role, name: any(node["role"] == role and node["name"].startswith(name) for node in nodes)
        self.check(has("list", "Accounts"), "AT-SPI exposes the account list as a list named Accounts")
        self.check(any(node["role"] == "list item" and "code" in node["name"] and "seconds left" in node["name"] for node in nodes), "AT-SPI reads a row as name, account, place, code digits and seconds left")
        self.check(any(node["role"] in ("entry", "search box") and node["name"] == "Search all vaults" for node in nodes), "AT-SPI names the search field")
        self.check(has("push button", "Copy code") or has("button", "Copy code"), "AT-SPI exposes the Copy code button")

    def check(self, condition, message):
        self.steps.append(("ok" if condition else "FAIL", message))
        if not condition:
            self.failures.append(message)

    def wait(self, detail):
        name = detail.split()[0]
        if name.startswith("shot-"):
            self.shot(detail.removeprefix("shot-"))
        elif name == "copied":
            shown = detail.split()[1]
            board = self.clipboard()
            now = time.time()
            expected = {totp(SECRET, now), totp(SECRET, now - 30)}
            self.check(board.get("text") in expected, "the clipboard holds the current code for the known key")
            self.check(board.get("text") == shown, "the clipboard holds the code the window showed")
            self.check(board.get("hint") == "secret", "the clipboard offers x-kde-passwordManagerHint = secret")
        elif name == "cleared":
            deadline = time.time() + 40
            while time.time() < deadline and self.clipboard().get("text"):
                time.sleep(1)
            self.check(not self.clipboard().get("text"), "the clipboard is cleared after the delay")
        elif name == "identity":
            reply = subprocess.run(["xprop", "-display", self.env["DISPLAY"], "-name", "Astra", "WM_CLASS"], capture_output=True, text=True)
            self.check('"gg.scala.astra"' in reply.stdout, f"the main window's WM_CLASS names gg.scala.astra: {reply.stdout.strip()}")
        elif name == "a11y":
            if self.args.a11y:
                self.accessibility()
        elif name == "codecopied":
            deadline = time.time() + 10
            while time.time() < deadline:
                text = self.clipboard().get("text") or ""
                if len(text) == 6 and text.isdigit():
                    break
                time.sleep(0.25)
            text = self.clipboard().get("text") or ""
            self.check(len(text) == 6 and text.isdigit(), "quick search put a code on the clipboard")
        elif name == "lockcleared":
            deadline = time.time() + 10
            while time.time() < deadline and self.clipboard().get("text"):
                time.sleep(0.5)
            self.check(not self.clipboard().get("text"), "a lock clears the code Astra put on the clipboard")
        elif name == "clipboard":
            wanted = detail.split()[1]
            deadline = time.time() + 5
            while time.time() < deadline and self.clipboard().get("text") != wanted:
                time.sleep(0.25)
            self.check(self.clipboard().get("text") == wanted, "the clipboard holds the counter code that was already shown")
        elif name in ("pendingslot", "nopendingslot"):
            vault = Path(self.env["XDG_DATA_HOME"]) / "gg.scala.astra" / "vault.sqlite"
            connection = sqlite3.connect(f"file:{vault}?mode=ro", uri=True)
            held = connection.execute("SELECT count(*) FROM slots WHERE name = 'recovery-pending'").fetchone()[0]
            connection.close()
            if name == "pendingslot":
                self.check(held == 1, "the pending Recovery Key is sealed in the vault file while locked")
            else:
                self.check(held == 0, "confirming the Recovery Key deletes its pending slot")
        elif name == "killkeyring":
            self.keyring.terminate()
            self.keyring.wait(timeout=10)
        elif name == "startkeyring":
            self.keyring = self.start_keyring(self.env)
        elif name == "forgetkey":
            (Path(self.env["XDG_DATA_HOME"]) / "gg.scala.astra" / "vault.keyring").unlink()
        elif name == "screenlock":
            subprocess.run(["dbus-send", "--session", "--type=signal", "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver.ActiveChanged", "boolean:true"], env=self.env, check=True)
        else:
            return
        self.ack(name)

    def drive(self):
        env = dict(self.env)
        env["ASTRA_E2E_SCRIPT"] = str(HERE / "flow.js")
        env["ASTRA_E2E_QUICK_SCRIPT"] = str(HERE / "quick.js")
        env["ASTRA_E2E_DIR"] = str(self.root)
        env["ASTRA_E2E_MODE"] = self.mode
        env["ASTRA_E2E_LONG"] = "1" if self.args.long else "0"
        log = open(self.out / f"app-{self.mode}-{self.args.theme}.log", "w")
        app = self.spawn([self.args.app], env, stdout=subprocess.PIPE, stderr=log, text=True)
        deadline = time.time() + self.args.timeout
        done = False
        for line in app.stdout:
            if time.time() > deadline:
                self.failures.append("timed out")
                break
            line = line.strip()
            if not line.startswith("E2E "):
                continue
            _, step, *rest = line.split(" ", 2)
            detail = rest[0] if rest else ""
            print(f"  {step} {detail}", flush=True)
            if step == "wait":
                self.wait(detail)
            elif step == "ok":
                self.check(True, detail)
            elif step == "fail":
                self.check(False, detail)
            elif step == "done":
                done = True
        app.wait(timeout=30)
        if not done:
            self.failures.append("the flow did not reach the end")

    def stop(self):
        for process in reversed(self.processes):
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
        shutil.rmtree(self.root, ignore_errors=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--keyring", action="store_true")
    parser.add_argument("--skipped", action="store_true")
    parser.add_argument("--theme", choices=["light", "dark"], default="light")
    parser.add_argument("--shots", action="store_true")
    parser.add_argument("--long", action="store_true")
    parser.add_argument("--a11y", action="store_true")
    parser.add_argument("--display", type=int, default=97)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    args.keyring = args.keyring or args.skipped
    run = Run(args)
    try:
        run.start()
        run.drive()
    finally:
        run.stop()
    for status, message in run.steps:
        print(f"{status}: {message}")
    if run.failures:
        print("FAILED: " + "; ".join(run.failures))
        sys.exit(1)
    print("PASSED")


if __name__ == "__main__":
    main()
