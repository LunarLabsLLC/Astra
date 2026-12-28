import argparse
import base64
import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
WINDOWS = sys.platform == "win32"
if WINDOWS:
    sys.path.insert(0, str(HERE))
    import windows
SECRET = "JBSWY3DPEHPK3PXP"
ED25519_BASE_POINT = bytes.fromhex("58" + "66" * 31)
RECEIPT_KEY = bytes.fromhex("e2fe2a39b7326642827d6d82d497622cd6c297fe78270eaa436b01f086b6f3cb")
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


def cbor_head(major, value):
    prefix = major << 5
    if value < 24:
        return bytes([prefix | value])
    if value < 256:
        return bytes([prefix | 24, value])
    if value < 65536:
        return struct.pack(">BH", prefix | 25, value)
    if value < 4294967296:
        return struct.pack(">BI", prefix | 26, value)
    return struct.pack(">BQ", prefix | 27, value)


def cbor_encode(value):
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return cbor_head(0, value)
    if isinstance(value, bytes):
        return cbor_head(2, len(value)) + value
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return cbor_head(3, len(raw)) + raw
    if isinstance(value, list):
        return cbor_head(4, len(value)) + b"".join(cbor_encode(item) for item in value)
    if isinstance(value, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in value.items()]
        items.sort(key=lambda pair: (len(pair[0]), pair[0]))
        return cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(f"unsupported CBOR value: {type(value)}")


def cbor_read_uint(data, offset, info):
    if info < 24:
        return info, offset
    if info == 24:
        return data[offset], offset + 1
    if info == 25:
        return struct.unpack(">H", data[offset : offset + 2])[0], offset + 2
    if info == 26:
        return struct.unpack(">I", data[offset : offset + 4])[0], offset + 4
    if info == 27:
        return struct.unpack(">Q", data[offset : offset + 8])[0], offset + 8
    raise ValueError("unsupported CBOR integer")


def cbor_decode_at(data, offset):
    initial = data[offset]
    offset += 1
    major = initial >> 5
    info = initial & 0x1F
    if major == 0:
        return cbor_read_uint(data, offset, info)
    if major == 2:
        length, offset = cbor_read_uint(data, offset, info)
        return data[offset : offset + length], offset + length
    if major == 3:
        length, offset = cbor_read_uint(data, offset, info)
        return data[offset : offset + length].decode("utf-8"), offset + length
    if major == 4:
        length, offset = cbor_read_uint(data, offset, info)
        items = []
        for _ in range(length):
            item, offset = cbor_decode_at(data, offset)
            items.append(item)
        return items, offset
    if major == 5:
        length, offset = cbor_read_uint(data, offset, info)
        mapping = {}
        for _ in range(length):
            key, offset = cbor_decode_at(data, offset)
            val, offset = cbor_decode_at(data, offset)
            mapping[key] = val
        return mapping, offset
    if major == 7 and info in (20, 21):
        return info == 21, offset
    raise ValueError(f"unsupported CBOR item: {initial}")


def cbor_decode(data):
    value, offset = cbor_decode_at(data, 0)
    if offset != len(data):
        raise ValueError("trailing CBOR bytes")
    return value


class MockSyncServer:
    def __init__(self, directory):
        self.lock = threading.Lock()
        self.challenge_ready = False
        self.offline = False
        self.challenge_id = None
        self.challenge_auth = {}
        self.challenges = {}
        self.reveals = {}
        self.account_deleted = False
        self.info_cbor = cbor_encode(
            {
                "v": 1,
                "limits": {
                    "max_vaults": 100,
                    "max_devices": 50,
                    "max_records": 10000,
                    "max_request": 2097152,
                    "max_storage": 52428800,
                    "max_envelope": 65536,
                    "max_mailbox_blob": 65536,
                },
                "versions": [1],
                "receipt_key": RECEIPT_KEY,
                "signup_mode": "open",
                "account_delete": True,
                "pairing_commit_reveal": True,
            }
        )
        self.cert = directory / "mock-sync.crt"
        key = directory / "mock-sync.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-keyout",
                str(key),
                "-out",
                str(self.cert),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=127.0.0.1",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        mock = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def reply(self, status, body=b"", content_type=None):
                self.send_response(status)
                if content_type is not None:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def read_body(self):
                length = int(self.headers.get("Content-Length", "0"))
                return self.rfile.read(length) if length > 0 else b""

            def do_GET(self):
                if self.path == "/astra/v1/info":
                    return self.reply(200, mock.info_cbor, "application/cbor")
                if self.path.startswith("/astra/v1/mailboxes/"):
                    mailbox_id = self.path.removeprefix("/astra/v1/mailboxes/")
                    auth = self.headers.get("Authorization", "")
                    if not auth.startswith("Bearer ") or len(auth) <= len("Bearer "):
                        return self.reply(401)
                    with mock.lock:
                        if mock.offline:
                            return self.reply(503)
                        if mailbox_id not in mock.challenges and mock.challenge_ready and mock.challenge_id is None:
                            mock.challenge_id = mailbox_id
                            mock.challenges[mailbox_id] = bytes([7] * 32) + ED25519_BASE_POINT
                        blob = mock.challenges.get(mailbox_id)
                        if blob is None:
                            return self.reply(404)
                        mock.challenge_auth[mailbox_id] = auth
                        body = cbor_encode({"v": 1, "blob": blob})
                    return self.reply(200, body, "application/cbor")
                if self.path.startswith("/astra/v1/pairing/reveals/"):
                    reveal_id = self.path.removeprefix("/astra/v1/pairing/reveals/")
                    with mock.lock:
                        body = mock.reveals.get(reveal_id)
                    if body is None:
                        return self.reply(404)
                    return self.reply(200, body, "application/cbor")
                return self.reply(404)

            def do_POST(self):
                raw = self.read_body()
                if self.path == "/astra/v1/mailboxes":
                    try:
                        decoded = cbor_decode(raw)
                        mailbox_id = decoded["id"]
                        blob = decoded["blob"]
                        if decoded.get("v") != 1 or not isinstance(mailbox_id, bytes) or not isinstance(blob, bytes):
                            return self.reply(400)
                    except Exception:
                        return self.reply(400)
                    with mock.lock:
                        mock.challenges[mailbox_id.hex()] = blob
                    body = cbor_encode({"v": 1, "id": mailbox_id, "expires_at": int(time.time() * 1000) + 600000})
                    return self.reply(201, body, "application/cbor")
                if self.path.startswith("/astra/v1/pairing/reveals/"):
                    reveal_id = self.path.removeprefix("/astra/v1/pairing/reveals/")
                    auth = self.headers.get("Authorization", "")
                    if not auth.startswith("Bearer ") or len(auth) <= len("Bearer "):
                        return self.reply(401)
                    try:
                        decoded = cbor_decode(raw)
                        nonce = decoded.get("nonce") if isinstance(decoded, dict) else None
                        if decoded.get("v") != 1 or not isinstance(nonce, bytes) or len(nonce) != 32:
                            return self.reply(400)
                    except Exception:
                        return self.reply(400)
                    with mock.lock:
                        expected = mock.challenge_auth.get(reveal_id)
                        if expected is not None and auth != expected:
                            return self.reply(401)
                        if reveal_id in mock.reveals:
                            return self.reply(409)
                        mock.reveals[reveal_id] = raw
                    return self.reply(204)
                return self.reply(404)

            def do_DELETE(self):
                raw = self.read_body()
                if self.path == "/astra/v1/account":
                    if raw:
                        return self.reply(400, cbor_encode({"v": 1, "error": "invalid-request"}), "application/cbor")
                    if not self.headers.get("Astra-Proof"):
                        return self.reply(401, cbor_encode({"v": 1, "error": "proof"}), "application/cbor")
                    with mock.lock:
                        if mock.account_deleted:
                            return self.reply(404, cbor_encode({"v": 1, "error": "account-gone"}), "application/cbor")
                        mock.account_deleted = True
                    return self.reply(204)
                return self.reply(404)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(self.cert), keyfile=str(key))
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.server.server_address[1]}/astra"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


class Run:
    def __init__(self, args):
        self.args = args
        self.root = Path(tempfile.mkdtemp(prefix="ae-", dir=args.scratch))
        self.out = Path(args.out).resolve()
        self.out.mkdir(parents=True, exist_ok=True)
        self.processes = []
        self.failures = []
        self.steps = []
        self.mock = None
        self.env = None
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

    def data(self):
        return windows.data_dir() if WINDOWS else Path(self.env["XDG_DATA_HOME"]) / "gg.scala.astra"

    def start(self):
        if WINDOWS:
            self.mock = MockSyncServer(self.root)
            windows.prepare(self.mock.cert, self.args.theme)
            self.env = dict(os.environ)
            return self.env
        env = self.base_env()
        self.mock = MockSyncServer(self.root)
        env["SSL_CERT_FILE"] = str(self.mock.cert)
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
        target = self.out / f"{self.mode}-{name}-{self.args.theme}.png"
        if WINDOWS:
            windows.capture(target, x, y, w, h)
            return
        raw = self.root / "screen.png"
        subprocess.run(["import", "-display", self.env["DISPLAY"], "-window", "root", str(raw)], check=True, env=self.env)
        subprocess.run(["magick", str(raw), "-crop", f"{w}x{h}+{x}+{y}", "+repage", str(target)], check=True)

    def clipboard(self):
        if WINDOWS:
            return windows.clipboard()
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
            self.check(board.get("hint") == "secret", "the clipboard marks the code as a secret for clipboard managers")
        elif name == "cleared":
            deadline = time.time() + 40
            while time.time() < deadline and self.clipboard().get("text"):
                time.sleep(1)
            self.check(not self.clipboard().get("text"), "the clipboard is cleared after the delay")
        elif name == "identity" and WINDOWS:
            self.check(windows.window_exists("Astra"), "the main window is open")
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
            vault = self.data() / "vault.sqlite"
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
            (self.data() / "vault.keyring").unlink()
        elif name == "anchored":
            (self.data() / "vault.anchored").touch()
        elif name == "unanchored":
            (self.data() / "vault.anchored").unlink()
        elif name == "screensaver":
            from gi.repository import Gio, GLib
            flags = Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION
            self.saver = Gio.DBusConnection.new_for_address_sync(self.env["DBUS_SESSION_BUS_ADDRESS"], flags, None, None)
            self.saver.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName",
                                 GLib.Variant("(su)", ("org.freedesktop.ScreenSaver", 0)), None, Gio.DBusCallFlags.NONE, 5000, None)
        elif name == "screenlock" and WINDOWS:
            self.check(windows.lock_signal(), "Astra listens for the Windows lock signal")
        elif name == "screenlock":
            subprocess.run(["dbus-send", "--session", "--type=signal", "/org/freedesktop/ScreenSaver", "org.freedesktop.ScreenSaver.ActiveChanged", "boolean:true"], env=self.env, check=True)
        elif name == "pairing-challenge":
            with self.mock.lock:
                self.mock.challenge_ready = True
        elif name == "pairing-revealed":
            with self.mock.lock:
                challenge_id = self.mock.challenge_id
            context = ssl.create_default_context(cafile=str(self.mock.cert))
            ok = False
            if challenge_id:
                try:
                    with urllib.request.urlopen(f"{self.mock.url}/v1/pairing/reveals/{challenge_id}", context=context, timeout=5) as response:
                        decoded = cbor_decode(response.read())
                        ok = response.status == 200 and decoded.get("v") == 1 and isinstance(decoded.get("nonce"), bytes) and len(decoded["nonce"]) == 32
                except Exception:
                    ok = False
            self.check(ok, "pairing reveal is stored and readable on the mock sync server")
        elif name == "pairing-offline":
            with self.mock.lock:
                self.mock.offline = True
        elif name == "corruptvault":
            vault = self.data() / "vault.sqlite"
            backup = self.root / "vault.sqlite.bak"
            shutil.copy2(vault, backup)
            for suffix in ("-wal", "-shm", "-journal"):
                side = Path(f"{vault}{suffix}")
                if side.exists():
                    shutil.copy2(side, Path(f"{backup}{suffix}"))
                    side.unlink()
            vault.write_bytes(b"A" * 8192)
            os.chmod(vault, 0o600)
        elif name == "restorevault":
            vault = self.data() / "vault.sqlite"
            backup = self.root / "vault.sqlite.bak"
            shutil.copy2(backup, vault)
            os.chmod(vault, 0o600)
            for suffix in ("-wal", "-shm", "-journal"):
                side = Path(f"{backup}{suffix}")
                if side.exists():
                    shutil.copy2(side, Path(f"{vault}{suffix}"))
                    os.chmod(Path(f"{vault}{suffix}"), 0o600)
        elif name == "unsupportedvault":
            vault = self.data() / "vault.sqlite"
            raw = bytearray(vault.read_bytes())
            raw[60:64] = struct.pack(">I", 2)
            vault.write_bytes(raw)
            os.chmod(vault, 0o600)
        elif name == "novault":
            vault = self.data() / "vault.sqlite"
            self.check(not vault.exists(), "erasing an unsupported vault deletes vault.sqlite")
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
        env["ASTRA_E2E_SYNC_URL"] = self.mock.url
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
        if self.mock is not None:
            self.mock.close()
        shutil.rmtree(self.root, ignore_errors=True)
        if WINDOWS and self.env:
            windows.clean()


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
    args.keyring = args.keyring or args.skipped or WINDOWS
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
