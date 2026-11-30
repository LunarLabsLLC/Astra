import hashlib
import hmac
import json
import sys
from pathlib import Path

SPEC = Path(__file__).resolve().parents[1] / "vectors"
VECTORS = SPEC / "vault"


def head(major, value):
    if value < 24:
        return bytes([major << 5 | value])
    for extra, size in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if value < 1 << (8 * size):
            return bytes([major << 5 | extra]) + value.to_bytes(size, "big")
    raise ValueError("integer too large")


def encode(value):
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(encode(item) for item in value)
    if isinstance(value, dict):
        pairs = sorted((encode(key), encode(item)) for key, item in value.items())
        if len({key for key, _ in pairs}) != len(pairs):
            raise ValueError("duplicate map key")
        return head(5, len(pairs)) + b"".join(key + item for key, item in pairs)
    raise TypeError(type(value))


def decode(data):
    value, end = decode_at(data, 0)
    if end != len(data):
        raise ValueError("trailing bytes")
    return value


def decode_at(data, at):
    major, info = data[at] >> 5, data[at] & 31
    at += 1
    if major == 7:
        simple = {20: False, 21: True}
        if info not in simple:
            raise ValueError("unsupported simple value")
        return simple[info], at
    if info < 24:
        length = info
    elif info <= 27:
        size = 1 << (info - 24)
        length = int.from_bytes(data[at : at + size], "big")
        at += size
    else:
        raise ValueError("indefinite length")
    if major == 0:
        return length, at
    if major == 1:
        return -1 - length, at
    if major in (2, 3):
        chunk = data[at : at + length]
        if len(chunk) != length:
            raise ValueError("short string")
        return (chunk if major == 2 else chunk.decode()), at + length
    if major == 4:
        items = []
        for _ in range(length):
            item, at = decode_at(data, at)
            items.append(item)
        return items, at
    if major == 5:
        entries = {}
        for _ in range(length):
            key, at = decode_at(data, at)
            entries[key], at = decode_at(data, at)
        return entries, at
    raise ValueError("unsupported major type")


def load(name):
    return json.loads((VECTORS / name).read_text())


def unhex(text):
    return bytes.fromhex(text)


def sha256(data):
    return hashlib.sha256(data).digest()


failures = []


def expect(name, built, stored):
    if built != stored:
        failures.append(name)


def canonical(name, data):
    try:
        expect(name, encode(decode(data)), data)
    except (ValueError, TypeError, UnicodeDecodeError, IndexError):
        failures.append(name)


def check_registry():
    vectors = load("registry.json")
    keys = vectors["keys"]
    account = bytes([0x0A] * 16)
    first, second, third, fourth = (bytes([byte] * 16) for byte in (0x11, 0x22, 0x33, 0x44))
    personal, work = bytes([0xA0] * 16), bytes([0xA1] * 16)
    recovery_id = unhex(keys["recovery"]["recovery_id_hex"])

    def public(name):
        return unhex(keys[name]["public_hex"])

    def dek(name):
        return unhex(keys[name]["dek_public_hex"])

    def device(id):
        return {"device": id}

    keyring = {"keyring": {"ct": bytes([0xCC] * 48), "nonce": bytes([0x24] * 24)}}
    chain = [
        ("genesis with a recovery key", 2, "genesis", device(first), {
            "device": first,
            "server": "local",
            "dek_pub": dek("first"),
            "dsk_pub": public("first"),
            "personal": personal,
            "recovery": {
                "id": recovery_id,
                "sign_pub": public("recovery"),
                "blob_hash": bytes([0xBB] * 32),
            },
        }),
        ("keyring", 2, "keyring", device(first), keyring),
        ("vault-add", 2, "vault-add", device(first), {"vault": work, "kind": "personal"}),
        ("add-device signed by the recovery key", 2, "add-device", {"recovery": recovery_id}, {
            "device": second,
            "dek_pub": dek("second"),
            "dsk_pub": public("second"),
            "via": "recovery",
        }),
        ("replace-device", 2, "replace-device", device(second), {
            "old": first,
            "new": second,
            "final": [{"vault": personal, "counter": 9}],
        }),
        ("add-device by pairing", 2, "add-device", device(second), {
            "device": third,
            "dek_pub": dek("third"),
            "dsk_pub": public("third"),
            "via": "pairing",
        }),
        ("revoke-device with last counters", 2, "revoke-device", {"recovery": recovery_id}, {
            "device": third,
            "final": [{"vault": personal, "counter": 3}, {"vault": work, "counter": 7}],
        }),
        ("vault-delete", 2, "vault-delete", device(second), {"vault": work}),
        ("set-recovery to none", 2, "set-recovery", device(second), {}),
        ("add-device for a rotated identity", 2, "add-device", device(second), {
            "device": fourth,
            "dek_pub": dek("fourth"),
            "dsk_pub": public("fourth"),
            "via": "password-credential",
        }),
        ("replace-device co-signed by the old device", 2, "replace-device", device(fourth), {
            "old": second,
            "new": fourth,
            "final": [{"vault": personal, "counter": 2}],
        }),
        ("epoch", 2, "epoch", device(fourth), {
            "uk_id": bytes([0x66] * 32),
            "keyring": {"ct": bytes([0xCD] * 48), "nonce": bytes([0x25] * 24)},
        }),
        ("vault-add at epoch 1", 2, "vault-add", device(fourth), {"vault": bytes([0xA3] * 16), "kind": "personal"}),
    ]
    legacy = [
        ("version 1 genesis without an encryption key", 1, "genesis", device(first), {
            "device": first,
            "server": "local",
            "dsk_pub": public("first"),
            "personal": personal,
        }),
        ("version 1 keyring", 1, "keyring", device(first), keyring),
        ("version 1 self-signed password-credential enrolment", 1, "add-device", device(second), {
            "device": second,
            "dsk_pub": public("second"),
            "via": "password-credential",
        }),
        ("version 2 add-device with an encryption key", 2, "add-device", device(second), {
            "device": third,
            "dek_pub": dek("third"),
            "dsk_pub": public("third"),
            "via": "password-credential",
        }),
        ("version 2 replace-device retires the version 1 devices", 2, "replace-device", device(third), {
            "old": second,
            "new": third,
            "final": [],
        }),
        ("version 2 replace-device of the genesis device", 2, "replace-device", device(third), {
            "old": first,
            "new": third,
            "final": [],
        }),
    ]
    cosigned = {"genesis with a recovery key", "replace-device co-signed by the old device"}
    for label, rows, stored in (
        ("registry", chain, vectors["entries"]),
        ("legacy registry", legacy, vectors["legacy_entries"]),
    ):
        expect(f"{label}: entry count", len(stored), len(rows))
        prev = bytes(32)
        epoch = 0
        for seq, ((name, version, kind, signer, fields), entry) in enumerate(zip(rows, stored)):
            epoch += kind == "epoch"
            body = encode({
                "v": version,
                "seq": seq,
                "body": fields,
                "prev": prev,
                "type": kind,
                "epoch": epoch,
                "signer": signer,
                "account": account,
            })
            sigs = [unhex(signature) for signature in entry["signatures_hex"]]
            expect(f"{label}: {name}: signature count", len(sigs), 2 if name in cosigned else 1)
            expect(f"{label}: {name}: name", entry["name"], name)
            expect(f"{label}: {name}: version", entry["v"], version)
            expect(f"{label}: {name}: body", body, unhex(entry["body_hex"]))
            expect(f"{label}: {name}: hash", sha256(body), unhex(entry["hash_hex"]))
            expect(f"{label}: {name}: entry", encode({"body": body, "sigs": sigs}), unhex(entry["entry_hex"]))
            prev = sha256(body)
        for entry in stored:
            canonical(f"{label}: {entry['name']}: canonical entry", unhex(entry["entry_hex"]))
            canonical(f"{label}: {entry['name']}: canonical body", unhex(entry["body_hex"]))
    for failure in vectors["failures"]:
        if failure["error"] != "non_canonical":
            canonical(f"registry failure: {failure['name']}: entry", unhex(failure["entry_hex"]))


def check_device_slots():
    vectors = load("device-slot.json")
    blob = unhex(vectors["blob_hex"])
    for name in ("identity", "combined"):
        version = vectors[name]
        context = unhex(version["context_hex"])
        for case in version["cases"]:
            label = f"device slot: {name}: {case['kind']}"
            aad = {"v": version["v"], "kind": case["kind"], "context": context}
            expect(f"{label}: aad", encode(aad), unhex(case["aad_hex"]))
            slot = {"v": version["v"], "blob": blob, "kind": case["kind"]}
            expect(f"{label}: slot", encode(slot), unhex(case["slot_hex"]))
    store, device = bytes(range(0x5A, 0x6A)), bytes(range(0xD0, 0xE0))
    context = {"v": 1, "kind": "device-slot", "label": "astra/v1/key-wrap", "store": store, "suite": 1, "device": device}
    expect("device slot: identity context", encode(context), unhex(vectors["identity"]["context_hex"]))


def check_password_identity():
    vectors = load("password-identity.json")
    aad = {
        "v": 1,
        "kind": "password-identity",
        "label": "astra/v1/password-identity",
        "store": unhex(vectors["store_id_hex"]),
        "suite": 1,
        "device": unhex(vectors["device_id_hex"]),
    }
    expect("password identity: aad", encode(aad), unhex(vectors["aad_hex"]))
    slot = unhex(vectors["slot_hex"])
    canonical("password identity: canonical slot", slot)
    fields = decode(slot)
    expect("password identity: fields", sorted(fields), ["ct", "nonce", "suite", "v"])
    expect("password identity: version", (fields["v"], fields["suite"]), (1, 1))
    expect("password identity: nonce", fields["nonce"], unhex(vectors["nonce_hex"]))
    expect("password identity: ciphertext length", len(fields["ct"]), 2 * 32 + 16)


def check_commits():
    vectors = load("commit.json")
    vault = unhex(vectors["vault_id_hex"])
    first, second = (unhex(signer["device_id_hex"]) for signer in vectors["signers"])
    leaves = [
        {"env": bytes([0xE1] * 32), "key": bytes([0xF1] * 32), "item": bytes([1] * 16), "live": True, "version": 1},
        {"env": bytes([0xE2] * 32), "key": bytes([0xF2] * 32), "item": bytes([2] * 16), "live": True, "version": 4},
        {"item": bytes([3] * 16), "live": False, "version": 2},
    ]
    preimage = encode(["astra/v1/record-set", vault, 0, leaves])
    expect("commit: record-set preimage", preimage, unhex(vectors["record_set"]["preimage_hex"]))
    expect("commit: record-set digest", sha256(preimage), unhex(vectors["record_set"]["digest_hex"]))
    stored = vectors["commits"]
    opaque = [decode(unhex(commit["body_hex"])) for commit in stored]

    def change(leaf):
        built = {"op": "put" if leaf["live"] else "delete", "base": leaf["version"] - 1}
        built.update({name: leaf[name] for name in ("env", "key", "item", "version") if name in leaf})
        return built

    def body(seq, prev, device, counters, registry, changes, nonce, extra):
        built = {
            "v": 2,
            "seq": seq,
            "kind": "personal",
            "meta": {"ct": opaque[seq]["meta"]["ct"], "nonce": bytes([nonce] * 24)},
            "prev": prev,
            "epoch": 0,
            "rekey": False,
            "vault": vault,
            "argon2": "standard",
            "device": device,
            "changes": changes,
            "counter": 1,
            "records": {"count": 3, "digest": sha256(preimage)},
            "counters": [{"device": id, "counter": count} for id, count in counters],
            "registry": {"seq": registry[0], "hash": bytes([registry[1]] * 32)},
            "min_suite": 1,
        }
        built.update(extra)
        return encode(built)

    genesis = body(0, bytes(32), first, [(first, 1)], (1, 0x77), [change(leaf) for leaf in leaves], 0x24,
                   {"vault_key": opaque[0]["vault_key"]})
    following = body(1, sha256(genesis), second, [(first, 1), (second, 1)], (2, 0x78), [], 0x26, {})
    rekeyed_preimage = encode(["astra/v1/record-set", vault, 1, leaves])
    rekeyed = body(2, sha256(following), first, [(first, 2), (second, 1)], (3, 0x79), [], 0x28, {
        "epoch": 1,
        "rekey": True,
        "counter": 2,
        "records": {"count": 3, "digest": sha256(rekeyed_preimage)},
        "vault_key": opaque[2]["vault_key"],
    })
    expect("commit: count", len(stored), 3)
    for built, commit in zip((genesis, following, rekeyed), stored):
        name = commit["name"]
        expect(f"commit: {name}: body", built, unhex(commit["body_hex"]))
        expect(f"commit: {name}: hash", sha256(built), unhex(commit["hash_hex"]))
        expect(f"commit: {name}: commit", encode({"sig": unhex(commit["signature_hex"]), "body": built}),
               unhex(commit["commit_hex"]))
        canonical(f"commit: {name}: canonical commit", unhex(commit["commit_hex"]))
        canonical(f"commit: {name}: canonical body", unhex(commit["body_hex"]))
    canonical("commit: wrapped vault key", opaque[0]["vault_key"])
    canonical("commit: rekeyed vault key", opaque[2]["vault_key"])
    for commit in vectors["chain_failures"]:
        canonical(f"commit: {commit['name']}: canonical", unhex(commit["commit_hex"]))


def check_key_wrap():
    vectors = load("key-wrap.json")
    fields = {
        "device_id_hex": "device",
        "store_id_hex": "store",
        "salt_hex": "salt",
        "argon2": "argon2",
        "vault_id_hex": "vault",
        "item_id_hex": "item",
        "kid_hex": "kid",
        "generation": "generation",
        "account_id_hex": "account",
        "epoch": "epoch",
    }
    for case in vectors["cases"]:
        aad = {"v": 1, "kind": case["context"], "label": "astra/v1/key-wrap", "suite": 1}
        for name, field in fields.items():
            if name in case:
                aad[field] = unhex(case[name]) if name.endswith("_hex") else case[name]
        expect(f"key-wrap: {case['context']}: aad", encode(aad), unhex(case["aad_hex"]))
        canonical(f"key-wrap: {case['context']}: wrapped", unhex(case["wrapped_hex"]))


def subkey(root, label):
    prk = hmac.new(bytes(32), root, hashlib.sha256).digest()
    return hmac.new(prk, label.encode() + b"\x01", hashlib.sha256).digest()


def check_subkeys():
    vectors = json.loads((SPEC / "crypto" / "hkdf-subkeys.json").read_text())
    root = unhex(vectors["ikm_hex"])
    for case in vectors["cases"]:
        expect(f"hkdf: {case['label']}", subkey(root, case["label"]), unhex(case["okm_hex"]))


def check_recovery_blob():
    vectors = load("recovery-blob.json")
    recovery_key = unhex(vectors["recovery_key_hex"])
    recovery_id = subkey(recovery_key, "astra/v1/recovery-id")
    expect("recovery blob: recovery id", recovery_id, unhex(vectors["recovery_id_hex"]))
    account = unhex(vectors["account_id_hex"])
    aad = {"epoch": vectors["epoch"], "account": account, "recovery_id": recovery_id}
    expect("recovery blob: aad", encode(aad), unhex(vectors["aad_hex"]))
    expect("recovery blob: info", vectors["info"], "astra/v1/recovery-blob")
    blob = unhex(vectors["blob_hex"])
    canonical("recovery blob: canonical slot", blob)
    fields = decode(blob)
    expect("recovery blob: fields", sorted(fields), ["account", "ct", "enc", "epoch", "suite", "v"])
    expect("recovery blob: header", (fields["v"], fields["suite"], fields["epoch"], fields["account"]),
           (1, 1, vectors["epoch"], account))
    expect("recovery blob: lengths", (len(fields["enc"]), len(fields["ct"])), (32, 32 + 16))
    rebuilt = {"v": 1, "ct": fields["ct"], "enc": fields["enc"], "epoch": vectors["epoch"], "suite": 1, "account": account}
    expect("recovery blob: slot", encode(rebuilt), blob)


def check_restored_ids():
    vectors = load("restored-vault.json")
    key = subkey(unhex(vectors["user_key_hex"]), "astra/v1/restored-vault")
    backup = unhex(vectors["backup_vault_id_hex"])
    for index, case in enumerate(vectors["cases"]):
        retired = {unhex(id) for id in case["retired_hex"]}
        attempt = 0
        while True:
            id = hmac.new(key, encode([backup, attempt]), hashlib.sha256).digest()[:16]
            if id not in retired:
                break
            attempt += 1
        expect(f"restored vault id: case {index}", id, unhex(case["id_hex"]))


def check_plans():
    vectors = load("pending-epoch.json")
    for case in vectors["cases"]:
        plan = {"v": 1, "epoch": case["epoch"], "reason": case["reason"], "new_password": case["new_password"]}
        expect(f"pending epoch: {case['reason']}", encode(plan), unhex(case["plan_hex"]))
        canonical(f"pending epoch: {case['reason']}: canonical", unhex(case["plan_hex"]))
    for failure in vectors["decode_failures"]:
        if failure["error"] != "non_canonical":
            canonical(f"pending epoch failure: {failure['name']}", unhex(failure["plan_hex"]))


def main():
    check_registry()
    check_device_slots()
    check_password_identity()
    check_commits()
    check_key_wrap()
    check_subkeys()
    check_restored_ids()
    check_recovery_blob()
    check_plans()
    for failure in failures:
        print(f"mismatch: {failure}", file=sys.stderr)
    if failures:
        sys.exit(1)
    print("registry, device-slot, password-identity, commit, key-wrap, subkey, restored-id, recovery-blob and pending-epoch vectors match the independent checks")


if __name__ == "__main__":
    main()
