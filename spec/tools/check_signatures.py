import hashlib
import hmac
import importlib.util
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

TOOLS = Path(__file__).resolve().parent
VECTORS = TOOLS.parent / "vectors" / "vault"
spec = importlib.util.spec_from_file_location("check_vectors", TOOLS / "check_vectors.py")
check_vectors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_vectors)
decode = check_vectors.decode

failures = []


def expect(name, ok):
    if not ok:
        failures.append(name)


def raw(key):
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def subkey(root, label):
    prk = hmac.new(bytes(32), root, hashlib.sha256).digest()
    return hmac.new(prk, label + b"\x01", hashlib.sha256).digest()


def verifies(public, signature, message):
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except Exception:
        return False


def check_registry():
    vectors = json.loads((VECTORS / "registry.json").read_text())
    keys = vectors["keys"]
    devices = {}
    for name, byte in (("first", 0x11), ("second", 0x22), ("third", 0x33), ("fourth", 0x44)):
        signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys[name]["seed_hex"]))
        expect(f"registry: {name} public key", raw(signing.public_key()).hex() == keys[name]["public_hex"])
        dek = X25519PrivateKey.from_private_bytes(bytes.fromhex(keys[name]["dek_seed_hex"]))
        expect(f"registry: {name} dek", raw(dek.public_key()).hex() == keys[name]["dek_public_hex"])
        devices[bytes([byte] * 16)] = raw(signing.public_key())
    recoveries = {}
    for name in ("recovery", "next_recovery"):
        recovery_key = bytes.fromhex(keys[name]["recovery_key_hex"])
        public = raw(Ed25519PrivateKey.from_private_bytes(subkey(recovery_key, b"astra/v1/recovery-sign")).public_key())
        expect(f"registry: {name} public key", public.hex() == keys[name]["public_hex"])
        recoveries[bytes.fromhex(keys[name]["recovery_id_hex"])] = public
    uek = X25519PrivateKey.from_private_bytes(bytes.fromhex(keys["uek"]["seed_hex"]))
    expect("registry: uek public key", raw(uek.public_key()).hex() == keys["uek"]["public_hex"])
    ask = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["ask"]["seed_hex"]))
    expect("registry: ask public key", raw(ask.public_key()).hex() == keys["ask"]["public_hex"])
    receipt = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(keys["receipt"]["seed_hex"]))
    expect("registry: receipt public key", raw(receipt.public_key()).hex() == keys["receipt"]["public_hex"])
    for entry in vectors["entries"]:
        body = bytes.fromhex(entry["body_hex"])
        expect(f"registry: {entry['name']}: hash", hashlib.sha256(body).hexdigest() == entry["hash_hex"])
        fields = decode(body)
        signer = fields["signer"]
        signers = [devices[signer["device"]] if "device" in signer else recoveries[signer["recovery"]]]
        if fields["type"] == "replace-device":
            signers.append(devices[fields["body"]["old"]])
        elif fields["type"] in ("genesis", "set-recovery") and "recovery" in fields["body"]:
            signers.append(fields["body"]["recovery"]["sign_pub"])
        signatures = [bytes.fromhex(signature) for signature in entry["signatures_hex"]]
        expect(f"registry: {entry['name']}: signature count", len(signatures) == len(signers))
        for public, signature in zip(signers, signatures):
            expect(f"registry: {entry['name']}: signature", verifies(public, signature, b"astra/v1/registry-entry" + body))


def check_receipts():
    vectors = json.loads((VECTORS / "receipt.json").read_text())
    signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["receipt_seed_hex"]))
    public = raw(signing.public_key())
    expect("receipt public key", public.hex() == vectors["receipt_public_hex"])
    body = bytes.fromhex(vectors["body_hex"])
    expect(
        "receipt signature",
        verifies(public, bytes.fromhex(vectors["signature_hex"]), b"astra/v1/server-receipt" + body),
    )
    other = next(failure for failure in vectors["failures"] if failure["name"] == "signed by another key")
    opened = decode(bytes.fromhex(other["receipt_hex"]))
    expect(
        "receipt signed by another key",
        not verifies(public, opened["sig"], b"astra/v1/server-receipt" + opened["body"]),
    )


def check_commits():
    vectors = json.loads((VECTORS / "commit.json").read_text())
    signers = {}
    for signer in vectors["signers"]:
        signing = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(signer["seed_hex"]))
        expect(f"commit: {signer['device_id_hex']} public key", raw(signing.public_key()).hex() == signer["public_hex"])
        signers[bytes.fromhex(signer["device_id_hex"])] = raw(signing.public_key())
    for commit in vectors["commits"]:
        body = bytes.fromhex(commit["body_hex"])
        expect(f"commit: {commit['name']}: hash", hashlib.sha256(body).hexdigest() == commit["hash_hex"])
        public = signers[decode(body)["device"]]
        expect(f"commit: {commit['name']}: signature",
               verifies(public, bytes.fromhex(commit["signature_hex"]), b"astra/v1/vault-commit" + body))


def labeled_extract(salt, label, ikm, suite):
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()


def labeled_expand(prk, label, info, length, suite):
    labeled = length.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    output, block, counter = b"", b"", 1
    while len(output) < length:
        block = hmac.new(prk, block + labeled + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def check_recovery_blob():
    vectors = json.loads((VECTORS / "recovery-blob.json").read_text())
    recovery_key = bytes.fromhex(vectors["recovery_key_hex"])
    seal = X25519PrivateKey.from_private_bytes(subkey(recovery_key, b"astra/v1/recovery-seal"))
    expect("recovery blob: opens to the user key", hpke_open(seal, vectors) == vectors["user_key_hex"])


def check_rotation_blob():
    vectors = json.loads((VECTORS / "rotation-blob.json").read_text())
    dek = X25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["dek_seed_hex"]))
    expect("rotation blob: opens to the user key", hpke_open(dek, vectors) == vectors["user_key_hex"])


def hpke_open(seal, vectors):
    blob = decode(bytes.fromhex(vectors["blob_hex"]))
    kem = b"KEM" + (0x0020).to_bytes(2, "big")
    suite = b"HPKE" + (0x0020).to_bytes(2, "big") + (0x0001).to_bytes(2, "big") + (0x0003).to_bytes(2, "big")
    shared = seal.exchange(X25519PublicKey.from_public_bytes(blob["enc"]))
    eae = labeled_extract(b"", b"eae_prk", shared, kem)
    secret = labeled_expand(eae, b"shared_secret", blob["enc"] + raw(seal.public_key()), 32, kem)
    context = (bytes([0]) + labeled_extract(b"", b"psk_id_hash", b"", suite)
               + labeled_extract(b"", b"info_hash", vectors["info"].encode(), suite))
    schedule = labeled_extract(secret, b"secret", b"", suite)
    key = labeled_expand(schedule, b"key", context, 32, suite)
    nonce = labeled_expand(schedule, b"base_nonce", context, 12, suite)
    try:
        return ChaCha20Poly1305(key).decrypt(nonce, blob["ct"], bytes.fromhex(vectors["aad_hex"])).hex()
    except Exception:
        return ""


check_registry()
check_receipts()
check_commits()
check_recovery_blob()
check_rotation_blob()
for failure in failures:
    print(f"mismatch: {failure}", file=sys.stderr)
if failures:
    sys.exit(1)
print("registry, receipt and commit signatures, public keys and the HPKE recovery and rotation blobs verify with the cryptography package")
