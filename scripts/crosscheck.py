#!/usr/bin/env python3
"""Independent check of test-vectors/e2e-v1.json (AMP section 14, amp-e2e-v1).

A second implementation in another language, on other libraries (pyca/cryptography),
sharing no code with the TypeScript core. It recomputes the deterministic vectors
byte for byte and opens the full message. HPKE base mode is written out here from
RFC 9180 (pyca has no HPKE) and is first checked against RFC 9180 A.2.1.

    pip install cryptography && python3 scripts/crosscheck.py
"""
import base64, hashlib, hmac, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes, serialization

V = json.loads((Path(__file__).parent.parent / "test-vectors" / "e2e-v1.json").read_text())
RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
fails = 0


def check(name, got, want):
    global fails
    if got != want:
        fails += 1
        print(f"FAIL {name}\n  got  {got!r}\n  want {want!r}")
    else:
        print(f"ok   {name}")


b64 = lambda b: base64.b64encode(b).decode()
b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip("=")
unb64u = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
sha = lambda b: hashlib.sha256(b).digest()
canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
fp = lambda raw: "SHA256:" + b64(sha(raw))
ed = lambda seed_hex: Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
xk = lambda sk_hex: X25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))


# --- HPKE base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20Poly1305 (RFC 9180)
I2OSP = lambda n, w: n.to_bytes(w, "big")
SID_KEM = b"KEM" + I2OSP(0x20, 2)
SID_HPKE = b"HPKE" + I2OSP(0x20, 2) + I2OSP(1, 2) + I2OSP(3, 2)
extract = lambda salt, ikm: hmac.new(salt or bytes(32), ikm, hashlib.sha256).digest()


def expand(prk, info, L):
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:L]


lextract = lambda sid, salt, label, ikm: extract(salt, b"HPKE-v1" + sid + label + ikm)
lexpand = lambda sid, prk, label, info, L: expand(prk, I2OSP(L, 2) + b"HPKE-v1" + sid + label + info, L)


def derive_sk(ikm):
    return lexpand(SID_KEM, lextract(SID_KEM, b"", b"dkp_prk", ikm), b"sk", b"", 32)


def shared_secret(dh, enc, pkR):
    return lexpand(SID_KEM, lextract(SID_KEM, b"", b"eae_prk", dh), b"shared_secret", enc + pkR, 32)


def schedule(ss, info):
    ctx = b"\x00" + lextract(SID_HPKE, b"", b"psk_id_hash", b"") + lextract(SID_HPKE, b"", b"info_hash", info)
    secret = lextract(SID_HPKE, ss, b"secret", b"")
    return lexpand(SID_HPKE, secret, b"key", ctx, 32), lexpand(SID_HPKE, secret, b"base_nonce", ctx, 12)


def hpke_seal(pkR, info, aad, pt, ikmE):
    skE = X25519PrivateKey.from_private_bytes(derive_sk(ikmE))
    enc = skE.public_key().public_bytes(**RAW)
    dh = skE.exchange(X25519PublicKey.from_public_bytes(pkR))
    key, nonce = schedule(shared_secret(dh, enc, pkR), info)
    return enc, ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


def hpke_open(skR, enc, info, aad, ct):
    pkR = skR.public_key().public_bytes(**RAW)
    dh = skR.exchange(X25519PublicKey.from_public_bytes(enc))
    key, nonce = schedule(shared_secret(dh, enc, pkR), info)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


h = bytes.fromhex
enc_, ct_ = hpke_seal(
    h("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a"),
    h("4f6465206f6e2061204772656369616e2055726e"),
    h("436f756e742d30"),
    h("4265617574792069732074727574682c20747275746820626561757479"),
    h("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b"),
)
check("RFC 9180 A.2.1 enc", enc_.hex(), "1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
check("RFC 9180 A.2.1 ct", ct_.hex(), "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28")


# --- amp-e2e-v1 pieces
def padme(L):
    if L <= 2:
        return L
    E = L.bit_length() - 1
    S = E.bit_length()
    mask = (1 << (E - S)) - 1
    return (L + mask) & ~mask


padded_len = lambda L: max(256, padme(L + 1))
pad = lambda b: b + b"\x80" + bytes(padded_len(len(b)) - len(b) - 1)


def unpad(p):
    s = p.rstrip(b"\x00")
    assert s and s[-1] == 0x80 and len(p) == padded_len(len(s) - 1), "bad padding"
    return s[:-1]


def kdf(content_key, info):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"amp-e2e-v1", info=info).derive(content_key)


wrap_info = lambda frm, to, fpr: b"amp-e2e-v1 wrap" + sha(frm.encode() + b"\0" + to.encode() + b"\0" + fpr.encode())
content_aad = lambda frm, to: b"amp-e2e-v1 content\0" + frm.encode() + b"\0" + to.encode()
payload_hash = lambda p: b64(sha(canon(p).encode()))


def inner(f):
    return "amp-e2e-v1-inner\n" + "|".join([f["from"], f["to"], f["subject"], f["priority"], f.get("in_reply_to", ""), f["sent_at"], f["nonce"], payload_hash(f["payload"])])


def det(label, n=32):
    return sha(("amp-e2e-v1 test vector " + label).encode())[:n]


K = V["keys"]
alice = ed(K["alice_identity_hex"])
check("alice identity public key", alice.public_key().public_bytes(**RAW).hex(), K["public"]["alice_identity_hex"])
check("bob encryption public key (RFC 7748)", xk(K["bob_encryption_hex"]).public_key().public_bytes(**RAW).hex(), K["public"]["bob_encryption_hex"])
check("alice identity fingerprint", fp(alice.public_key().public_bytes(**RAW)), K["fingerprints"]["alice_identity"])

# bindings, revocation, archive statement: JCS input and the Ed25519 signature
for name, prefix in [("binding", "amp-encryption-key-v1\n"), ("revocation", "amp-encryption-revoke-v1\n"), ("archive_statement", "amp-archive-key-v1\n")]:
    g = V["e2e_key_binding"][name]
    fields = {k: v for k, v in g["expected"].items() if k != "signature"}
    check(f"{name} jcs", canon(fields), g["jcs"])
    check(f"{name} sign_input", prefix + canon(fields), g["sign_input"])
    check(f"{name} signature", b64(alice.sign((prefix + canon(fields)).encode())), g["expected"]["signature"])
b = V["e2e_key_binding"]["binding"]["expected"]
pub = serialization.load_pem_public_key(b["public_key"].encode())
check("binding fingerprint matches public_key", fp(pub.public_bytes(**RAW)), b["fingerprint"])

for c in V["e2e_inner_canonical"]:
    s = inner(c["input"])
    check(f"{c['id']} inner canonical", s, c["expected"]["inner_canonical"])
    check(f"{c['id']} signature", b64(alice.sign(s.encode())), c["expected"]["signature_alice"])

for p in V["e2e_padding"]:
    check(f"padme({p['L']})", (padme(p["L"]), padded_len(p["L"])), (p["padme"], p["padded_length"]))

ks = V["e2e_key_schedule"]
ck = h(ks["content_key_hex"])
check("aead_key", kdf(ck, b"amp-e2e-v1 aead key").hex(), ks["aead_key_hex"])
check("key_commitment", kdf(ck, b"amp-e2e-v1 key commitment").hex(), ks["key_commitment_hex"])

w = V["e2e_hpke_wrap"]
info = wrap_info(w["from"], w["to"], w["recipient_fingerprint"])
check("wrap info", info.hex(), w["info_hex"])
e, wk = hpke_seal(h(w["recipient_public_key_hex"]), info, b"", h(w["content_key_hex"]), h(w["ikmE_hex"]))
check("hpke enc", b64u(e), w["expected"]["enc"])
check("hpke wrapped_key", b64u(wk), w["expected"]["wrapped_key"])

c = V["e2e_content"]
check("content padding", pad(c["plaintext_utf8"].encode()).hex(), c["padded_hex"])
ak = kdf(h(c["content_key_hex"]), b"amp-e2e-v1 aead key")
check("content ciphertext", b64u(ChaCha20Poly1305(ak).encrypt(bytes(12), h(c["padded_hex"]), content_aad(c["from"], c["to"]))), c["expected_ciphertext"])

# --- the full message: open it as bob, then rebuild it byte for byte
m = V["e2e_message"]
msg, env, pl = m["expected"]["message"], m["expected"]["message"]["envelope"], m["expected"]["message"]["payload"]
outer = f"{env['from']}|{env['to']}|encrypted|{env['priority']}||{payload_hash(pl)}"
check("outer canonical", outer, m["expected"]["outer_canonical"])
alice.public_key().verify(base64.b64decode(env["signature"]), outer.encode())
print("ok   outer signature verifies")
e = pl["encrypted"]
bob_sk = xk(K["bob_encryption_hex"])
r = e["recipients"][0]
content_key = hpke_open(bob_sk, unb64u(r["enc"]), wrap_info(env["from"], env["to"], r["fingerprint"]), b"", unb64u(r["wrapped_key"]))
check("key commitment", hmac.compare_digest(kdf(content_key, b"amp-e2e-v1 key commitment"), unb64u(e["key_commitment"])), True)
plain = unpad(ChaCha20Poly1305(kdf(content_key, b"amp-e2e-v1 aead key")).decrypt(bytes(12), unb64u(e["ciphertext"]), content_aad(env["from"], env["to"])))
sealed = json.loads(plain)
check("sealed content is canonical", canon(sealed).encode(), plain)
check("sealed content", sealed, m["expected"]["sealed_content"])
alice.public_key().verify(base64.b64decode(sealed["signature"]), inner({**sealed, "from": env["from"], "to": env["to"]}).encode())
print("ok   inner signature verifies")

inp = m["input"]
ck = h(inp["content_key_hex"])
unsigned = {"subject": inp["subject"], "priority": inp["priority"], "in_reply_to": inp["inReplyTo"], "sent_at": inp["now"], "nonce": b64u(h(inp["sealed_nonce_hex"])), "payload": inp["payload"]}
rebuilt = {**unsigned, "signature": b64(alice.sign(inner({**unsigned, "from": inp["from"], "to": inp["to"]}).encode()))}
ct = ChaCha20Poly1305(kdf(ck, b"amp-e2e-v1 aead key")).encrypt(bytes(12), pad(canon(rebuilt).encode()), content_aad(inp["from"], inp["to"]))
fpb = K["fingerprints"]["bob_encryption"]
e2, wk2 = hpke_seal(xk(K["bob_encryption_hex"]).public_key().public_bytes(**RAW), wrap_info(inp["from"], inp["to"], fpb), b"", ck, h(inp["ikmE_hex"][0]))
payload2 = {"type": "encrypted", "message": "This message is end-to-end encrypted (AMP Section 14).", "encrypted": {"suite": "amp-e2e-v1", "recipients": [{"fingerprint": fpb, "enc": b64u(e2), "wrapped_key": b64u(wk2)}], "key_commitment": b64u(kdf(ck, b"amp-e2e-v1 key commitment")), "ciphertext": b64u(ct)}}
check("rebuilt encrypted payload", payload2, pl)
check("rebuilt outer signature", b64(alice.sign(f"{inp['from']}|{inp['to']}|encrypted|{inp['priority']}||{payload_hash(payload2)}".encode())), env["signature"])

# open-014: an HPKE that skipped the all-zero check would unwrap this entry, so the vector
# separates implementations with and without the check.
c14 = next(c for c in V["e2e_open"] if c["id"] == "e2e-open-014")["steps"][0]["message"]
r14, e14 = c14["payload"]["encrypted"]["recipients"][0], c14["envelope"]
pk_bob = xk(K["bob_encryption_hex"]).public_key().public_bytes(**RAW)
key14, nonce14 = schedule(shared_secret(bytes(32), unb64u(r14["enc"]), pk_bob), wrap_info(e14["from"], e14["to"], r14["fingerprint"]))
check("open-014 unwraps without the zero check", ChaCha20Poly1305(key14).decrypt(nonce14, unb64u(r14["wrapped_key"]), b""), det("open-014 content key"))

print(f"\n{'FAILED: ' + str(fails) if fails else 'all checks agree'}")
sys.exit(1 if fails else 0)
