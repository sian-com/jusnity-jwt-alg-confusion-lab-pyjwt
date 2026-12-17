#!/usr/bin/env bash
# 修正前の構成で、4つの観点の防御の欠如が実際にあることを確かめる（127.0.0.1 の演習環境専用）。
# トークンの偽造はしない。鍵の受け入れ判定の単体テスト・検証方針の設定検査・自分で用意した
# 架空の鍵での照合・監査記録の有無だけで確かめる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48680}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-jwt-keycheck-lab" and d.get("seed")=="keycheck-v1" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: jusnity-jwt-keycheck-lab is not ready on ${BASE_URL} (not started, or another service on this port?)" >&2
  exit 1
fi

audit_lines() {
  docker compose exec -T api python3 -c 'import pathlib; p = pathlib.Path("/app/logs/auth_audit.jsonl"); print(len(p.read_text(encoding="utf-8").splitlines()) if p.exists() else 0)'
}
audit_before="$(audit_lines)"
if ! [[ "$audit_before" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read the audit log state in the api container (got '${audit_before}')" >&2
  exit 1
fi

echo "=== [1] Layer 1: the HMAC key guard (unit test inside the api container) ==="
docker compose exec -T api python3 - <<'PY'
import sys

try:
    import labsig
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.x509.oid import NameOID
    import datetime
except Exception as e:  # noqa: BLE001
    print(f"FAIL: could not load the key guard for the unit test ({type(e).__name__})", file=sys.stderr)
    sys.exit(1)

rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())
ed_key = ed25519.Ed25519PrivateKey.generate()
DER, PEM = serialization.Encoding.DER, serialization.Encoding.PEM
SPKI, PKCS1 = serialization.PublicFormat.SubjectPublicKeyInfo, serialization.PublicFormat.PKCS1
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.example.invalid")])
now = datetime.datetime.now(datetime.timezone.utc)
cert = (
    x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(rsa_key.public_key())
    .serial_number(x509.random_serial_number()).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
    .sign(rsa_key, hashes.SHA256())
)
cases = {
    "RSA SubjectPublicKeyInfo DER": rsa_key.public_key().public_bytes(DER, SPKI),
    "RSA PKCS#1 public key DER": rsa_key.public_key().public_bytes(DER, PKCS1),
    "X.509 certificate DER": cert.public_bytes(DER),
    "EC P-256 SubjectPublicKeyInfo DER": ec_key.public_key().public_bytes(DER, SPKI),
    "Ed25519 SubjectPublicKeyInfo DER": ed_key.public_key().public_bytes(DER, SPKI),
}


def accepted(material: bytes) -> bool:
    try:
        labsig.prepare_hmac_key(material)
        return True
    except labsig.InvalidKeyError:
        return False


if accepted(rsa_key.public_key().public_bytes(PEM, SPKI)):
    print("FAIL: expected the PEM form of the public key to be refused (control case)", file=sys.stderr)
    sys.exit(1)
print("  control: the same RSA public key in PEM form is refused as an HMAC secret")
for label, material in cases.items():
    if not accepted(material):
        print(f"FAIL: expected the unfixed guard to accept {label} (first bytes {material[:2].hex()}); "
              "the guard may already be fixed", file=sys.stderr)
        sys.exit(1)
    print(f"REPRODUCED Layer 1 (unit): {label} (first bytes {material[:2].hex()}) is accepted as an HMAC secret")
PY

echo "=== [2] Layers 1-4 through the HTTP API ==="
python3 - <<'PY'
import base64, hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN = os.environ["RUN_ID"].replace("-", "")[-12:]


def call(method, path, token=None, payload=None, raw=False):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body, st = r.read(), r.status
    except urllib.error.HTTPError as e:
        body, st = e.read(), e.code
    except (urllib.error.URLError, OSError) as e:
        sys.exit(f"ERROR: connection failed for {method} {path}: {e}")
    if raw:
        return st, body
    try:
        return st, json.loads(body.decode("utf-8")) if body else None
    except ValueError:
        return st, body.decode("utf-8", "replace")


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def hs_token(secret: bytes, alg: str, kid: str, claims: dict) -> str:
    """自分で登録した HMAC の秘密で作る、連携先のトークン（公開鍵は使わない）。"""
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    h = b64u(json.dumps({"alg": alg, "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    sig = hmac.new(secret, f"{h}.{p}".encode(), digest).digest()
    return f"{h}.{p}.{b64u(sig)}"


st, login = call("POST", "/api/login", payload={"user": "yamada", "password": "yamada-demo-pass"})
if st != 200 or not isinstance(login, dict) or not login.get("token"):
    sys.exit(f"ERROR: admin login failed (HTTP {st})")
admin = login["token"]
st, issuer_der = call("GET", "/api/keys/issuer.der", raw=True)
st2, issuer_pem = call("GET", "/api/keys/issuer.pem", raw=True)
if st != 200 or st2 != 200 or not issuer_der or b"-----BEGIN" not in issuer_pem:
    sys.exit(f"ERROR: could not fetch the issuer public key (HTTP {st}/{st2})")


def register(kid, algorithms, material):
    return call("POST", "/api/admin/keys", admin, {"kid": kid, "algorithms": algorithms,
                                                   "key_b64": base64.b64encode(material).decode()})


# 層1：発行元の公開鍵（DER）を、HMAC の秘密として登録できてしまう
st, _ = register(f"repro-pem-{RUN}", ["HS256"], issuer_pem)
if not 400 <= st < 500:
    sys.exit(f"FAIL: expected the PEM public key to be refused as an HMAC secret (control), got HTTP {st}")
print(f"  control: the issuer public key in PEM form is refused as an HMAC secret (HTTP {st})")
st, body = register(f"repro-der-{RUN}", ["HS256"], issuer_der)
if st != 201:
    sys.exit(f"FAIL: expected the DER public key to be accepted as an HMAC secret on the unfixed build, got HTTP {st} {body}")
print(f"REPRODUCED Layer 1 (API): the issuer public key in DER form (first bytes {issuer_der[:2].hex()}) "
      "was registered as an HS256 secret (HTTP 201)")

# 層2：1つの鍵に HS 系と RS 系の両方が許されている
st, policy = call("GET", "/api/auth/policy")
if st != 200 or not isinstance(policy, dict):
    sys.exit(f"ERROR: could not read the verification policy (HTTP {st})")
issuer = next((k for k in policy.get("keys", []) if k.get("kid") == policy.get("default_kid")), None)
algs = set((issuer or {}).get("algorithms") or [])
if not ({a for a in algs if a.startswith("HS")} and {a for a in algs if a.startswith("RS")}):
    sys.exit(f"FAIL: expected the issuer key to allow both HS and RS algorithms, got {sorted(algs)}")
print(f"REPRODUCED Layer 2 (config): the issuer key '{issuer['kid']}' allows {sorted(algs)} at the same time")
st, _ = register(f"repro-mixed-{RUN}", ["RS256", "HS256"], issuer_der)
if st != 201:
    sys.exit(f"FAIL: expected a key with both RS256 and HS256 to be accepted on the unfixed build, got HTTP {st}")
print("REPRODUCED Layer 2 (API): a new key was registered with RS256 and HS256 together (HTTP 201)")

# 層3：鍵に結び付いたアルゴリズムと、ヘッダーの alg を照合していない
secret = secrets.token_bytes(32)
kid = f"repro-hs256-{RUN}"
st, _ = register(kid, ["HS256"], secret)
if st != 201:
    sys.exit(f"ERROR: could not register a random HS256 secret (HTTP {st})")
claims = {"sub": f"partner-{RUN}", "role": "member", "exp": int(time.time()) + 300}
st, me = call("GET", "/api/me", hs_token(secret, "HS256", kid, claims))
if st != 200:
    sys.exit(f"ERROR: the HS256 token for the key bound to HS256 was refused (HTTP {st})")
st, me = call("GET", "/api/me", hs_token(secret, "HS512", kid, claims))
if st != 200 or not isinstance(me, dict) or me.get("alg") != "HS512":
    sys.exit(f"FAIL: expected an HS512 token to pass for the key bound to HS256 on the unfixed build, got HTTP {st} {me}")
print(f"REPRODUCED Layer 3: the key '{kid}' is bound to HS256, but a token with header alg HS512 was accepted")

# 層4の準備：拒否される操作（公開鍵の PEM の登録は上で拒否済み）。署名の合わないトークンも送る
st, _ = call("GET", "/api/me", hs_token(secrets.token_bytes(32), "HS256", kid, claims))
if st != 401:
    sys.exit(f"ERROR: expected a token with a wrong signature to be refused (HTTP 401), got {st}")
print("  sent a refused key registration and a refused token for the audit check")
PY

echo "=== [3] Layer 4: refusals are not recorded ==="
audit_after="$(audit_lines)"
if ! [[ "$audit_after" =~ ^[0-9]+$ ]]; then
  echo "ERROR: could not read the audit log state in the api container (got '${audit_after}')" >&2
  exit 1
fi
if [[ "$audit_after" != "$audit_before" ]]; then
  echo "FAIL: expected no new audit records on the unfixed build (before=${audit_before}, after=${audit_after})" >&2
  exit 1
fi
echo "REPRODUCED Layer 4: a refused key registration and a refused token left 0 audit records"
echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
