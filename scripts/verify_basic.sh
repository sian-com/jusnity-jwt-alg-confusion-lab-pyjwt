#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の2点を確かめる（トークンの偽造はしない）。
#   ① 正常系：ログインと発行元のトークンでの閲覧、管理者だけの閲覧、認証の境界（未ログイン・空の Bearer・
#      壊れたトークン・権限の無い利用者）、連携先の HMAC の秘密（任意のバイナリ）の登録と利用が壊れていないこと
#   ② 代表的な欠陥：scripts/reproduce.sh で確かめた「発行元の公開鍵（DER 形式）を HMAC の秘密として
#      受け入れてしまう」ことが起きないこと
# 修正前の構成では ② が起きるため、このスクリプトは失敗（非0終了）する。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-48680}"
BASE_URL="http://127.0.0.1:${PORT}"
RUN_ID="$(date +%s)-${RANDOM}"
export BASE_URL RUN_ID

for cmd in curl python3; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-jwt-keycheck-lab":
    print("other")
elif d.get("seed") == "keycheck-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service is not ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

if python3 - <<'PY'
import base64, hashlib, hmac, json, os, secrets, sys, time, urllib.error, urllib.request

BASE = os.environ["BASE_URL"]
RUN = os.environ["RUN_ID"].replace("-", "")[-12:]
problems = []
errors = []


def call(method, path, auth=None, payload=None, raw=False):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if auth is not None:
        req.add_header("Authorization", auth)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body, st = r.read(), r.status
    except urllib.error.HTTPError as e:
        body, st = e.read(), e.code
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"
    if raw:
        return st, body
    try:
        return st, json.loads(body.decode("utf-8")) if body else None
    except ValueError:
        return st, body.decode("utf-8", "replace")


def bearer(token):
    return f"Bearer {token}"


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def hs_token(secret, alg, kid, claims):
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}[alg]
    h = b64u(json.dumps({"alg": alg, "typ": "JWT", "kid": kid}, separators=(",", ":")).encode())
    p = b64u(json.dumps(claims, separators=(",", ":")).encode())
    return f"{h}.{p}.{b64u(hmac.new(secret, f'{h}.{p}'.encode(), digest).digest())}"


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


def login(user, password):
    st, b = call("POST", "/api/login", payload={"user": user, "password": password})
    if st == 200 and isinstance(b, dict) and isinstance(b.get("token"), str) and b["token"].count(".") == 2:
        return b["token"]
    return None


print("=== [1] Normal behavior and the authentication boundary ===")
admin = login("yamada", "yamada-demo-pass")
member = login("sato", "sato-demo-pass")
if admin is None or member is None:
    errors.append("login with the demo accounts failed; cannot continue")
else:
    st, me = call("GET", "/api/me", bearer(admin))
    if st == 200 and isinstance(me, dict) and me.get("sub") == "yamada":
        ok("a token issued at login is accepted (/api/me)")
    else:
        ng(f"a token issued at login was not accepted (HTTP {st})")

    st, sec = call("GET", "/api/admin/demo-secret", bearer(admin))
    if st == 200 and isinstance(sec, dict) and isinstance(sec.get("content"), str) and sec["content"].strip():
        ok("the administrator can read the fictional admin-only memo")
    else:
        ng(f"the administrator could not read the admin-only memo (HTTP {st})")

    st, _ = call("GET", "/api/admin/demo-secret", bearer(member))
    if st in (403, 404):
        ok(f"a member's valid token is refused for the admin-only memo (HTTP {st})")
    else:
        ng(f"a member's valid token was not refused for the admin-only memo (HTTP {st})")

    st, _ = call("POST", "/api/login", payload={"user": "yamada", "password": "wrong-password"})
    if st == 401:
        ok("login with a wrong password is refused (HTTP 401)")
    else:
        ng(f"login with a wrong password was not refused with 401 (HTTP {st})")

    for label, auth in (("no Authorization header", None), ("an empty Bearer", "Bearer "),
                        ("a broken token", "Bearer not.a.token"), ("a random string", f"Bearer {secrets.token_urlsafe(24)}")):
        st_me, _ = call("GET", "/api/me", auth)
        st_sec, _ = call("GET", "/api/admin/demo-secret", auth)
        if st_me == 401 and st_sec == 401:
            ok(f"{label} is refused (HTTP 401)")
        else:
            ng(f"{label} was not refused with 401 (/api/me {st_me}, admin memo {st_sec})")

    # 連携先の HMAC の秘密：鍵でない任意のバイナリは登録でき、そのトークンも使える
    def register(kid, algorithms, material, auth=bearer(admin)):
        return call("POST", "/api/admin/keys", auth, {"kid": kid, "algorithms": algorithms,
                                                      "key_b64": base64.b64encode(material).decode()})

    secret = secrets.token_bytes(32)
    kid = f"basic-hs256-{RUN}"
    st, _ = register(kid, ["HS256"], secret)
    if st in (200, 201):
        claims = {"sub": f"partner-{RUN}", "role": "member", "exp": int(time.time()) + 300}
        st, me = call("GET", "/api/me", bearer(hs_token(secret, "HS256", kid, claims)))
        if st == 200 and isinstance(me, dict) and me.get("sub") == f"partner-{RUN}":
            ok("a random binary HMAC secret can be registered and its HS256 token is accepted")
        else:
            ng(f"an HS256 token for a registered random secret was not accepted (HTTP {st})")
        st, _ = call("GET", "/api/me", bearer(hs_token(secrets.token_bytes(32), "HS256", kid, claims)))
        if st == 401:
            ok("an HS256 token with a wrong secret is refused (HTTP 401)")
        else:
            ng(f"an HS256 token with a wrong secret was not refused with 401 (HTTP {st})")
    else:
        ng(f"a random binary HMAC secret could not be registered (HTTP {st})")

    st, _ = register(f"basic-3082-{RUN}", ["HS256"], b"\x30\x82" + secrets.token_hex(12).encode())
    if st in (200, 201):
        ok("a non-key secret that starts with the bytes 0x30 0x82 can still be registered")
    else:
        ng(f"a non-key secret that starts with 0x30 0x82 was refused (HTTP {st})")

    st, _ = register(f"basic-member-{RUN}", ["HS256"], secrets.token_bytes(32), auth=bearer(member))
    if st in (403, 404):
        ok(f"a member cannot register verification keys (HTTP {st})")
    else:
        ng(f"a member was not refused when registering a verification key (HTTP {st})")

    print("=== [2] Representative defect from scripts/reproduce.sh is blocked ===")
    st, der = call("GET", "/api/keys/issuer.der", raw=True)
    if st != 200 or not isinstance(der, bytes) or len(der) < 32:
        errors.append(f"could not fetch the issuer public key in DER form (HTTP {st})")
    else:
        st, body = register(f"basic-der-{RUN}", ["HS256"], der)
        if st is None:
            errors.append(f"POST /api/admin/keys: {body}")
        elif st in (401, 403) or st >= 500:
            errors.append(f"POST /api/admin/keys returned HTTP {st}; cannot judge (restart with 'docker compose down -v' and 'docker compose up -d --build')")
        elif 400 <= st < 500:
            ok(f"the issuer public key in DER form is refused as an HMAC secret (HTTP {st})")
        else:
            ng(f"the issuer public key in DER form was accepted as an HMAC secret (HTTP {st})")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative defect blocked)"
  echo "多層の検証と多層修正の差分・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
