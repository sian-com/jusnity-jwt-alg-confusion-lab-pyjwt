"""教材用の架空の認証ゲートウェイ（127.0.0.1 の演習環境専用）。

- 発行元（このアプリ自身）は起動時に RSA の鍵の組を作り、ログインした利用者に RS256 のトークンを出す。
  秘密鍵はメモリの中だけに置き、公開鍵は DER のバイト列のまま検証の鍵にする。
- 連携先のシステム用に、管理者が検証の鍵（HMAC の秘密や RSA の公開鍵）を登録できる。
- 管理者だけが、架空のメモ（/app/data/demo_secret.txt）を読める。
"""
from __future__ import annotations

import base64
import binascii
import hmac
import json
import pathlib
import re
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel

import labsig

SERVICE = "jusnity-jwt-keycheck-lab"
SEED = "keycheck-v1"
APP_DIR = pathlib.Path(__file__).resolve().parent
POLICY_PATH = APP_DIR / "policy.json"
SECRET_PATH = APP_DIR / "data" / "demo_secret.txt"
TOKEN_TTL = 900
KID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_KEY_B64 = 8192

# 架空の利用者（デモ用の固定パスワード）
USERS = {
    "yamada": {"password": "yamada-demo-pass", "role": "admin", "name": "山田 太郎"},
    "sato": {"password": "sato-demo-pass", "role": "member", "name": "佐藤 花子"},
}

# --- 鍵と方針 ---------------------------------------------------------------------

ISSUER_PRIVATE = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ISSUER_PUBLIC_DER = ISSUER_PRIVATE.public_key().public_bytes(
    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
)
ISSUER_PUBLIC_PEM = ISSUER_PRIVATE.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
)

MATERIAL_SOURCES = {"generated:issuer-public-der": ISSUER_PUBLIC_DER}


def load_policy() -> tuple[list[str], str, dict[str, labsig.KeyEntry]]:
    policy = json.loads(POLICY_PATH.read_text(encoding="utf-8"))
    accepted = [a for a in policy["accepted_algorithms"] if a in labsig.ALGORITHMS]
    keys: dict[str, labsig.KeyEntry] = {}
    for k in policy["keys"]:
        keys[k["kid"]] = labsig.KeyEntry(
            kid=k["kid"], material=MATERIAL_SOURCES[k["material"]], algorithms=list(k["algorithms"]), builtin=True
        )
    return accepted, policy["default_kid"], keys


ACCEPTED_ALGORITHMS, DEFAULT_KID, KEYS = load_policy()
ISSUER_KID = DEFAULT_KID
KEYS_LOCK = threading.Lock()


def resolve_key(kid: str | None) -> labsig.KeyEntry:
    with KEYS_LOCK:
        entry = KEYS.get(kid if kid is not None else DEFAULT_KID)
    if entry is None:
        raise labsig.InvalidTokenError("unknown key", kid=kid)
    return entry


# --- HTTP ---------------------------------------------------------------------------

app = FastAPI(title="lab token keycheck gateway (fictional)", docs_url=None, redoc_url=None, openapi_url=None)


def authenticate(authorization: str | None) -> tuple[dict, dict, labsig.KeyEntry]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="authentication required")
    token = authorization[len("Bearer "):].strip()
    if not token:
        raise HTTPException(status_code=401, detail="authentication required")
    try:
        return labsig.decode(token, resolve_key, ACCEPTED_ALGORITHMS)
    except labsig.InvalidTokenError:
        raise HTTPException(status_code=401, detail="invalid token")


def require_admin(authorization: str | None) -> dict:
    _, claims, entry = authenticate(authorization)
    # 管理者の操作は、発行元の鍵で検証できた管理者のトークンだけに許す（連携先の鍵では不可）
    if entry.kid != ISSUER_KID or claims.get("role") != "admin":
        raise HTTPException(status_code=403, detail="admin only")
    return claims


@app.exception_handler(HTTPException)
async def http_error(_: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail})


@app.get("/ready")
def ready():
    return {"service": SERVICE, "seed": SEED}


class LoginIn(BaseModel):
    user: str
    password: str


@app.post("/api/login")
def login(body: LoginIn):
    u = USERS.get(body.user)
    if u is None or not hmac.compare_digest(u["password"].encode(), body.password.encode()):
        raise HTTPException(status_code=401, detail="invalid credentials")
    now = int(time.time())
    claims = {"sub": body.user, "role": u["role"], "iat": now, "exp": now + TOKEN_TTL}
    token = labsig.sign(claims, "RS256", ISSUER_PRIVATE, kid=ISSUER_KID)
    return {"token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL}


@app.get("/api/me")
def me(authorization: str | None = Header(default=None)):
    header, claims, entry = authenticate(authorization)
    return {"sub": claims.get("sub"), "role": claims.get("role"), "kid": entry.kid, "alg": header.get("alg")}


@app.get("/api/admin/demo-secret")
def demo_secret(authorization: str | None = Header(default=None)):
    require_admin(authorization)
    return {"content": SECRET_PATH.read_text(encoding="utf-8")}


@app.get("/api/keys/issuer.der")
def issuer_der():
    return Response(content=ISSUER_PUBLIC_DER, media_type="application/octet-stream")


@app.get("/api/keys/issuer.pem")
def issuer_pem():
    return Response(content=ISSUER_PUBLIC_PEM, media_type="application/x-pem-file")


@app.get("/api/auth/policy")
def auth_policy():
    with KEYS_LOCK:
        keys = [{"kid": e.kid, "algorithms": list(e.algorithms), "builtin": e.builtin} for e in KEYS.values()]
    return {"accepted_algorithms": ACCEPTED_ALGORITHMS, "default_kid": DEFAULT_KID, "keys": keys}


class KeyIn(BaseModel):
    kid: str
    algorithms: list[str]
    key_b64: str


@app.post("/api/admin/keys", status_code=201)
def register_key(body: KeyIn, authorization: str | None = Header(default=None)):
    require_admin(authorization)
    if not KID_RE.match(body.kid):
        raise HTTPException(status_code=422, detail="invalid kid")
    if not body.algorithms or len(body.algorithms) > len(labsig.ALGORITHMS):
        raise HTTPException(status_code=422, detail="algorithms must not be empty")
    if any(a not in ACCEPTED_ALGORITHMS for a in body.algorithms):
        raise HTTPException(status_code=422, detail="unsupported algorithm")
    if len(body.key_b64) > MAX_KEY_B64:
        raise HTTPException(status_code=422, detail="key too large")
    try:
        material = base64.b64decode(body.key_b64, validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(status_code=422, detail="key_b64 is not valid base64")
    # 指定されたアルゴリズムごとに、その鍵として受け入れられるかを確かめる
    for alg in body.algorithms:
        try:
            labsig.prepare_key(alg, material)
        except labsig.InvalidKeyError:
            raise HTTPException(status_code=422, detail=f"key is not usable for {alg}")
    with KEYS_LOCK:
        current = KEYS.get(body.kid)
        if current is not None and current.builtin:
            raise HTTPException(status_code=409, detail="built-in key cannot be replaced")
        KEYS[body.kid] = labsig.KeyEntry(kid=body.kid, material=material, algorithms=list(dict.fromkeys(body.algorithms)))
    return {"kid": body.kid, "algorithms": list(dict.fromkeys(body.algorithms))}
