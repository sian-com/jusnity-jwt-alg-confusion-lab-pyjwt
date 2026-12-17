"""labsig：教材用に自作した架空のトークン署名検証モジュール（JWS compact 形式の最小実装）。

実在のライブラリのコードは使っていない。対応するアルゴリズムは HS256/HS384/HS512（HMAC）と
RS256/RS384/RS512（RSA PKCS#1 v1.5）だけ。RSA の公開鍵は PEM と DER のどちらでも読める。
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass, field
from typing import Callable

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class InvalidKeyError(ValueError):
    """鍵の素材が、そのアルゴリズムの鍵として使えない。"""


class InvalidTokenError(ValueError):
    """トークンを受け付けない（理由は reason に入る。トークンの中身は入れない）。"""

    def __init__(self, reason: str, kid: str | None = None, alg: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.kid = kid
        self.alg = alg


# アルゴリズム名 → (系統, HMAC 用のハッシュ, RSA 用のハッシュ)
ALGORITHMS: dict[str, tuple[str, Callable, Callable]] = {
    "HS256": ("HS", hashlib.sha256, hashes.SHA256),
    "HS384": ("HS", hashlib.sha384, hashes.SHA384),
    "HS512": ("HS", hashlib.sha512, hashes.SHA512),
    "RS256": ("RS", hashlib.sha256, hashes.SHA256),
    "RS384": ("RS", hashlib.sha384, hashes.SHA384),
    "RS512": ("RS", hashlib.sha512, hashes.SHA512),
}


def family(alg: str) -> str:
    return ALGORITHMS[alg][0]


@dataclass
class KeyEntry:
    """検証に使う鍵。algorithms はこの鍵で使ってよいアルゴリズムの一覧。"""

    kid: str
    material: bytes
    algorithms: list[str] = field(default_factory=list)
    builtin: bool = False


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("segment must be text")
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# --- 鍵の受け入れ判定 ---------------------------------------------------------

_PEM_MARKER = b"-----BEGIN"
_SSH_PREFIXES = (b"ssh-", b"ecdsa-sha2-")


def _looks_like_pem(key: bytes) -> bool:
    return _PEM_MARKER in key


def _looks_like_ssh(key: bytes) -> bool:
    return key.startswith(_SSH_PREFIXES)


def prepare_hmac_key(key: bytes) -> bytes:
    """HMAC の秘密として使う鍵を受け入れる。

    公開鍵などの非対称の鍵を HMAC の秘密に使わせないよう、PEM の開始行と SSH 形式の
    前置きの文字列を探して、見つかれば拒否する。
    """
    if not isinstance(key, (bytes, bytearray)):
        raise InvalidKeyError("HMAC secret must be bytes")
    key = bytes(key)
    if not key:
        raise InvalidKeyError("HMAC secret must not be empty")
    if _looks_like_pem(key) or _looks_like_ssh(key):
        raise InvalidKeyError("asymmetric key material must not be used as an HMAC secret")
    return key


def prepare_rsa_public_key(key: bytes) -> rsa.RSAPublicKey:
    """RSA の公開鍵を PEM または DER（SubjectPublicKeyInfo・PKCS#1）から読む。"""
    if not isinstance(key, (bytes, bytearray)):
        raise InvalidKeyError("RSA public key must be bytes")
    key = bytes(key)
    try:
        if _looks_like_pem(key):
            loaded = serialization.load_pem_public_key(key)
        else:
            loaded = serialization.load_der_public_key(key)
    except (ValueError, TypeError, UnsupportedAlgorithm) as e:
        raise InvalidKeyError("could not parse the RSA public key") from e
    if not isinstance(loaded, rsa.RSAPublicKey):
        raise InvalidKeyError("not an RSA public key")
    return loaded


def prepare_key(alg: str, material: bytes):
    if alg not in ALGORITHMS:
        raise InvalidKeyError("unsupported algorithm")
    if family(alg) == "HS":
        return prepare_hmac_key(material)
    return prepare_rsa_public_key(material)


# --- 署名と検証 --------------------------------------------------------------


def sign(payload: dict, alg: str, signing_key, kid: str | None = None) -> str:
    """トークンを作る（このラボでは、発行元が RS256 のトークンを作るときだけ使う）。"""
    header = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    h = b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = b64url_encode(json.dumps(payload, separators=(",", ":")).encode())
    msg = f"{h}.{p}".encode("ascii")
    fam, hmac_hash, rsa_hash = ALGORITHMS[alg]
    if fam == "HS":
        sig = hmac.new(prepare_hmac_key(signing_key), msg, hmac_hash).digest()
    else:
        sig = signing_key.sign(msg, padding.PKCS1v15(), rsa_hash())
    return f"{h}.{p}.{b64url_encode(sig)}"


def verify_signature(alg: str, material: bytes, msg: bytes, sig: bytes) -> bool:
    prepared = prepare_key(alg, material)
    fam, hmac_hash, rsa_hash = ALGORITHMS[alg]
    if fam == "HS":
        return hmac.compare_digest(hmac.new(prepared, msg, hmac_hash).digest(), sig)
    try:
        prepared.verify(sig, msg, padding.PKCS1v15(), rsa_hash())
        return True
    except InvalidSignature:
        return False


def _segment_json(seg: str, what: str) -> dict:
    try:
        obj = json.loads(b64url_decode(seg))
    except (ValueError, UnicodeDecodeError) as e:
        raise InvalidTokenError(f"malformed {what}") from e
    if not isinstance(obj, dict):
        raise InvalidTokenError(f"malformed {what}")
    return obj


def decode(
    token: str,
    resolve_key: Callable[[str | None], KeyEntry],
    accepted_algorithms: list[str],
    now: float | None = None,
) -> tuple[dict, dict, KeyEntry]:
    """トークンを検証して (header, claims, 使った鍵) を返す。受け付けないときは InvalidTokenError。

    1. ヘッダーの alg が、受け付けるアルゴリズムの一覧にあるかを見る
    2. ヘッダーの kid で鍵を選ぶ（kid が無ければ既定の鍵）
    3. ヘッダーの alg で選んだアルゴリズムに、鍵の素材をそのまま渡して署名を検証する
    4. 有効期限（exp）を見る
    """
    if not isinstance(token, str) or token.count(".") != 2:
        raise InvalidTokenError("malformed token")
    h_seg, p_seg, s_seg = token.split(".")
    header = _segment_json(h_seg, "header")
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise InvalidTokenError("malformed kid")
    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in accepted_algorithms or alg not in ALGORITHMS:
        raise InvalidTokenError("algorithm not accepted", kid=kid, alg=alg if isinstance(alg, str) else None)
    claims = _segment_json(p_seg, "payload")
    try:
        sig = b64url_decode(s_seg)
    except ValueError as e:
        raise InvalidTokenError("malformed signature", kid=kid, alg=alg) from e

    entry = resolve_key(kid)

    try:
        ok = verify_signature(alg, entry.material, f"{h_seg}.{p_seg}".encode("ascii"), sig)
    except InvalidKeyError as e:
        raise InvalidTokenError("key not usable for this algorithm", kid=entry.kid, alg=alg) from e
    if not ok:
        raise InvalidTokenError("signature mismatch", kid=entry.kid, alg=alg)

    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or isinstance(exp, bool):
        raise InvalidTokenError("missing exp", kid=entry.kid, alg=alg)
    if (now if now is not None else time.time()) >= exp:
        raise InvalidTokenError("token expired", kid=entry.kid, alg=alg)
    return header, claims, entry
