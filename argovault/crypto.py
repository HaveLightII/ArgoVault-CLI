"""Wire formats shared with ArgoVault's hdr, derive, unseal and seal."""

import base64
import hashlib
import json
import secrets

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from . import VaultError

# PWV1 has no magic. Its 16-byte salt is followed by a base64url Fernet token.
HEADERS = {"PWV3": b"PWV3\x01", "PWV2": b"PWV2", "PWV1": b""}


def detect(raw: bytes) -> str:
    if raw.startswith(b"PWV3"):
        if raw[4:5] != b"\x01":
            raise VaultError("不支援的 PWV3 KDF 版本。")
        fmt = "PWV3"
    elif raw.startswith(b"PWV2"):
        fmt = "PWV2"
    elif len(raw) >= 89 and raw[16:21] == b"gAAAA":
        return "PWV1"
    else:
        raise VaultError("無法辨識資料庫格式。")
    if len(raw) < len(HEADERS[fmt]) + 16 + 12 + 16:
        raise VaultError("資料庫檔案不完整。")
    return fmt


def _derive(fmt: str, password: str, salt: bytes) -> bytes:
    pw = password.encode("utf-8")
    if fmt == "PWV3":
        try:
            return Argon2id(salt=salt, length=32, iterations=2, lanes=1, memory_cost=19456).derive(
                pw
            )
        except UnsupportedAlgorithm as exc:
            raise VaultError("目前的 cryptography 未支援 Argon2id，請安裝支援的版本。") from exc
    return hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000, 32)


def encrypt(payload: dict, password: str, fmt: str = "PWV3") -> bytes:
    if not password or fmt not in HEADERS:
        raise VaultError("主碼不可為空，且須指定支援的格式。")
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    salt = secrets.token_bytes(16)
    # Do not accidentally give a legacy file a newer format's magic.
    while fmt == "PWV1" and salt.startswith((b"PWV2", b"PWV3")):
        salt = secrets.token_bytes(16)
    key = _derive(fmt, password, salt)
    if fmt == "PWV1":
        return salt + Fernet(base64.urlsafe_b64encode(key)).encrypt(data)
    nonce = secrets.token_bytes(12)
    return HEADERS[fmt] + salt + nonce + AESGCM(key).encrypt(nonce, data, None)


def decrypt(raw: bytes, password: str) -> dict:
    fmt = detect(raw)
    offset = len(HEADERS[fmt])
    salt, body = raw[offset : offset + 16], raw[offset + 16 :]
    key = _derive(fmt, password, salt)
    try:
        if fmt == "PWV1":
            token = body.strip()
            # The app's atob also accepts unpadded tokens.
            data = Fernet(base64.urlsafe_b64encode(key)).decrypt(token + b"=" * (-len(token) % 4))
        else:
            data = AESGCM(key).decrypt(body[:12], body[12:], None)
    except (InvalidToken, InvalidTag) as exc:
        raise VaultError("主碼錯誤，或資料庫已損毀。") from exc
    try:
        payload = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise VaultError("解密後的 JSON 無效。") from exc
    return normalize(payload)


def normalize(payload: object) -> dict:
    """Keep opaque record fields (especially Android apps) and legacy IDs intact."""
    if not isinstance(payload, dict):
        raise VaultError("資料庫內容無效。")
    if not isinstance(payload.get("records"), list):
        if not all(isinstance(pw, str) for pw in payload.values()):
            raise VaultError("無法辨識舊版資料庫內容。")
        payload = {
            "records": [
                {
                    "accountType": "",
                    "accountName": name,
                    "password": pw,
                    "linkedAccount": "",
                    "name": "",
                    "notes": [],
                }
                for name, pw in payload.items()
            ]
        }
    seen = set()
    for index, record in enumerate(payload["records"]):
        if not isinstance(record, dict):
            raise VaultError("紀錄格式無效。")
        if not record.get("id"):
            record["id"] = f"i{index}"
        fields = ("id", "accountType", "accountName", "password", "linkedAccount", "name", "url")
        notes = record.get("notes", [])
        if (
            any(not isinstance(record.get(k, ""), str) for k in fields)
            or not isinstance(notes, list)
            or any(not isinstance(n, str) for n in notes)
        ):
            raise VaultError("紀錄欄位格式無效。")
        if record["id"] in seen:
            raise VaultError("資料庫有重複的紀錄 ID，已停止操作。")
        seen.add(record["id"])
    return payload
