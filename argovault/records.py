"""Record fields, generation and CSV import shared by the CLI commands."""

import csv
import re
import secrets
import string
from pathlib import Path

from . import VaultError

FIELDS = {
    "accountType": "帳戶類型",
    "accountName": "帳號名稱",
    "url": "網址",
    "linkedAccount": "連結帳戶",
    "name": "姓名",
}
SYMBOLS = "!@#$%^&*()-_=+[]{}"
GROUPS = (string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS)
COMMON = {
    "password",
    "123456",
    "12345678",
    "qwerty",
    "111111",
    "123456789",
    "abc123",
    "password1",
    "iloveyou",
    "admin",
    "letmein",
    "welcome",
    "monkey",
    "dragon",
    "master",
    "000000",
    "1234567",
    "sunshine",
    "princess",
    "football",
}


def generate_password(length: int) -> str:
    if not 12 <= length <= 64:
        raise VaultError("密碼長度須為 12 至 64。")
    alphabet = "".join(GROUPS)
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in GROUPS):
            return password


def weak_reason(password: str) -> str | None:
    if password.lower() in COMMON:
        return "這是常見的弱密碼"
    if len(password) < 8:
        return "密碼長度低於 8 字元"
    if password.isdecimal() or re.fullmatch("[a-z]+", password):
        return "密碼只有數字或小寫字母"
    if len(set(password)) <= 3:
        return "密碼字元重複性過高"
    return None


def new_id(taken: set[str]) -> str:
    while True:
        candidate = secrets.token_hex(8)
        if candidate not in taken:
            taken.add(candidate)
            return candidate


def read_csv(path: Path, taken: set[str]) -> list[dict]:
    result = []
    with path.open(encoding="utf-8-sig", newline="") as file:
        reader = csv.reader(file, strict=True)
        try:
            rows = (row for row in reader if any(cell.strip() for cell in row))
            header = [cell.strip() for cell in next(rows, [])]
            if "帳號名稱" not in header:
                raise VaultError("CSV 缺少「帳號名稱」欄。")
            for row in rows:
                if len(row) > len(header):
                    raise VaultError(f"CSV 第 {reader.line_num} 行的欄位數超過表頭。")
                row.extend([""] * (len(header) - len(row)))
                cells = dict(zip(header, row))
                record = {key: cells.get(label, "").strip() for key, label in FIELDS.items()}
                if not record["accountName"]:
                    raise VaultError(f"CSV 第 {reader.line_num} 行缺少帳號名稱。")
                record["password"] = cells.get("密碼", "")
                record["notes"] = [
                    note.strip()
                    for label, cell in zip(header, row)
                    if "備註" in label
                    for note in re.split("[;；]", cell)
                    if note.strip()
                ]
                record["id"] = new_id(taken)
                result.append(record)
        except (csv.Error, UnicodeDecodeError) as exc:
            raise VaultError("CSV 格式錯誤，請確認檔案為 UTF-8。") from exc
    if not result:
        raise VaultError("CSV 沒有可匯入的紀錄。")
    return result
