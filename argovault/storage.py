"""Desktop-compatible profile paths, conflict detection and encrypted backups."""

import hashlib
import hmac
import json
import os
import re
import sys
import tempfile
from contextlib import contextmanager, suppress
from pathlib import Path

from . import VaultError
from .crypto import detect

APP_ID = "com.havelight.pypasswords"


def app_dir(*, local=False) -> Path:
    home = Path.home()
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
    elif sys.platform == "win32":
        base = Path(os.environ["LOCALAPPDATA" if local else "APPDATA"])
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or home / ".local" / "share")
    return base / APP_ID


def _read(path: Path) -> bytes | None:
    try:
        if path.is_symlink():
            raise VaultError("設定檔不可為符號連結。")
        return path.read_bytes()
    except FileNotFoundError:
        return None


@contextmanager
def _locked(path: Path):
    """Use the same non-blocking exclusive lock as instance.rs on desktop."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise VaultError("鎖定檔不可為符號連結。")
    with path.open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise VaultError("無法取得寫入鎖，請先關閉 ArgoVault 桌面版或其他寫入程序。") from exc
        yield


def _sync_dir(directory: Path):
    if os.name == "posix":
        with suppress(OSError):
            fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def _write(path: Path, raw: bytes, *, replace: bool):
    """Flush and check a private temporary file before publishing it."""
    fd, filename = tempfile.mkstemp(dir=path.parent)
    tmp = Path(filename)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if tmp.read_bytes() != raw:
            raise VaultError("寫入驗證失敗。")
        if replace:
            tmp.replace(path)
        else:
            # link is atomic and never clobbers a file created in the meantime.
            os.link(tmp, path)
        _sync_dir(path.parent)
    finally:
        tmp.unlink(missing_ok=True)


class Store:
    def __init__(self, directory: Path | None = None):
        desktop = (app_dir() / "vault").resolve()
        self.directory = directory.expanduser().resolve() if directory else desktop
        self.shared = self.directory == desktop or (
            self.directory.is_dir() and desktop.is_dir() and self.directory.samefile(desktop)
        )
        self.lock = (
            app_dir(local=True) / "browser" / "instance.lock"
            if self.shared
            else self.directory / ".argovault.lock"
        )

    def settings(self) -> dict:
        if not self.shared:
            return {}
        raw = _read(self.directory.parent / "settings.json")
        if raw is None:
            return {}
        try:
            settings = json.loads(raw)
        except (ValueError, RecursionError) as exc:
            raise VaultError("無法讀取 ArgoVault 的 settings.json。") from exc
        if not isinstance(settings, dict):
            raise VaultError("ArgoVault 的 settings.json 格式無效。")
        return settings

    def profiles(self) -> list[str]:
        return sorted(
            p.stem for p in self.directory.glob("*.bin") if p.is_file() and not p.is_symlink()
        )

    def path(self, name: str) -> Path:
        if not re.fullmatch(r"[a-zA-Z0-9_\-\u4e00-\u9fff]+", name):
            raise VaultError("設定檔名稱只允許英數字、底線、連字號與中文。")
        if os.name == "nt" and re.fullmatch(r"CON|PRN|AUX|NUL|(?:COM|LPT)\d", name, re.IGNORECASE):
            raise VaultError("此名稱為 Windows 保留名稱。")
        return self.directory / (name + ".bin")

    def read(self, name: str) -> bytes | None:
        return _read(self.path(name))

    def update(
        self,
        name: str,
        expected: bytes | None,
        raw: bytes | None,
        *,
        rekey=False,
        pin: str | None = None,
        destructive=False,
    ):
        main = self.path(name)
        bak = main.with_suffix(".bin.bak")
        damaged = main.with_suffix(".bin.damaged")
        if raw is not None:
            detect(raw)
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _locked(self.lock):
            if self.read(name) != expected:
                raise VaultError("設定檔已變更，本次操作已取消。請重新讀取。")
            if raw is None or destructive:
                check_pin(self.settings().get("pin"), pin)
            if raw is None:
                if expected is None:
                    raise VaultError("設定檔不存在。")
                damaged.unlink(missing_ok=True)
                bak.unlink(missing_ok=True)
                main.unlink()
                _sync_dir(self.directory)
                return
            if expected is not None:
                # Do not keep a second file accessible with a revoked password.
                _write(bak, raw if rekey else expected, replace=True)
            _write(main, raw, replace=expected is not None)


def check_pin(config, pin: str | None):
    if config is None:
        return
    try:
        salt = bytes.fromhex(config["s"])
        digest = bytes.fromhex(config["h"])
        iterations = config["i"]
        if (
            len(salt) != 16
            or len(digest) != 32
            or type(iterations) is not int
            or not 1 <= iterations <= 1_000_000
        ):
            raise ValueError
    except (KeyError, TypeError, ValueError) as exc:
        raise VaultError("桌面版的刪除用 PIN 設定無效。") from exc
    if not pin or not hmac.compare_digest(
        hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, iterations, 32), digest
    ):
        raise VaultError("刪除用 PIN 不正確，已取消。")


def checksum_path(path: Path) -> Path:
    if not path.name:
        raise VaultError("請指定包含檔名的備份路徑。")
    return path.with_name(path.name + ".sha256")


def export_backup(path: Path, raw: bytes):
    checksum = checksum_path(path)
    if path.exists() or checksum.exists():
        raise VaultError("備份或檢查碼檔案已存在，請改用其他檔名。")
    _write(path, raw, replace=False)
    _write(checksum, hashlib.sha256(raw).hexdigest().encode(), replace=False)


def read_backup(path: Path) -> tuple[bytes, bool]:
    raw = path.read_bytes()
    checksum = _read(checksum_path(path))
    if checksum is not None:
        expected = hashlib.sha256(raw).hexdigest().encode()
        if not hmac.compare_digest(checksum.strip().lower(), expected):
            raise VaultError("SHA-256 檢查碼不符，已取消匯入。")
    detect(raw)
    return raw, checksum is not None
