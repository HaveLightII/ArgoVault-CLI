"""Command-line interface. Secrets are requested only at hidden prompts."""

import argparse
import getpass
import hashlib
import os
import sys
import warnings
from pathlib import Path

from . import VaultError
from .crypto import HEADERS, decrypt, detect, encrypt
from .records import FIELDS, generate_password, new_id, read_csv, weak_reason
from .storage import Store, export_backup, read_backup

COMMANDS = {
    "profiles": "列出設定檔",
    "init": "建立設定檔",
    "list": "列出或搜尋紀錄",
    "show": "查看紀錄",
    "add": "新增紀錄",
    "edit": "編輯紀錄",
    "delete": "刪除一或多筆紀錄",
    "generate": "生成密碼",
    "export": "匯出加密備份及 SHA-256",
    "import": "匯入加密備份",
    "import-csv": "從 UTF-8 CSV 新增紀錄",
    "passwd": "變更主碼",
    "convert": "轉換加密格式",
    "delete-profile": "刪除設定檔與本機備份",
}


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(
        prog="argovault",
        description="ArgoVault 離線密碼管理工具。在終端機直接執行可開啟選單。",
        epilog="例如 argovault init 個人、argovault add 個人、argovault list 個人",
    )
    root.add_argument(
        "--vault-dir",
        type=Path,
        default=os.environ.get("ARGOVAULT_DIR") or None,
        help="設定檔目錄，預設和桌面版共用。亦可設定 ARGOVAULT_DIR",
    )
    commands = root.add_subparsers(title="指令", dest="command", metavar="COMMAND")
    for name, help_text in COMMANDS.items():
        cmd = commands.add_parser(name, help=help_text, description=help_text)
        if name not in ("profiles", "generate"):
            cmd.add_argument("profile", help="設定檔名稱")
        if name == "init":
            cmd.add_argument(
                "--format", type=str.upper, choices=HEADERS, help="預設沿用桌面設定或 PWV3"
            )
        elif name == "list":
            cmd.add_argument("query", nargs="?", default="", help="帳號名稱或帳戶類型的部分文字")
        elif name in ("show", "edit"):
            cmd.add_argument("id", nargs="?", help="紀錄 ID，省略可從清單選擇")
            if name == "show":
                cmd.add_argument("--reveal", action="store_true", help="顯示密碼，會留在終端機紀錄")
        elif name == "delete":
            cmd.add_argument("ids", metavar="ID", nargs="*", help="一或多個紀錄 ID")
        elif name == "generate":
            cmd.add_argument("length", type=int, nargs="?", help="12 至 64，預設沿用桌面設定或 20")
        elif name in ("import", "export", "import-csv"):
            cmd.add_argument("file", type=Path, help="檔案路徑")
        elif name == "convert":
            cmd.add_argument("format", type=str.upper, choices=HEADERS)
        if name in ("add", "edit"):
            cmd.add_argument(
                "--generate", type=int, metavar="LENGTH", help="自動生成指定長度的密碼"
            )
    return root


def secret(prompt: str) -> str:
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt + " > ")
        except getpass.GetPassWarning as exc:
            raise VaultError("無法隱藏輸入，請在互動式終端機執行。") from exc


def confirm(message: str):
    if input(f"{message} [y/N] ").strip().lower() != "y":
        raise VaultError("已取消。")


def new_master(settings: dict, current: str | None = None) -> str:
    password = secret("新主碼")
    if not password:
        raise VaultError("主碼不可為空。")
    if password == current:
        raise VaultError("新主碼不可與目前主碼相同。")
    if password != secret("確認新主碼"):
        raise VaultError("兩次輸入的主碼不一致。")
    if settings.get("weak", True) and (reason := weak_reason(password)):
        confirm(f"{reason}，仍要使用嗎？")
    return password


def default_length(settings: dict) -> int:
    length = settings.get("len")
    return length if type(length) is int and 12 <= length <= 64 else 20


def display(value: str) -> str:
    # Imported data may contain terminal controls, including escape sequences.
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


def summary(record: dict):
    print(
        "\t".join(
            display(record.get(key, "")) for key in ("id", "accountType", "accountName", "name")
        )
    )


def list_records(records: list[dict], query: str = "", *, numbered=False):
    print(("編號\t" if numbered else "") + "ID\t帳戶類型\t帳號名稱\t姓名")
    for index, record in enumerate(records, 1):
        if any(
            query.casefold() in record.get(key, "").casefold()
            for key in ("accountType", "accountName")
        ):
            if numbered:
                print(index, end="\t")
            summary(record)


def select(records: list[dict], ids: list[str], *, multiple=False) -> list[dict]:
    if not records:
        raise VaultError("尚無紀錄。")
    by_id = {r["id"]: r for r in records}
    if not ids:
        list_records(records, numbered=True)
        choices = input(
            "輸入編號或 ID" + ("（多筆以空格分隔）" if multiple else "") + " > "
        ).split()
        numbers = {str(i): r["id"] for i, r in enumerate(records, 1)}
        ids = [c if c in by_id else numbers.get(c, c) for c in choices]
    if not ids or (not multiple and len(ids) != 1) or not set(ids) <= by_id.keys():
        raise VaultError("請指定清單中的紀錄 ID。")
    return [by_id[i] for i in dict.fromkeys(ids)]


def show_record(record: dict, reveal: bool):
    for key, label in FIELDS.items():
        print(f"{label}　{display(record.get(key, ''))}")
    print("密碼　" + (display(record.get("password", "")) if reveal else "••••••••"))
    for note in record.get("notes", []):
        print("備註　" + display(note))
    apps = record.get("apps")
    for app in apps if isinstance(apps, list) else []:
        if isinstance(app, dict):
            print("連結 App　" + display(str(app.get("label") or app.get("pkg", ""))))


def edit_record(record: dict, settings: dict, length: int | None, *, adding: bool):
    if not adding:
        print("直接按 Enter 保留原值。一般欄位和備註輸入 - 可清空。")
    for key, label in FIELDS.items():
        hint = "" if adding else f" [{display(record.get(key, ''))}]"
        value = input(f"{label}{hint} > ").strip()
        if adding or value:
            record[key] = "" if not adding and value == "-" else value
        if key == "accountName" and not record.get(key):
            raise VaultError("帳號名稱不可為空。")

    if length is not None:
        record["password"] = generate_password(length)
    else:
        password = secret("密碼（留空自動生成）" if adding else "新密碼（留空保留原值）")
        if password or adding:
            record["password"] = password or generate_password(default_length(settings))
            if password and settings.get("weak", True) and (reason := weak_reason(password)):
                print(f"提醒　{reason}")
    if not adding:
        for note in record.get("notes", []):
            print("原備註　" + display(note))
    first = input("備註（每行一筆，空行結束） > ").strip()
    if adding or first:
        notes = []
        if adding or first != "-":
            while first:
                notes.append(first)
                first = input("下一筆備註 > ").strip()
        record["notes"] = notes


def save(
    store: Store,
    name: str,
    before: bytes | None,
    payload: dict,
    master: str,
    fmt: str,
    *,
    rekey=False,
    deleting=False,
):
    raw = encrypt(payload, master, fmt)
    if decrypt(raw, master) != payload:
        raise VaultError("重新解密驗證失敗，已取消寫入。")
    store.update(
        name,
        before,
        raw,
        rekey=rekey,
        destructive=deleting,
        pin=deletion_pin(store) if deleting else None,
    )


def deletion_pin(store: Store) -> str | None:
    if store.settings().get("pin") is not None:
        return secret("桌面版刪除用 PIN")
    return None


def restore(store: Store, name: str, before: bytes | None, path: Path):
    raw, verified = read_backup(path)
    print(f"{display(path.name)}　{detect(raw)}　{len(raw)} bytes")
    print("SHA-256　" + hashlib.sha256(raw).hexdigest())
    if not verified:
        confirm("找不到對應的 .sha256，仍要驗證主碼並匯入嗎？")
    decrypt(raw, secret("備份主碼"))
    pin = None
    if before is not None:
        confirm(f"將覆蓋「{name}」的所有紀錄，確定繼續嗎？")
        decrypt(before, secret("目前設定檔主碼"))
        pin = deletion_pin(store)
    store.update(name, before, raw, destructive=before is not None, pin=pin)
    print(f"已匯入「{name}」，請使用備份的主碼解鎖。")


def run(args: argparse.Namespace, store: Store):
    cmd = args.command
    if cmd == "profiles":
        print(f"設定檔目錄　{display(str(store.directory))}")
        for name in store.profiles():
            print(display(name))
        return
    if cmd == "generate":
        length = args.length if args.length is not None else default_length(store.settings())
        print(generate_password(length))
        return

    name = args.profile
    before = store.read(name)
    if cmd == "init":
        if before is not None:
            raise VaultError("同名設定檔已存在。")
        settings = store.settings()
        formats = {"FERNET": "PWV1", "PWV2": "PWV2", "PWV3": "PWV3"}
        fmt = args.format or formats.get(str(settings.get("fmt")), "PWV3")
        save(store, name, None, {"records": []}, new_master(settings), fmt)
        print(f"已建立「{name}」({fmt})。請妥善保存主碼。")
        return
    if cmd == "import":
        restore(store, name, before, args.file.expanduser())
        return
    if before is None:
        raise VaultError("找不到設定檔，請用 argovault profiles 檢查目錄與名稱。")

    fmt = detect(before)
    master = secret(f"「{name}」主碼")
    payload = decrypt(before, master)
    records = payload["records"]
    if cmd == "list":
        list_records(records, args.query)
        return
    if cmd == "show":
        show_record(select(records, [args.id] if args.id else [])[0], args.reveal)
        return
    if cmd == "export":
        export_backup(args.file.expanduser(), before)
        print(f"已匯出 {fmt} 備份與 .sha256 檢查碼。")
        return
    if cmd == "delete-profile":
        if input(f"將永久刪除「{name}」與本機備份，請輸入設定檔名稱確認 > ") != name:
            raise VaultError("名稱不符，已取消。")
        store.update(name, before, None, pin=deletion_pin(store))
        print(f"已刪除「{name}」。")
        return

    taken = {r["id"] for r in records}
    if cmd == "add":
        record = {"id": new_id(taken)}
        edit_record(record, store.settings(), args.generate, adding=True)
        records.append(record)
        message = "已新增紀錄 " + record["id"]
    elif cmd == "edit":
        record = select(records, [args.id] if args.id else [])[0]
        edit_record(record, store.settings(), args.generate, adding=False)
        message = "已更新紀錄。"
    elif cmd == "delete":
        selected = select(records, args.ids, multiple=True)
        for record in selected:
            summary(record)
        confirm(f"確定刪除這 {len(selected)} 筆紀錄嗎？")
        deleted = {r["id"] for r in selected}
        payload["records"] = [r for r in records if r["id"] not in deleted]
        message = f"已刪除 {len(selected)} 筆紀錄。"
    elif cmd == "import-csv":
        added = read_csv(args.file.expanduser(), taken)
        records.extend(added)
        message = f"已匯入 {len(added)} 筆。CSV 含明文密碼，請妥善處理來源檔。"
    elif cmd == "passwd":
        master = new_master(store.settings(), master)
        message = "已變更主碼。請更新外部備份，並在桌面版重新設定生物辨識。"
    elif cmd == "convert":
        if fmt == args.format:
            print(f"已是 {fmt}，未變更。")
            return
        fmt = args.format
        message = f"已轉換為 {fmt}。"
    else:
        raise VaultError("未知指令。")
    save(store, name, before, payload, master, fmt, rekey=cmd == "passwd", deleting=cmd == "delete")
    print(message)


def menu(root: argparse.ArgumentParser, store: Store):
    profile = ""
    while True:
        print(f"\nArgoVault　{display(profile) or '尚未選擇設定檔'}")
        for index, label in enumerate(COMMANDS.values(), 1):
            print(f"{index:2}. {label}")
        choice = input("選擇功能（s 切換設定檔，0 離開） > ").strip()
        if choice == "0":
            return
        if choice == "s":
            print("可用設定檔　" + "、".join(map(display, store.profiles())))
            profile = input("設定檔名稱 > ").strip()
            continue
        if choice not in map(str, range(1, len(COMMANDS) + 1)):
            continue
        cmd = list(COMMANDS)[int(choice) - 1]
        tokens = [cmd]
        if cmd == "show" and input("顯示密碼並留在終端機紀錄？ [y/N] ").lower() == "y":
            tokens.append("--reveal")
        if cmd != "profiles":
            tokens.append("--")
        if cmd not in ("profiles", "generate"):
            if not profile or cmd in ("init", "import"):
                print("可用設定檔　" + "、".join(map(display, store.profiles())))
                profile = input("設定檔名稱 > ").strip()
            tokens.append(profile)
        if cmd in ("export", "import", "import-csv"):
            tokens.append(input("檔案路徑 > ").strip())
        elif cmd == "convert":
            tokens.append(input("新格式（PWV1、PWV2、PWV3） > ").strip())
        elif cmd == "list":
            tokens.append(input("關鍵字（留空列出全部） > ").strip())
        elif cmd == "generate" and (length := input("密碼長度（留空用預設值） > ").strip()):
            tokens.append(length)
        try:
            run(root.parse_args(tokens), store)
            if cmd == "delete-profile":
                profile = ""
        except SystemExit:
            continue  # argparse already displayed the error.
        except (VaultError, OSError) as exc:
            print(display(str(exc)), file=sys.stderr)


def main(argv=None) -> int:
    root = parser()
    args = root.parse_args(argv)
    try:
        store = Store(args.vault_dir)
        if args.command:
            run(args, store)
        elif sys.stdin.isatty():
            menu(root, store)
        else:
            root.print_help()
    except (KeyboardInterrupt, EOFError):
        print("\n已取消。", file=sys.stderr)
        return 130
    except (VaultError, OSError) as exc:
        print(display(str(exc)), file=sys.stderr)
        return 1
    return 0
