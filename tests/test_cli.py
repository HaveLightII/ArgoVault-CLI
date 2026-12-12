import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from argovault import VaultError
from argovault.cli import main
from argovault.crypto import decrypt, detect, encrypt
from argovault.storage import Store, _locked

MASTER = "🔐 測試主碼-Hello9"
PASSWORD = "  secret-value  "


class CommandTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.desktop = self.home / "desktop"
        mock_dir = patch("argovault.storage.app_dir", return_value=self.desktop)
        mock_dir.start()
        self.addCleanup(mock_dir.stop)
        env = patch.dict(os.environ, {"ARGOVAULT_DIR": ""})
        env.start()
        self.addCleanup(env.stop)
        self.store = Store()
        self.path = self.store.path("個人")
        self.bak = self.path.with_suffix(".bin.bak")
        self.cli("init", "個人", secrets=[MASTER, MASTER])

    def cli(self, *args, secrets=(MASTER,), answers=(), status=0):
        output, errors = io.StringIO(), io.StringIO()
        with (
            patch("getpass.getpass", side_effect=secrets),
            patch("builtins.input", side_effect=answers),
            redirect_stderr(errors),
            redirect_stdout(output),
        ):
            code = main(list(args))
        self.assertEqual(code, status, output.getvalue() + errors.getvalue())
        self.assertNotIn(MASTER, output.getvalue() + errors.getvalue())
        return output.getvalue() + errors.getvalue()

    def records(self):
        return decrypt(self.path.read_bytes(), MASTER)["records"]

    def add(self):
        self.cli(
            "add",
            "個人",
            secrets=[MASTER, PASSWORD],
            answers=["網站", "Alice", "example.org", "a@example.org", "林", "一", "二", ""],
        )
        return self.records()[-1]["id"]

    def test_record_lifecycle(self):
        self.assertEqual(detect(self.path.read_bytes()), "PWV3")
        self.assertIn("個人", self.cli("profiles", secrets=[]))
        rid = self.add()
        self.assertRegex(rid, "^[0-9a-f]{16}$")
        self.assertEqual(self.records()[0]["notes"], ["一", "二"])
        self.assertNotIn(PASSWORD.encode(), self.path.read_bytes())
        self.assertEqual(decrypt(self.bak.read_bytes(), MASTER), {"records": []})
        for query in ("ALic", "站"):
            output = self.cli("list", "個人", query)
            self.assertIn(rid, output)
            self.assertNotIn(PASSWORD, output)
        self.assertNotIn(rid, self.cli("list", "個人", "nobody"))
        self.assertNotIn(PASSWORD, self.cli("show", "個人", rid))
        self.assertIn(PASSWORD, self.cli("show", "個人", "--reveal", answers=[rid]))
        self.cli("edit", "個人", rid, secrets=[MASTER, ""], answers=["", "Bob", "", "-", "", ""])
        self.assertEqual(
            self.records()[0],
            {
                "id": rid,
                "accountType": "網站",
                "accountName": "Bob",
                "name": "林",
                "url": "example.org",
                "linkedAccount": "",
                "notes": ["一", "二"],
                "password": PASSWORD,
            },
        )
        other = self.add()
        old = self.path.read_bytes()
        self.cli("delete", "個人", rid, other, answers=["n"], status=1)
        self.cli("delete", "個人", rid, "invalid", status=1)
        self.assertEqual(self.path.read_bytes(), old)
        self.cli("delete", "個人", rid, other, answers=["y"])
        self.assertEqual(self.records(), [])

    def test_import_export_and_tampering(self):
        self.add()
        backup = self.home / "export.bin"
        checksum = self.home / "export.bin.sha256"
        raw = self.path.read_bytes()
        self.cli("export", "個人", str(backup))
        self.assertEqual(backup.read_bytes(), raw)
        self.assertEqual(checksum.read_text(), hashlib.sha256(raw).hexdigest())
        self.cli("export", "個人", str(backup), status=1)
        self.cli("import", "其他", str(backup))
        self.assertEqual(self.store.read("其他"), raw)
        self.cli("import", "個人", str(backup), answers=["n"], status=1)
        backup.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
        self.cli("import", "個人", str(backup), secrets=[], status=1)
        checksum.unlink()
        self.cli("import", "個人", str(backup), answers=["y"], status=1)
        self.assertEqual(self.path.read_bytes(), raw)
        backup.write_bytes(raw)
        self.cli("import", "復原", str(backup), answers=["y"])
        self.assertEqual(self.store.read("復原"), raw)

    def test_csv_and_generated_password(self):
        csv = self.home / "records.csv"
        csv.write_text(
            '帳號名稱,密碼,網址,備註1,備註2\n"A,B","  abc  ",x.org,a;b,c；d\n', encoding="utf-8-sig"
        )
        self.cli("import-csv", "個人", str(csv))
        record = self.records()[0]
        self.assertEqual(record["accountName"], "A,B")
        self.assertEqual(record["password"], "  abc  ")
        self.assertEqual(record["url"], "x.org")
        self.assertEqual(record["notes"], ["a", "b", "c", "d"])
        csv.write_text("帳號名稱,密碼\nBob,123\n,456\n", encoding="utf-8")
        self.cli("import-csv", "個人", str(csv), status=1)
        self.assertEqual(self.records(), [record])
        self.cli("edit", "個人", record["id"], "--generate", "23", answers=[""] * 6)
        self.assertEqual(len(self.records()[0]["password"]), 23)

    def test_edit_convert_rekey_preserve_android_and_extra_data(self):
        data = {
            "version": 42,
            "records": [
                {
                    "id": "a1",
                    "accountName": "Alice",
                    "password": PASSWORD,
                    "apps": [{"pkg": "org.example", "cert": "abc", "label": "例子"}],
                    "extra": [1, 2],
                },
            ],
        }
        self.path.write_bytes(encrypt(data, MASTER, "PWV1"))
        self.cli("edit", "個人", "a1", secrets=[MASTER, ""], answers=["", "Alice2", "", "", "", ""])
        data["records"][0]["accountName"] = "Alice2"
        self.assertEqual(detect(self.path.read_bytes()), "PWV1")
        for fmt in ("PWV2", "PWV3"):
            self.cli("convert", "個人", fmt)
            self.assertEqual(detect(self.path.read_bytes()), fmt)
            self.assertEqual(decrypt(self.path.read_bytes(), MASTER), data)
        new = "New主碼-密碼🗝️!"
        self.cli("passwd", "個人", secrets=[MASTER, new, new])
        for path in (self.path, self.bak):
            self.assertEqual(decrypt(path.read_bytes(), new), data)
            with self.assertRaises(VaultError):
                decrypt(path.read_bytes(), MASTER)

    def test_wrong_master_stale_write_and_busy_lock(self):
        before = self.path.read_bytes()
        self.cli("init", "個人", secrets=[], status=1)
        self.cli("add", "個人", secrets=["wrong"], status=1)
        self.cli("passwd", "個人", secrets=[MASTER, "a", "b"], status=1)
        with _locked(self.store.lock):
            self.cli("add", "個人", "--generate", "20", answers=["", "x", "", "", "", ""], status=1)
        self.assertEqual(self.path.read_bytes(), before)
        self.assertFalse(self.bak.exists())
        self.add()
        latest = self.path.read_bytes()
        with self.assertRaises(VaultError):
            self.store.update("個人", before, before)
        with self.assertRaises(VaultError):
            self.store.update("個人", before, None)
        self.assertEqual(self.path.read_bytes(), latest)
        self.assertEqual(self.bak.read_bytes(), before)

    def test_pin_and_profile_deletion(self):
        settings = self.desktop / "settings.json"
        salt = bytes(range(16))
        digest = hashlib.pbkdf2_hmac("sha256", b"1234", salt, 100000).hex()
        settings.write_text(
            json.dumps({"pin": {"s": salt.hex(), "h": digest, "i": 100000}, "len": 31})
        )
        self.assertEqual(len(self.cli("generate", secrets=[]).strip()), 31)
        rid = self.add()
        before = self.path.read_bytes()
        self.cli("delete", "個人", rid, answers=["y"], secrets=[MASTER, "0000"], status=1)
        self.cli("delete-profile", "個人", answers=["其他"], status=1)
        self.assertEqual(self.path.read_bytes(), before)
        self.cli("delete", "個人", rid, answers=["y"], secrets=[MASTER, "1234"])
        self.cli("delete-profile", "個人", answers=["個人"], secrets=[MASTER, "1234"])
        self.assertFalse(self.path.exists())
        self.assertFalse(self.bak.exists())
        self.assertTrue(settings.is_file())

    def test_menu_and_custom_directory(self):
        with patch("sys.stdin.isatty", return_value=True):
            output = self.cli(answers=["1", "s", "個人", "3", "", "0"])
        self.assertIn("帳戶類型", output)
        self.cli("--vault-dir", str(self.home / "old"), "init", "個人", secrets=[MASTER, MASTER])
        self.assertNotEqual(self.path.read_bytes(), (self.home / "old" / "個人.bin").read_bytes())
        if os.name == "posix":
            self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
