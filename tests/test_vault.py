import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from argovault import VaultError
from argovault.cli import display
from argovault.crypto import HEADERS, decrypt, detect, encrypt, normalize
from argovault.records import GROUPS, generate_password, new_id
from argovault.storage import Store


class VaultTests(unittest.TestCase):
    def test_bad_headers_and_authenticated_data(self):
        for raw in (b"", b"PWV2", b"PWV3\x01", b"PWV3\x02" + bytes(100), bytes(100)):
            with self.assertRaises(VaultError):
                detect(raw)
        for fmt in HEADERS:
            with self.subTest(fmt=fmt):
                raw = encrypt({"records": []}, "master", fmt)
                with self.assertRaises(VaultError):
                    decrypt(raw, "wrong")
                mid = len(raw) // 2
                with self.assertRaises(VaultError):
                    decrypt(raw[:mid] + bytes([raw[mid] ^ 1]) + raw[mid + 1 :], "master")

    def test_legacy_record_ids_and_invalid_payloads(self):
        saved = encrypt({"甲": "p1", "乙": "p2"}, "master", "PWV1")
        records = decrypt(saved, "master")["records"]
        self.assertEqual(
            [(r["id"], r["accountName"], r["password"]) for r in records],
            [("i0", "甲", "p1"), ("i1", "乙", "p2")],
        )
        invalid = [
            [],
            {"unknown": 1},
            {"records": [False]},
            {"records": [{"notes": "abc"}]},
            {"records": [{"id": "same"}, {"id": "same"}]},
        ]
        for payload in invalid:
            with self.assertRaises(VaultError):
                normalize(payload)

    def test_generation_and_id_collisions(self):
        for length in (12, 20, 64):
            pw = generate_password(length)
            self.assertEqual(len(pw), length)
            self.assertTrue(all(set(pw) & set(group) for group in GROUPS))
        for length in (11, 65):
            with self.assertRaises(VaultError):
                generate_password(length)
        taken = {"a"}
        with patch("secrets.token_hex", side_effect=["a", "b"]):
            self.assertEqual(new_id(taken), "b")
        self.assertEqual(taken, {"a", "b"})
        self.assertEqual(display("甲\n\x1b[2J"), r"甲\n\x1b[2J")

    def test_invalid_names_and_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            for unsafe in ("", "..", "a/b", "../t", r"other\file", "a.bin", "a b", "t\n"):
                with self.assertRaises(VaultError):
                    store.path(unsafe)
            if os.name == "posix":
                store.path("alias").symlink_to(store.path("target"))
                with self.assertRaises(VaultError):
                    store.read("alias")

    def test_io_failure_preserves_main_and_removes_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(Path(tmp))
            old = encrypt({"records": []}, "old")
            new = encrypt({"records": []}, "new")
            store.update("a", None, old)
            with (
                patch("os.fsync", side_effect=OSError("simulated disk failure")),
                self.assertRaises(OSError),
            ):
                store.update("a", old, new)
            self.assertEqual(store.read("a"), old)
            self.assertEqual(set(store.directory.iterdir()), {store.path("a"), store.lock})
