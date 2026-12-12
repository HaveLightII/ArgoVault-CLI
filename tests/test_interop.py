"""Exercise the actual sibling application's Web Crypto code, with synthetic data only."""

import base64
import json
import shutil
import subprocess
import unittest
from pathlib import Path

from argovault.crypto import HEADERS, decrypt, detect, encrypt

HTML = Path(__file__).resolve().parents[2] / "ArgoVault" / "src" / "index.html"

# Use the same code boundaries as ArgoVault/tests/crypto.test.cjs.
ROUND_TRIP = """
const fs = require('node:fs');
const crypto = require('node:crypto').webcrypto;
const html = fs.readFileSync(process.argv[1], 'utf8');
const section = name => html.split('/*'+name+'*/')[1].split('/*'+name+'END*/')[0];
const app = new Function('crypto', section('A2') + section('CORE')
    + '\\nreturn {openVault,derive,seal};')(crypto);
const {raw, master, fmt, records} = JSON.parse(fs.readFileSync(0, 'utf8'));
(async () => {
    const pw = new TextEncoder().encode(master);
    const vault = await app.openVault(new Uint8Array(Buffer.from(raw, 'base64')), pw);
    const assert = require('node:assert/strict');
    assert.equal(vault.fmt, fmt);
    assert.deepEqual(vault.recs, records);
    vault.recs[0].notes.push('由 App 加入');
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const keys = await app.derive(fmt, pw, salt);
    const saved = await app.seal(fmt, salt, keys, vault.recs);
    process.stdout.write(Buffer.from(saved));
})().catch(e => {console.error(e); process.exitCode = 1});
"""


@unittest.skipUnless(HTML.is_file() and shutil.which("node"), "需 ../ArgoVault 與 Node.js")
class InteropTests(unittest.TestCase):
    def test_cli_to_app_and_back(self):
        for fmt in HEADERS:
            with self.subTest(fmt=fmt):
                master = " 主碼🔐e\u0301 "
                records = [
                    {
                        "id": "00112233aabbccdd",
                        "accountType": "測試",
                        "accountName": "alice",
                        "password": " 🔑abc ",
                        "name": "林",
                        "linkedAccount": "alice@example.org",
                        "url": "https://example.org/login",
                        "notes": ["一", "二\n三"],
                        "apps": [{"pkg": "org.example", "cert": "ab" * 32, "label": "例子"}],
                        "extra": {"keep": True},
                    }
                ]
                raw = encrypt({"records": records}, master, fmt)
                request = {
                    "raw": base64.b64encode(raw).decode(),
                    "master": master,
                    "fmt": "FERNET" if fmt == "PWV1" else fmt,
                    "records": records,
                }
                result = subprocess.run(
                    ["node", "-e", ROUND_TRIP, str(HTML)],
                    input=json.dumps(request).encode(),
                    stdout=subprocess.PIPE,
                    check=True,
                    timeout=60,
                )
                records[0]["notes"].append("由 App 加入")
                self.assertEqual(detect(result.stdout), fmt)
                self.assertEqual(decrypt(result.stdout, master), {"records": records})
