"""Seeded fuzz and random-sequence tests. Fixed seeds, so every run is the same.

- A changed vault.json header is never accepted (locked fields are signed).
- Single bit flips in the locked fields are never accepted.
- Random add, recover and open sequences always give back the right bytes.
"""
import json
import random
import shutil
import tempfile
import unittest
from pathlib import Path

import vault

FAST = {"memory_mib": 8, "passes": 1, "lanes": 1}


class FuzzTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_random_header_mutations_never_accepted(self):
        vault.init(self.dir, "real pw one", "decoy pw one", FAST)
        original = (self.dir / "vault.json").read_text()
        orig_header = json.loads(original)
        rng = random.Random(2)
        for _ in range(300):
            chars = list(original)
            for _ in range(rng.randint(1, 3)):
                i = rng.randrange(len(chars))
                op = rng.random()
                if op < 0.5:
                    chars[i] = rng.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
                elif op < 0.75:
                    del chars[i]
                else:
                    chars.insert(i, rng.choice('{}[]",:0x'))
            try:
                header = vault.parse_json("".join(chars).encode())
                if header == orig_header:
                    continue
                vault.check_keys(header)
            except ValueError:
                continue
            self.fail("a changed vault.json header was accepted")

    def test_single_bit_flips_in_locked_fields_never_accepted(self):
        vault.init(self.dir, "real pw two", "decoy pw two", FAST)
        rng = random.Random(9)
        for _ in range(200):
            header = vault.load_header(self.dir)
            n = rng.choice(vault.SLOTS)
            field = rng.choice(["locked_keys", "recovery_locked_keys"])
            blob = bytearray(vault.unb64(header["slots"][n][field]))
            blob[rng.randrange(len(blob))] ^= 1 << rng.randrange(8)
            header["slots"][n][field] = vault.b64(bytes(blob))
            with self.assertRaises(ValueError):
                vault.check_keys(header)

    def test_random_add_recover_open_sequences(self):
        rng = random.Random(7)
        for trial in range(8):
            folder = Path(tempfile.mkdtemp())
            try:
                password, decoy = f"real {trial}", f"decoy {trial}"
                _, shares = vault.init(folder, password, decoy, FAST)
                files = {}
                for step in range(12):
                    op = rng.choice(["add", "recover", "open", "open_decoy"])
                    if op == "add":
                        name = f"f{rng.randint(0, 4)}.txt"
                        data, dummy = f"real-{step}".encode(), f"dummy-{step}".encode()
                        vault.add(folder, data, name, password, dummy)
                        files[name] = (data, dummy)
                    elif op == "recover":
                        password = f"new {trial} {step}"
                        vault.recover(folder, rng.sample(shares, 2), password, decoy)
                        vault.check_keys(vault.load_header(folder))
                    elif files:
                        name = rng.choice(list(files))
                        if op == "open":
                            self.assertEqual(vault.open_file(folder, name, password), files[name][0])
                        else:
                            self.assertEqual(vault.open_file(folder, name, decoy), files[name][1])
            finally:
                shutil.rmtree(folder)


if __name__ == "__main__":
    unittest.main()
