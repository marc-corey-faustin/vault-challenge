import json
import shutil
import tempfile
import unittest
from pathlib import Path

from shamir_mnemonic import MnemonicError

import vault

FAST = {"memory_mib": 8, "passes": 1, "lanes": 1}  # light setting so the tests run fast
PASSWORD = "correct horse battery staple"
DECOY = "decoy password"


class VaultTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.real, self.shares, self.seed = vault.init(self.dir, PASSWORD, DECOY, FAST)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def add(self, data, name, decoy=None):
        vault.add(self.dir, data, name, self.real, self.seed, decoy)

    def locked(self, slot, name):
        return self.dir / "files" / str(slot) / f"{name}.locked"

    def test_round_trip(self):
        self.add(b"api_key=abc123", "broker.txt")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=abc123")
        self.assertEqual(vault.list_files(self.dir), ["broker.txt"])

    def test_decoy_password_opens_decoy_file(self):
        self.add(b"api_key=REAL", "broker.txt", decoy=b"api_key=fake_but_longer")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=REAL")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", DECOY), b"api_key=fake_but_longer")

    def test_default_decoy_is_random_same_length(self):
        self.add(b"secret P&L", "pnl.csv")
        decoy = vault.open_file(self.dir, "pnl.csv", DECOY)
        self.assertEqual(len(decoy), len(b"secret P&L"))
        self.assertNotEqual(decoy, b"secret P&L")

    def test_same_password_twice_refused(self):
        with self.assertRaises(ValueError):
            vault.init(self.dir / "other", "same", "same", FAST)

    def test_wrong_password_fails(self):
        self.add(b"secret", "a.txt")
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "a.txt", "wrong password")

    def test_changed_file_fails(self):
        self.add(b"secret", "a.txt")
        path = self.locked(self.real, "a.txt")
        data = bytearray(path.read_bytes())
        data[-1] ^= 1
        path.write_bytes(bytes(data))
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "a.txt", PASSWORD)

    def test_swapped_files_fail(self):
        self.add(b"real P&L", "pnl.csv")
        self.add(b"old P&L", "old.csv")
        self.locked(self.real, "pnl.csv").write_bytes(self.locked(self.real, "old.csv").read_bytes())
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "pnl.csv", PASSWORD)

    def forge(self, name, data):
        """An attacker with only vault.json locks their own file to the vault's public key."""
        header = vault.load_header(self.dir)
        locked = vault.SUITE.encrypt(vault.pad(data, len(data)), vault.public_key(header, self.real),
                                     info=vault.file_label(name))
        return locked

    def test_forged_file_without_signature_refused(self):
        self.add(b"api_key=REAL", "broker.txt")
        forged = self.forge("broker.txt", b"api_key=ATTACKER")
        self.locked(self.real, "broker.txt").write_bytes(bytes(vault.SIG_LEN) + forged)
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "broker.txt", PASSWORD)

    def test_forged_file_with_reused_signature_refused(self):
        self.add(b"api_key=REAL", "broker.txt")
        old = self.locked(self.real, "broker.txt").read_bytes()
        forged = self.forge("broker.txt", b"api_key=ATTACKER")
        self.locked(self.real, "broker.txt").write_bytes(old[:vault.SIG_LEN] + forged)
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "broker.txt", PASSWORD)

    def test_other_vaults_signing_key_refused(self):
        other = Path(tempfile.mkdtemp())
        try:
            _, _, other_seed = vault.init(other, "o", "od", FAST)
            with self.assertRaises(ValueError):
                vault.add(self.dir, b"x", "a.txt", self.real, other_seed)
        finally:
            shutil.rmtree(other)

    def test_swapped_signing_public_key_fails(self):
        # Swapping in an attacker's signing public key breaks the vault's unlock.
        other = Path(tempfile.mkdtemp())
        try:
            vault.init(other, "o", "od", FAST)
            header = vault.load_header(self.dir)
            header["sign_public"] = vault.load_header(other)["sign_public"]
            (self.dir / "vault.json").write_text(json.dumps(header))
            with self.assertRaises(ValueError):
                vault.unlock(vault.load_header(self.dir), PASSWORD)
        finally:
            shutil.rmtree(other)

    def test_file_moved_between_slots_fails(self):
        self.add(b"real", "a.txt")
        decoy_slot = 1 - self.real
        self.locked(self.real, "a.txt").write_bytes(self.locked(decoy_slot, "a.txt").read_bytes())
        with self.assertRaises(Exception):
            vault.open_file(self.dir, "a.txt", PASSWORD)

    def test_swapped_public_key_fails(self):
        # An attacker who swaps in their own public key can't get the vault to unlock with it.
        other = Path(tempfile.mkdtemp())
        try:
            vault.init(other, "attacker", "attacker decoy", FAST)
            header = vault.load_header(self.dir)
            header["slots"][self.real]["mlkem_public"] = \
                vault.load_header(other)["slots"][0]["mlkem_public"]
            (self.dir / "vault.json").write_text(json.dumps(header))
            with self.assertRaises(ValueError):
                vault.open_file(self.dir, "a.txt", PASSWORD)
        finally:
            shutil.rmtree(other)

    def test_slots_look_alike(self):
        self.add(b"short", "a.txt", decoy=b"a much longer decoy value")
        self.add(b"x" * 5000, "b.txt")
        header = vault.load_header(self.dir)
        s0, s1 = header["slots"]
        self.assertEqual(s0.keys(), s1.keys())
        self.assertEqual({k: len(v) for k, v in s0.items()}, {k: len(v) for k, v in s1.items()})
        for name in ("a.txt", "b.txt"):
            self.assertEqual(self.locked(0, name).stat().st_size, self.locked(1, name).stat().st_size)

    def test_same_file_twice_looks_different(self):
        self.add(b"same", "a.txt")
        self.add(b"same", "b.txt")
        self.assertNotEqual(self.locked(self.real, "a.txt").read_bytes(),
                            self.locked(self.real, "b.txt").read_bytes())

    def test_bad_names_refused(self):
        for name in ["../x", "a/b", ".hidden", ""]:
            with self.assertRaises(ValueError):
                self.add(b"x", name)

    def test_any_two_shares_reset_the_password(self):
        self.add(b"api_key=abc123", "broker.txt", decoy=b"api_key=fake")
        self.assertEqual(len(self.shares), 3)
        for pair in ([0, 1], [0, 2], [1, 2]):
            new = f"new password {pair}"
            vault.recover(self.dir, [self.shares[i] for i in pair], new)
            self.assertEqual(vault.open_file(self.dir, "broker.txt", new), b"api_key=abc123")
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "broker.txt", PASSWORD)
        self.assertEqual(vault.open_file(self.dir, "broker.txt", DECOY), b"api_key=fake")

    def test_new_password_cannot_be_decoy(self):
        with self.assertRaises(ValueError):
            vault.recover(self.dir, self.shares[:2], DECOY)

    def test_one_share_is_not_enough(self):
        with self.assertRaises(MnemonicError):
            vault.recover(self.dir, self.shares[:1], "new password")

    def test_shares_from_another_vault_fail(self):
        other = Path(tempfile.mkdtemp())
        try:
            _, other_shares, _ = vault.init(other, "other", "other decoy", FAST)
            with self.assertRaises(ValueError):
                vault.recover(self.dir, other_shares[:2], "new password")
        finally:
            shutil.rmtree(other)


if __name__ == "__main__":
    unittest.main()
