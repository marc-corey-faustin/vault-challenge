import json
import os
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
        vault.add(self.dir, data, name, self.real, self.seed,
                  os.urandom(len(data)) if decoy is None else decoy)

    def locked(self, slot, name):
        return self.dir / "files" / str(slot) / f"{name}.locked"

    def test_round_trip(self):
        self.add(b"api_key=abc123", "broker.txt")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=abc123")
        self.assertEqual(vault.list_files(self.dir, PASSWORD), ["broker.txt"])

    def test_decoy_password_opens_decoy_file(self):
        self.add(b"api_key=REAL", "broker.txt", decoy=b"api_key=fake_but_longer")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=REAL")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", DECOY), b"api_key=fake_but_longer")

    def test_decoy_file_is_required(self):
        with self.assertRaises(TypeError):
            vault.add(self.dir, b"secret P&L", "pnl.csv", self.real, self.seed)

    def test_decoy_too_different_in_size_refused(self):
        with self.assertRaises(ValueError):
            self.add(b"x" * 5000, "pnl.csv", decoy=b"tiny")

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
        return vault.SUITE.encrypt(vault.pad(data, vault.MIN_SIZE), vault.public_key(header, self.real),
                                   info=vault.file_label(name))

    def test_forged_file_refused(self):
        self.add(b"api_key=REAL", "broker.txt")
        self.locked(self.real, "broker.txt").write_bytes(self.forge("broker.txt", b"api_key=ATTACKER"))
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "broker.txt", PASSWORD)

    def test_older_copy_of_file_refused(self):
        self.add(b"balance=1000", "balance.txt")
        old = self.locked(self.real, "balance.txt").read_bytes()
        self.add(b"balance=5", "balance.txt")
        self.locked(self.real, "balance.txt").write_bytes(old)
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "balance.txt", PASSWORD)

    def test_deleted_file_still_listed(self):
        self.add(b"audit", "audit.txt")
        self.locked(self.real, "audit.txt").unlink()
        self.assertEqual(vault.list_files(self.dir, PASSWORD), ["audit.txt"])
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "audit.txt", PASSWORD)

    def test_edited_file_list_refused(self):
        self.add(b"a", "a.txt")
        path = self.dir / "files.list"
        data = bytearray(path.read_bytes())
        data[-2] ^= 1
        path.write_bytes(bytes(data))
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "a.txt", PASSWORD)

    def test_swapped_slot_keys_refused_before_adding(self):
        # The attacker swaps in their own public keys, hoping the next add locks files to them.
        other = Path(tempfile.mkdtemp())
        try:
            vault.init(other, "attacker", "attacker decoy", FAST)
            header = vault.load_header(self.dir)
            header["slots"] = [dict(s, **{k: o[k] for k in ("mlkem_public", "x25519_public")})
                               for s, o in zip(header["slots"], vault.load_header(other)["slots"])]
            (self.dir / "vault.json").write_text(json.dumps(header))
            with self.assertRaises(ValueError):
                self.add(b"api_key=REAL", "broker.txt")
            self.assertFalse(self.locked(self.real, "broker.txt").exists())
        finally:
            shutil.rmtree(other)

    def test_other_vaults_signing_key_refused(self):
        other = Path(tempfile.mkdtemp())
        try:
            _, _, other_seed = vault.init(other, "o", "od", FAST)
            with self.assertRaises(ValueError):
                vault.add(self.dir, b"x", "a.txt", self.real, other_seed, b"y")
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
        for name in ["../x", "a/b", ".hidden", "", "C:evil", "a|b", "x\x1b[31m", "a" * 101]:
            with self.assertRaises(ValueError):
                self.add(b"x", name)

    def test_any_two_shares_reset_the_password(self):
        self.add(b"api_key=abc123", "broker.txt", decoy=b"api_key=fake")
        self.assertEqual(len(self.shares), 3)
        for pair in ([0, 1], [0, 2], [1, 2]):
            new = f"new password {pair}"
            vault.recover(self.dir, [self.shares[i] for i in pair], new, DECOY)
            self.assertEqual(vault.open_file(self.dir, "broker.txt", new), b"api_key=abc123")
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "broker.txt", PASSWORD)
        self.assertEqual(vault.open_file(self.dir, "broker.txt", DECOY), b"api_key=fake")

    def test_new_password_cannot_be_decoy(self):
        with self.assertRaises(ValueError):
            vault.recover(self.dir, self.shares[:2], DECOY, DECOY)

    def test_recovery_needs_the_decoy_password(self):
        with self.assertRaises(ValueError):
            vault.recover(self.dir, self.shares[:2], "new password", "wrong decoy")

    def test_recovery_rewrites_both_slots(self):
        before = vault.load_header(self.dir)
        vault.recover(self.dir, self.shares[:2], "new password", DECOY)
        after = vault.load_header(self.dir)
        for n in vault.SLOTS:
            self.assertNotEqual(before["slots"][n]["locked_keys"], after["slots"][n]["locked_keys"])
            self.assertEqual(before["slots"][n]["recovery_locked_keys"],
                             after["slots"][n]["recovery_locked_keys"])

    def test_one_share_is_not_enough(self):
        with self.assertRaises(MnemonicError):
            vault.recover(self.dir, self.shares[:1], "new password", DECOY)

    def test_shares_from_another_vault_fail(self):
        other = Path(tempfile.mkdtemp())
        try:
            _, other_shares, _ = vault.init(other, "other", "other decoy", FAST)
            with self.assertRaises(ValueError):
                vault.recover(self.dir, other_shares[:2], "new password", DECOY)
        finally:
            shutil.rmtree(other)

    def test_planted_symlink_not_followed(self):
        outside = Path(tempfile.mkdtemp())
        try:
            target = outside / "important.txt"
            target.write_bytes(b"keep me")
            self.locked(self.real, "a.txt").symlink_to(target)
            self.add(b"secret", "a.txt")
            self.assertEqual(target.read_bytes(), b"keep me")
            self.assertFalse(self.locked(self.real, "a.txt").is_symlink())
        finally:
            shutil.rmtree(outside)

    def test_symlinked_slot_folder_refused(self):
        outside = Path(tempfile.mkdtemp())
        try:
            slot_dir = self.dir / "files" / str(self.real)
            shutil.rmtree(slot_dir)
            slot_dir.symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.add(b"secret", "a.txt")
            self.assertEqual(list(outside.iterdir()), [])
        finally:
            shutil.rmtree(outside)

    def test_huge_argon2_setting_refused_before_hashing(self):
        header = vault.load_header(self.dir)
        header["argon2"]["passes"] = 10 ** 6
        (self.dir / "vault.json").write_text(json.dumps(header))
        with self.assertRaises(ValueError):
            vault.unlock(vault.load_header(self.dir), PASSWORD)

    def test_repeated_keys_in_vault_json_refused(self):
        raw = (self.dir / "vault.json").read_text().replace('"format": 4,', '"format": 4, "format": 4,')
        (self.dir / "vault.json").write_text(raw)
        with self.assertRaises(ValueError):
            vault.load_header(self.dir)

    def test_older_file_list_not_signed_again(self):
        fingerprint = vault.add(self.dir, b"balance=1000", "balance.txt", self.real, self.seed, b"balance=0420")
        old_list = (self.dir / "files.list").read_bytes()
        old_file = {n: self.locked(n, "balance.txt").read_bytes() for n in vault.SLOTS}
        fingerprint = vault.add(self.dir, b"balance=5", "balance.txt", self.real, self.seed, b"balance=7", fingerprint)
        fingerprint = vault.add(self.dir, b"late", "late.txt", self.real, self.seed, b"tale", fingerprint)
        (self.dir / "files.list").write_bytes(old_list)
        for n in vault.SLOTS:
            self.locked(n, "balance.txt").write_bytes(old_file[n])
        with self.assertRaises(ValueError):
            vault.add(self.dir, b"z", "z.txt", self.real, self.seed, b"y", fingerprint)

    def test_swapped_signing_key_cannot_fake_the_listing(self):
        self.add(b"a", "a.txt")
        other = Path(tempfile.mkdtemp())
        try:
            _, _, other_seed = vault.init(other, "o", "od", FAST)
            vault.add(other, b"x", "fake.txt", 0, other_seed, b"y")
            header = vault.load_header(self.dir)
            other_header = vault.load_header(other)
            header["sign_public"] = other_header["sign_public"]
            key = vault.mldsa.MLDSA65PrivateKey.from_seed_bytes(other_seed)
            header["keys_signature"] = vault.b64(key.sign(vault.keys_message(header), vault.KEYS_CONTEXT))
            (self.dir / "vault.json").write_text(json.dumps(header))
            shutil.copy(other / "files.list", self.dir / "files.list")
            with self.assertRaises(ValueError):
                vault.list_files(self.dir, PASSWORD)
        finally:
            shutil.rmtree(other)

    def test_deeply_nested_vault_json_refused(self):
        (self.dir / "vault.json").write_text("[" * 100000 + "]" * 100000)
        with self.assertRaises(ValueError):
            vault.load_header(self.dir)

    def test_tampered_copy_in_either_slot_blocks_both_passwords(self):
        # Opening checks both slots, so a tampered copy can't be used to learn which is real.
        for slot in vault.SLOTS:
            self.add(b"real", f"f{slot}.txt", decoy=b"fake")
            path = self.locked(slot, f"f{slot}.txt")
            data = bytearray(path.read_bytes())
            data[-1] ^= 1
            path.write_bytes(bytes(data))
            for password in (PASSWORD, DECOY):
                with self.assertRaises(ValueError):
                    vault.open_file(self.dir, f"f{slot}.txt", password)

    def test_malformed_vault_json_is_a_value_error(self):
        for bad in ("[]", "{}", "null", '{"slots": 5}'):
            (self.dir / "vault.json").write_text(bad)
            with self.assertRaises(ValueError):
                self.add(b"x", "a.txt")
            with self.assertRaises(ValueError):
                vault.open_file(self.dir, "a.txt", PASSWORD)

    def test_folder_in_place_of_a_file_is_a_value_error(self):
        self.add(b"x", "a.txt")
        self.locked(self.real, "a.txt").unlink()
        self.locked(self.real, "a.txt").mkdir()
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "a.txt", PASSWORD)

    def test_huge_file_list_refused_before_reading(self):
        with open(self.dir / "files.list", "r+b") as f:
            f.truncate(vault.SIG_LEN + vault.MAX_JSON + 1)
        with self.assertRaises(ValueError):
            vault.list_files(self.dir, PASSWORD)

    def test_names_differing_only_in_case_refused(self):
        self.add(b"x", "report.pdf")
        with self.assertRaises(ValueError):
            self.add(b"y", "Report.pdf")

    def test_interrupted_add_leaves_old_version(self):
        self.add(b"version 1", "a.txt", decoy=b"decoy one")
        real_open, calls = vault.os.open, []

        def fail_second_temp(path, flags, *args, **kwargs):
            if str(path).startswith(".tmp-"):
                calls.append(path)
                if len(calls) == 2:
                    raise OSError("disk full")
            return real_open(path, flags, *args, **kwargs)
        vault.os.open = fail_second_temp
        try:
            with self.assertRaises(OSError):
                self.add(b"version 2", "a.txt", decoy=b"decoy two")
        finally:
            vault.os.open = real_open
        self.assertEqual(vault.open_file(self.dir, "a.txt", PASSWORD), b"version 1")
        self.assertEqual(vault.open_file(self.dir, "a.txt", DECOY), b"decoy one")
        for n in vault.SLOTS:
            self.assertEqual([p.name for p in self.locked(n, "a.txt").parent.iterdir()], ["a.txt.locked"])

    def test_init_refuses_a_planted_files_symlink(self):
        outside = Path(tempfile.mkdtemp())
        target = Path(tempfile.mkdtemp())
        try:
            (target / "files").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                vault.init(target, "a", "b", FAST)
            self.assertEqual(list(outside.iterdir()), [])
        finally:
            shutil.rmtree(outside)
            shutil.rmtree(target)


if __name__ == "__main__":
    unittest.main()
