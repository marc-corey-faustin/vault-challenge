import contextlib
import fcntl
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from shamir_mnemonic import MnemonicError

import vault

FAST = {"memory_mib": 8, "passes": 1, "lanes": 1}
PASSWORD = "correct horse battery staple"
DECOY = "decoy password"


class VaultTest(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.real, self.shares = vault.init(self.dir, PASSWORD, DECOY, FAST)
        self.name_key = vault.unlock(vault.load_header(self.dir), PASSWORD)[3]

    def tearDown(self):
        shutil.rmtree(self.dir)

    def add(self, data, name, decoy=None):
        return vault.add(self.dir, data, name, PASSWORD,
                         os.urandom(len(data)) if decoy is None else decoy)

    def locked(self, slot, name):
        return self.dir / "files" / str(slot) / f"{vault.file_id(self.name_key, name)}.locked"

    def test_round_trip(self):
        self.add(b"api_key=abc123", "broker.txt")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=abc123")
        self.assertEqual(vault.list_files(self.dir, PASSWORD), ["broker.txt"])

    def test_decoy_password_opens_decoy_file(self):
        self.add(b"api_key=REAL", "broker.txt", decoy=b"api_key=fake_but_longer")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", PASSWORD), b"api_key=REAL")
        self.assertEqual(vault.open_file(self.dir, "broker.txt", DECOY), b"api_key=fake_but_longer")

    def test_no_decoy_file_gives_an_empty_one_of_the_same_size(self):
        vault.add(self.dir, b"x" * 5000, "pnl.csv", PASSWORD)
        self.assertEqual(vault.open_file(self.dir, "pnl.csv", PASSWORD), b"x" * 5000)
        self.assertEqual(vault.open_file(self.dir, "pnl.csv", DECOY), b"")
        self.assertEqual(self.locked(0, "pnl.csv").stat().st_size, self.locked(1, "pnl.csv").stat().st_size)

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
            vault.init(other, "o", "od", FAST)
            other_signer = vault.unlock(vault.load_header(other), "o")[2]
            with self.assertRaises(ValueError):
                vault.add_unlocked(self.dir, self.real, other_signer, b"x", "a.txt", b"y")
        finally:
            shutil.rmtree(other)

    def test_swapped_signing_public_key_fails(self):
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

    def test_swapped_or_edited_locked_keys_refused(self):
        for field in ("locked_keys", "recovery_locked_keys"):
            original = vault.load_header(self.dir)
            swapped = vault.load_header(self.dir)
            a, b = swapped["slots"][0][field], swapped["slots"][1][field]
            swapped["slots"][0][field], swapped["slots"][1][field] = b, a
            (self.dir / "vault.json").write_text(json.dumps(swapped))
            with self.assertRaises(ValueError):
                vault.check_keys(vault.load_header(self.dir))
            edited = vault.load_header(self.dir)
            blob = bytearray(vault.unb64(edited["slots"][0][field]))
            blob[20] ^= 1
            edited["slots"][0][field] = vault.b64(bytes(blob))
            (self.dir / "vault.json").write_text(json.dumps(edited))
            with self.assertRaises(ValueError):
                vault.check_keys(vault.load_header(self.dir))
            (self.dir / "vault.json").write_text(json.dumps(original))
            vault.check_keys(vault.load_header(self.dir))

    def test_recover_resigns_so_the_vault_still_opens(self):
        self.add(b"api_key=abc123", "broker.txt", decoy=b"api_key=fake")
        vault.recover(self.dir, self.shares[:2], "new password one", DECOY)
        vault.check_keys(vault.load_header(self.dir))
        self.assertEqual(vault.open_file(self.dir, "broker.txt", "new password one"), b"api_key=abc123")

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
            _, other_shares = vault.init(other, "other", "other decoy", FAST)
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

    def test_vault_folder_symlink_refused(self):
        target = Path(tempfile.mkdtemp())
        link_parent = Path(tempfile.mkdtemp())
        link = link_parent / "vault"
        try:
            link.symlink_to(target, target_is_directory=True)
            with self.assertRaises(ValueError):
                vault.init(link, "a", "b", FAST)
            self.assertEqual(list(target.iterdir()), [])
            vault.init(target, "a", "b", FAST)
            with self.assertRaises(ValueError):
                vault.load_header(link)
            with self.assertRaises(ValueError):
                vault.load_header(str(link) + "/")
            with self.assertRaises(ValueError):
                vault.load_header(str(link) + "/.")
        finally:
            shutil.rmtree(target)
            shutil.rmtree(link_parent)

    def test_vault_folder_dotdot_cannot_escape_through_a_symlink(self):
        outside = Path(tempfile.mkdtemp())
        link_parent = Path(tempfile.mkdtemp())
        try:
            vault.init(outside, "a", "b", FAST)
            child = outside / "child"
            child.mkdir()
            link = link_parent / "link"
            link.symlink_to(child, target_is_directory=True)
            with self.assertRaises(ValueError):
                vault.load_header(link / "..")
            with self.assertRaises(ValueError):
                vault.load_header(str(link) + "/../")
        finally:
            shutil.rmtree(outside)
            shutil.rmtree(link_parent)

    def test_output_can_use_symlinked_folder(self):
        target = Path(tempfile.mkdtemp())
        link_parent = Path(tempfile.mkdtemp())
        link = link_parent / "out"
        try:
            link.symlink_to(target, target_is_directory=True)
            vault.write_files(link, [(("x.txt",), b"data")])
            self.assertEqual((target / "x.txt").read_bytes(), b"data")
        finally:
            shutil.rmtree(target)
            shutil.rmtree(link_parent)

    def test_state_symlink_is_replaced_not_followed(self):
        state_dir = Path(tempfile.mkdtemp())
        old = os.environ.get("VAULT_STATE_DIR")
        os.environ["VAULT_STATE_DIR"] = str(state_dir)
        try:
            header = vault.load_header(self.dir)
            path = vault.state_file(header)
            victim = state_dir / "victim.txt"
            victim.write_text("ORIGINAL")
            path.symlink_to(victim)
            vault.remember(header, "a" * 64)
            self.assertEqual(victim.read_text(), "ORIGINAL")
            self.assertFalse(path.is_symlink())
            self.assertEqual(path.read_text(), "a" * 64 + "\n")
            self.assertEqual(vault.last_seen(header), "a" * 64)
            victim.write_text("b" * 64)
            path.unlink()
            path.symlink_to(victim)
            with self.assertRaises(ValueError):
                vault.last_seen(header)
            path.unlink()
            path.symlink_to(state_dir / "missing")
            with self.assertRaises(ValueError):
                vault.last_seen(header)
        finally:
            if old is None:
                os.environ.pop("VAULT_STATE_DIR", None)
            else:
                os.environ["VAULT_STATE_DIR"] = old
            shutil.rmtree(state_dir)

    def test_state_folder_errors_fail_closed(self):
        parent = Path(tempfile.mkdtemp())
        state = parent / "state"
        old = os.environ.get("VAULT_STATE_DIR")
        os.environ["VAULT_STATE_DIR"] = str(state)
        try:
            header = vault.load_header(self.dir)
            state.write_text("not a folder")
            with self.assertRaises(ValueError):
                vault.last_seen(header)
            state.unlink()
            state.symlink_to(parent / "missing", target_is_directory=True)
            with self.assertRaises(ValueError):
                vault.last_seen(header)
        finally:
            if old is None:
                os.environ.pop("VAULT_STATE_DIR", None)
            else:
                os.environ["VAULT_STATE_DIR"] = old
            shutil.rmtree(parent)

    def test_state_directory_creation_fsyncs_parents(self):
        root = Path(tempfile.mkdtemp())
        state_dir = root / "one" / "two"
        old = os.environ.get("VAULT_STATE_DIR")
        os.environ["VAULT_STATE_DIR"] = str(state_dir)
        calls = []
        real_fsync_dir = vault.fsync_dir

        def record(path):
            calls.append(Path(path))
            return real_fsync_dir(path)

        vault.fsync_dir = record
        try:
            vault.remember(vault.load_header(self.dir), "a" * 64)
        finally:
            vault.fsync_dir = real_fsync_dir
            if old is None:
                os.environ.pop("VAULT_STATE_DIR", None)
            else:
                os.environ["VAULT_STATE_DIR"] = old
            shutil.rmtree(root)
        self.assertIn(state_dir.resolve(), calls)
        self.assertIn(state_dir.parent.resolve(), calls)
        self.assertIn(root.resolve(), calls)

    def test_vault_lock_is_exclusive(self):
        with vault.vault_lock(self.dir):
            fd = vault.open_folder(self.dir, follow_top=False)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)

    def test_concurrent_adds_keep_both_files_and_state(self):
        state_dir = Path(tempfile.mkdtemp())
        old = os.environ.get("VAULT_STATE_DIR")
        os.environ["VAULT_STATE_DIR"] = str(state_dir)
        try:
            self.add(b"v1", "a.txt")
            header = vault.load_header(self.dir)
            vault.remember(header, vault.read_list(self.dir, vault.check_keys(header))[1])
            barrier = threading.Barrier(3)
            errors = []

            def add_file(name, data):
                try:
                    barrier.wait()
                    vault.add(self.dir, data, name, PASSWORD, b"d" * len(data), track_state=True)
                except BaseException as e:
                    errors.append(e)

            threads = [threading.Thread(target=add_file, args=(f"{n}.txt", bytes([n])), daemon=True)
                       for n in (1, 2)]
            for thread in threads:
                thread.start()
            barrier.wait()
            for thread in threads:
                thread.join(10)
                self.assertFalse(thread.is_alive())
            self.assertEqual(errors, [])
            header = vault.load_header(self.dir)
            self.assertEqual(vault.list_files(self.dir, PASSWORD), ["1.txt", "2.txt", "a.txt"])
            self.assertEqual(vault.last_seen(header),
                             vault.read_list(self.dir, vault.check_keys(header))[1])
        finally:
            if old is None:
                os.environ.pop("VAULT_STATE_DIR", None)
            else:
                os.environ["VAULT_STATE_DIR"] = old
            shutil.rmtree(state_dir)

    def test_interrupted_add_leaves_pending_state(self):
        state_dir = Path(tempfile.mkdtemp())
        old = os.environ.get("VAULT_STATE_DIR")
        os.environ["VAULT_STATE_DIR"] = str(state_dir)
        try:
            self.add(b"v1", "a.txt")
            header = vault.load_header(self.dir)
            fingerprint = vault.read_list(self.dir, vault.check_keys(header))[1]
            vault.remember(header, fingerprint)
            real_remember = vault.remember

            def fail_remember(header, fingerprint):
                raise OSError("disk full")

            vault.remember = fail_remember
            try:
                with self.assertRaises(OSError):
                    vault.add(self.dir, b"v2", "b.txt", PASSWORD, b"d2", track_state=True)
            finally:
                vault.remember = real_remember
            self.assertEqual(vault.last_seen(header), vault.PENDING)
            with self.assertRaises(ValueError):
                vault.check_last(fingerprint, vault.PENDING)
            current = vault.read_list(self.dir, vault.check_keys(header))[1]
            vault.remember(header, current)
            new_fingerprint = vault.add(self.dir, b"v3", "b.txt", PASSWORD, b"d3",
                                        track_state=True)
            self.assertEqual(vault.last_seen(header), new_fingerprint)
        finally:
            if old is None:
                os.environ.pop("VAULT_STATE_DIR", None)
            else:
                os.environ["VAULT_STATE_DIR"] = old
            shutil.rmtree(state_dir)

    def test_huge_argon2_setting_refused_before_hashing(self):
        header = vault.load_header(self.dir)
        header["argon2"]["passes"] = 10 ** 6
        (self.dir / "vault.json").write_text(json.dumps(header))
        with self.assertRaises(ValueError):
            vault.unlock(vault.load_header(self.dir), PASSWORD)

    def test_repeated_keys_in_vault_json_refused(self):
        raw = (self.dir / "vault.json").read_text().replace(
            f'"format": {vault.FORMAT},', f'"format": {vault.FORMAT}, "format": {vault.FORMAT},')
        (self.dir / "vault.json").write_text(raw)
        with self.assertRaises(ValueError):
            vault.load_header(self.dir)

    def test_older_file_list_not_signed_again(self):
        fingerprint = vault.add(self.dir, b"balance=1000", "balance.txt", PASSWORD, b"balance=0420")
        old_list = (self.dir / "files.list").read_bytes()
        old_file = {n: self.locked(n, "balance.txt").read_bytes() for n in vault.SLOTS}
        fingerprint = vault.add(self.dir, b"balance=5", "balance.txt", PASSWORD, b"balance=7", fingerprint)
        fingerprint = vault.add(self.dir, b"late", "late.txt", PASSWORD, b"tale", fingerprint)
        (self.dir / "files.list").write_bytes(old_list)
        for n in vault.SLOTS:
            self.locked(n, "balance.txt").write_bytes(old_file[n])
        with self.assertRaises(ValueError):
            vault.add(self.dir, b"z", "z.txt", PASSWORD, b"y", fingerprint)

    def test_swapped_signing_key_cannot_fake_the_listing(self):
        self.add(b"a", "a.txt")
        other = Path(tempfile.mkdtemp())
        try:
            vault.init(other, "o", "od", FAST)
            vault.add(other, b"x", "fake.txt", "o", b"y")
            header = vault.load_header(self.dir)
            other_header = vault.load_header(other)
            header["sign_public"] = other_header["sign_public"]
            key = vault.unlock(other_header, "o")[2]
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

    def test_json_depth_limit_allows_normal_nesting(self):
        value = 0
        for _ in range(vault.MAX_DEPTH):
            value = [value]
        vault.parse_json(json.dumps(value).encode())
        with self.assertRaises(ValueError):
            vault.parse_json(json.dumps([value]).encode())

    def test_non_finite_json_numbers_refused(self):
        for raw in (b'{"x": 1e999}', b'{"x": -1e999}', b'{"x": NaN}',
                    b'{"x": Infinity}', b'{"x": -Infinity}'):
            with self.assertRaises(ValueError):
                vault.parse_json(raw)
        self.assertEqual(vault.parse_json(b'{"x": 1.5}')["x"], 1.5)

    def test_tampered_copy_in_either_slot_blocks_both_passwords(self):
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

    def test_oversized_header_refused_before_reading(self):
        (self.dir / "vault.json").write_bytes(b" " * (vault.MAX_HEADER + 1))
        with self.assertRaises(ValueError):
            vault.load_header(self.dir)

    def test_save_header_refuses_oversized_header(self):
        header = vault.load_header(self.dir)
        before = (self.dir / "vault.json").read_bytes()
        header["extra"] = "x" * vault.MAX_HEADER
        with self.assertRaises(ValueError):
            vault.save_header(self.dir, header)
        self.assertEqual((self.dir / "vault.json").read_bytes(), before)

    def test_add_refuses_oversized_list_before_writing_files(self):
        self.add(b"x", "a.txt")
        before = (self.dir / "files.list").read_bytes()
        names_before = {n: set(os.listdir(self.dir / "files" / str(n))) for n in vault.SLOTS}
        old_max = vault.MAX_JSON
        vault.MAX_JSON = len(before) - vault.SIG_LEN
        try:
            with self.assertRaises(ValueError):
                self.add(b"y", "b.txt")
        finally:
            vault.MAX_JSON = old_max
        self.assertEqual((self.dir / "files.list").read_bytes(), before)
        for n in vault.SLOTS:
            self.assertEqual(set(os.listdir(self.dir / "files" / str(n))), names_before[n])

    def test_names_differing_only_in_case_are_separate_files(self):
        self.add(b"x", "report.pdf")
        self.add(b"y", "Report.pdf")
        self.assertEqual(vault.open_file(self.dir, "report.pdf", PASSWORD), b"x")
        self.assertEqual(vault.open_file(self.dir, "Report.pdf", PASSWORD), b"y")
        self.assertEqual(vault.list_files(self.dir, PASSWORD), ["Report.pdf", "report.pdf"])

    def test_names_dont_show_without_a_password(self):
        names = ["broker-api-keys.txt", "q4-pnl.csv", "zebra"]
        for name in names:
            self.add(b"data", name)
        on_disk = b"".join(p.name.encode() + (p.read_bytes() if p.is_file() else b"")
                           for p in self.dir.rglob("*"))
        for name in names:
            for piece in (name, name.split(".")[0]):
                self.assertNotIn(piece.encode(), on_disk)
        entries = vault.read_list(self.dir, vault.check_keys(vault.load_header(self.dir)))[0]["files"]
        self.assertEqual(len({len(e["name"]) for e in entries.values()}), 1)
        self.assertEqual(vault.list_files(self.dir, DECOY), sorted(names))

    def test_locked_name_moved_to_another_id_fails(self):
        name_key = vault.unlock(vault.load_header(self.dir), PASSWORD)[3]
        locked = vault.lock_name(name_key, "a.txt")
        self.assertEqual(vault.unlock_name(name_key, vault.file_id(name_key, "a.txt"), locked), "a.txt")
        with self.assertRaises(Exception):
            vault.unlock_name(name_key, vault.file_id(name_key, "b.txt"), locked)

    def test_file_ids_differ_between_vaults(self):
        other = Path(tempfile.mkdtemp())
        try:
            vault.init(other, "o", "od", FAST)
            keys = [vault.unlock(vault.load_header(d), pw)[3] for d, pw in ((self.dir, PASSWORD), (other, "o"))]
            self.assertNotEqual(vault.file_id(keys[0], "a.txt"), vault.file_id(keys[1], "a.txt"))
        finally:
            shutil.rmtree(other)

    def test_recover_without_decoy_password_seals_the_decoy(self):
        self.add(b"real", "a.txt", decoy=b"fake")
        vault.recover(self.dir, self.shares[:2], "new password")
        self.assertEqual(vault.open_file(self.dir, "a.txt", "new password"), b"real")
        with self.assertRaises(ValueError):
            vault.open_file(self.dir, "a.txt", DECOY)

    def test_recover_without_decoy_cannot_reuse_old_decoy_password(self):
        self.add(b"real", "a.txt", decoy=b"fake")
        with self.assertRaises(ValueError):
            vault.recover(self.dir, self.shares[:2], DECOY, None)
        self.assertEqual(vault.open_file(self.dir, "a.txt", PASSWORD), b"real")
        self.assertEqual(vault.open_file(self.dir, "a.txt", DECOY), b"fake")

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
            self.assertEqual([p.name for p in self.locked(n, "a.txt").parent.iterdir()], [self.locked(n, "a.txt").name])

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

    def test_made_passwords_are_8_random_words(self):
        made = [vault.make_password() for _ in range(50)]
        self.assertEqual(len(set(made)), 50)
        for password in made:
            words = password.split("-")
            self.assertEqual(len(words), 8)
            self.assertTrue(all(w in vault.WORDLIST for w in words))
        self.assertEqual(len(vault.WORDLIST), 1024)

    def test_wrong_password_cannot_add(self):
        with self.assertRaises(ValueError):
            vault.add(self.dir, b"secret", "a.txt", "wrong password", b"decoy!")
        for n in vault.SLOTS:
            self.assertFalse(self.locked(n, "a.txt").exists())
        self.assertEqual(vault.list_files(self.dir, PASSWORD), [])

    def test_the_password_decides_which_slot_gets_the_file(self):
        vault.add(self.dir, b"typed first", "a.txt", DECOY, b"typed after")
        self.assertEqual(vault.open_file(self.dir, "a.txt", DECOY), b"typed first")
        self.assertEqual(vault.open_file(self.dir, "a.txt", PASSWORD), b"typed after")

    def test_signing_key_is_locked_inside_both_slots(self):
        header = vault.load_header(self.dir)
        public = vault.unb64(header["sign_public"])
        for password in (PASSWORD, DECOY):
            signer = vault.unlock(header, password)[2]
            self.assertEqual(signer.public_key().public_bytes_raw(), public)
        self.assertEqual(sorted(p.name for p in self.dir.iterdir()), ["files", "files.list", "vault.json"])

    def test_older_copy_of_the_whole_vault_refused(self):
        self.add(b"balance=1000", "balance.txt", decoy=b"balance=0420")
        old = Path(tempfile.mkdtemp()) / "old"
        try:
            shutil.copytree(self.dir, old)
            newest = self.add(b"balance=5", "balance.txt", decoy=b"balance=7")
            self.assertEqual(vault.open_file(self.dir, "balance.txt", PASSWORD, last_list=newest), b"balance=5")
            shutil.rmtree(self.dir)
            shutil.copytree(old, self.dir)
            for password in (PASSWORD, DECOY):
                with self.assertRaises(ValueError):
                    vault.open_file(self.dir, "balance.txt", password, last_list=newest)
                with self.assertRaises(ValueError):
                    vault.list_files(self.dir, password, last_list=newest)
            with self.assertRaises(ValueError):
                vault.add(self.dir, b"x", "x.txt", PASSWORD, b"y", newest)
            self.assertEqual(vault.open_file(self.dir, "balance.txt", PASSWORD), b"balance=1000")
        finally:
            shutil.rmtree(old.parent)


class OnePasswordTest(unittest.TestCase):
    """A vault with no decoy password has to look the same as one with a decoy password."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def shape(self, folder):
        """Everything someone without a password can measure: vault.json and files.list field
        lengths, and each locked file's size."""
        header = vault.load_header(folder)
        file_list = vault.read_list(folder, vault.check_keys(header))[0]
        return ({k: len(json.dumps(v)) for k, v in header.items() if k != "slots"},
                [{k: len(v) for k, v in s.items()} for s in header["slots"]],
                sorted(len(e["name"]) for e in file_list["files"].values()),
                {n: sorted(p.stat().st_size for p in (folder / "files" / str(n)).iterdir()) for n in vault.SLOTS})

    def test_only_the_one_password_opens(self):
        real, shares = vault.init(self.tmp / "v", PASSWORD, None, FAST)
        vault.add(self.tmp / "v", b"api_key=abc", "broker.txt", PASSWORD)
        self.assertEqual(vault.open_file(self.tmp / "v", "broker.txt", PASSWORD), b"api_key=abc")
        self.assertEqual(vault.unlock(vault.load_header(self.tmp / "v"), PASSWORD)[0], real)
        with self.assertRaises(ValueError):
            vault.open_file(self.tmp / "v", "broker.txt", "")
        vault.recover(self.tmp / "v", shares[:2], "new password")
        self.assertEqual(vault.open_file(self.tmp / "v", "broker.txt", "new password"), b"api_key=abc")

    def test_looks_the_same_as_a_two_password_vault(self):
        one, two = self.tmp / "one", self.tmp / "two"
        vault.init(one, PASSWORD, None, FAST)
        vault.init(two, PASSWORD, DECOY, FAST)
        for name, size in (("pnl.csv", 3000), ("keys.txt", 40)):
            vault.add(one, b"r" * size, name, PASSWORD)
            vault.add(two, b"r" * size, name, PASSWORD, b"d" * size)
        self.assertEqual(self.shape(one), self.shape(two))
        self.assertEqual(sorted(p.name for p in one.iterdir()), sorted(p.name for p in two.iterdir()))

    def test_recovery_rewrites_both_slots(self):
        _, shares = vault.init(self.tmp / "v", PASSWORD, None, FAST)
        before = vault.load_header(self.tmp / "v")
        vault.recover(self.tmp / "v", shares[:2], "new password")
        after = vault.load_header(self.tmp / "v")
        for n in vault.SLOTS:
            self.assertNotEqual(before["slots"][n]["locked_keys"], after["slots"][n]["locked_keys"])
            self.assertEqual(len(before["slots"][n]["locked_keys"]), len(after["slots"][n]["locked_keys"]))


class CommandLineTest(unittest.TestCase):
    """Runs the real command line with the password prompt answered by the test."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.vault = str(self.tmp / "v")
        self.typed = []
        self.old = (vault.init, vault.getpass.getpass, os.environ.get("VAULT_STATE_DIR"), sys.argv)
        real_init = vault.init
        vault.init = lambda folder, password, decoy=None: real_init(folder, password, decoy, FAST)
        vault.getpass.getpass = lambda prompt="": self.typed.pop(0)
        os.environ["VAULT_STATE_DIR"] = str(self.tmp / "state")

    def tearDown(self):
        vault.init, vault.getpass.getpass, state, sys.argv = self.old
        if state is None:
            del os.environ["VAULT_STATE_DIR"]
        else:
            os.environ["VAULT_STATE_DIR"] = state
        shutil.rmtree(self.tmp)

    def run_cli(self, *args, typed=()):
        """Returns (what it printed, what it exited with or None)."""
        self.typed = list(typed)
        sys.argv = ["vault.py", *args]
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        stopped = None
        with contextlib.redirect_stdout(out):
            try:
                vault.main()
            except SystemExit as e:
                stopped = e.code
        out.flush()
        self.assertEqual(self.typed, [], "a password prompt was expected and never came")
        return out.buffer.getvalue().decode(), stopped

    def make_vault(self):
        printed, stopped = self.run_cli("init", self.vault)
        self.assertIsNone(stopped)
        real = printed.split("Real password:")[1].split()[0]
        decoy = printed.split("Decoy password:")[1].split()[0]
        return printed, real, decoy

    def put(self, name, text):
        path = self.tmp / name
        path.write_text(text)
        return str(path)

    def test_setup_makes_both_passwords_and_no_key_file(self):
        printed, real, decoy = self.make_vault()
        for password in (real, decoy):
            self.assertEqual(len(password.split("-")), 8)
        self.assertNotEqual(real, decoy)
        self.assertNotIn("slot", printed.lower())
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["state", "v"])

    def test_setup_shows_credentials_when_state_write_fails(self):
        Path(os.environ["VAULT_STATE_DIR"]).write_text("not a folder")
        with contextlib.redirect_stderr(io.StringIO()) as err:
            printed, stopped = self.run_cli("init", self.vault)
        self.assertIsNone(stopped)
        self.assertIn("Real password:", printed)
        self.assertIn("Share 1:", printed)
        self.assertIn("Warning", err.getvalue())

    def test_setup_shows_credentials_when_header_read_fails(self):
        real_load_header = vault.load_header

        def fail_load(folder):
            raise ValueError("boom")

        vault.load_header = fail_load
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                printed, stopped = self.run_cli("init", self.vault)
        finally:
            vault.load_header = real_load_header
        self.assertIsNone(stopped)
        self.assertIn("Real password:", printed)
        self.assertIn("Share 1:", printed)
        self.assertIn("Warning", err.getvalue())

    def test_add_open_list_with_no_slot_number(self):
        _, real, decoy = self.make_vault()
        printed, stopped = self.run_cli("add", self.vault, self.put("pnl.csv", "real numbers"),
                                        "--decoy", self.put("cover.csv", "fake numbers"), typed=[real])
        self.assertIsNone(stopped)
        self.assertIn("still on this computer", printed)
        self.assertEqual(self.run_cli("open", self.vault, "pnl.csv", "-", typed=[real]), ("real numbers", None))
        self.assertEqual(self.run_cli("open", self.vault, "pnl.csv", "-", typed=[decoy]), ("fake numbers", None))
        self.assertEqual(self.run_cli("list", self.vault, typed=[decoy]), ("pnl.csv\n", None))
        self.assertEqual(sorted(p.name for p in self.tmp.iterdir()), ["cover.csv", "pnl.csv", "state", "v"])

    def test_add_refuses_non_regular_input(self):
        self.make_vault()
        fifo = self.tmp / "fifo"
        os.mkfifo(fifo)
        printed, stopped = self.run_cli("add", self.vault, str(fifo), typed=[])
        self.assertEqual(printed, "")
        self.assertIn("isn't a regular file", stopped)

    def test_add_refuses_oversized_input_before_reading(self):
        self.make_vault()
        huge = self.tmp / "huge"
        old_max = vault.MAX_FILE
        vault.MAX_FILE = 16
        try:
            huge.write_bytes(b"x" * 17)
            with self.assertRaises(ValueError):
                vault.read_input(huge)
        finally:
            vault.MAX_FILE = old_max

    def test_open_replaces_output_symlink_instead_of_following_it(self):
        _, real, _ = self.make_vault()
        self.run_cli("add", self.vault, self.put("pnl.csv", "real numbers"), typed=[real])
        target = self.tmp / "important.txt"
        target.write_bytes(b"ORIGINAL")
        out = self.tmp / "out.txt"
        out.symlink_to(target)
        printed, stopped = self.run_cli("open", self.vault, "pnl.csv", str(out), typed=[real])
        self.assertIsNone(stopped)
        self.assertIn("Opened", printed)
        self.assertEqual(target.read_bytes(), b"ORIGINAL")
        self.assertFalse(out.is_symlink())
        self.assertEqual(out.read_bytes(), b"real numbers")

    def test_one_password_vault_from_the_command_line(self):
        printed, stopped = self.run_cli("init", self.vault, "--one-password")
        self.assertIsNone(stopped)
        self.assertNotIn("Decoy password:", printed)
        real = printed.split("Real password:")[1].split()[0]
        printed, stopped = self.run_cli("add", self.vault, self.put("pnl.csv", "real numbers"), typed=[real])
        self.assertIsNone(stopped)
        self.assertIn("empty file", printed)
        self.assertEqual(self.run_cli("open", self.vault, "pnl.csv", "-", typed=[real]), ("real numbers", None))
        self.assertEqual(self.run_cli("list", self.vault, typed=[real]), ("pnl.csv\n", None))

    def test_old_slot_and_key_options_are_gone(self):
        self.make_vault()
        with contextlib.redirect_stderr(io.StringIO()):
            _, stopped = self.run_cli("add", self.vault, self.put("a.txt", "x"), "--decoy",
                                      self.put("b.txt", "y"), "--slot", "0")
        self.assertEqual(stopped, 2)

    def test_older_copy_refused_until_trusted(self):
        _, real, decoy = self.make_vault()
        cover = self.put("cover.txt", "balance=0420")
        self.run_cli("add", self.vault, self.put("balance.txt", "balance=1000"), "--decoy", cover, typed=[real])
        shutil.copytree(self.vault, self.tmp / "old")
        self.run_cli("add", self.vault, self.put("balance.txt", "balance=5"), "--decoy", cover, typed=[real])
        shutil.rmtree(self.vault)
        shutil.copytree(self.tmp / "old", self.vault)
        for command in (["open", self.vault, "balance.txt", "-"], ["list", self.vault]):
            printed, stopped = self.run_cli(*command, typed=[real])
            self.assertEqual(printed, "")
            self.assertIn("trust", stopped)
        _, stopped = self.run_cli("add", self.vault, self.put("x.txt", "x"), "--decoy", cover, typed=[real])
        self.assertIn("older copy", stopped)
        _, stopped = self.run_cli("trust", self.vault, typed=["not the password"])
        self.assertIn("wrong password", stopped)
        printed, stopped = self.run_cli("trust", self.vault, typed=[real])
        self.assertIsNone(stopped)
        self.assertIn("files: 1, adds so far: 1", printed)
        self.assertEqual(self.run_cli("open", self.vault, "balance.txt", "-", typed=[real]), ("balance=1000", None))

    def test_bad_state_does_not_block_trust_or_recover(self):
        printed, real, decoy = self.make_vault()
        shares = [block.strip() for block in printed.split("Share ")[1:]]
        shares = [share.split("\n")[1] for share in shares]
        header = vault.load_header(self.vault)
        state_path = vault.state_file(header)
        state_path.write_bytes(b"\xff")
        printed, stopped = self.run_cli("recover", self.vault,
                                        typed=[shares[0], shares[1], decoy])
        self.assertIsNone(stopped)
        new = printed.split("New real password:")[1].split()[0]
        printed, stopped = self.run_cli("trust", self.vault, typed=[new])
        self.assertIsNone(stopped)
        self.assertIn("trusts this copy", printed)
        self.assertEqual(vault.last_seen(header),
                         vault.read_list(self.vault, vault.check_keys(header))[1])

    def test_recover_makes_the_new_password(self):
        printed, real, decoy = self.make_vault()
        self.run_cli("add", self.vault, self.put("a.txt", "real"), "--decoy", self.put("b.txt", "fake"), typed=[real])
        shares = [block.strip() for block in printed.split("Share ")[1:]]
        shares = [share.split("\n")[1] for share in shares]
        printed, stopped = self.run_cli("recover", self.vault,
                                        typed=[shares[0], shares[1], decoy])
        self.assertIsNone(stopped)
        new = printed.split("New real password:")[1].split()[0]
        self.assertEqual(len(new.split("-")), 8)
        self.assertNotEqual(new, real)
        self.assertEqual(self.run_cli("open", self.vault, "a.txt", "-", typed=[new]), ("real", None))
        self.assertEqual(self.run_cli("open", self.vault, "a.txt", "-", typed=[decoy]), ("fake", None))
        _, stopped = self.run_cli("open", self.vault, "a.txt", "-", typed=[real])
        self.assertIn("Couldn't open", stopped)


if __name__ == "__main__":
    unittest.main()
