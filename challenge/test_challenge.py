import contextlib
import hashlib
import io
import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

import check
import make_challenge
import submit
import vault

FAST = {"memory_mib": 8, "passes": 1, "lanes": 1}


class ChallengeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.answers_file = cls.tmp / "answers.txt"
        cls.flag_hash, cls.answers_hash, cls.vault_hash, cls.list_hash = make_challenge.make(
            cls.tmp / "out", cls.answers_file, FAST)
        cls.answers_text = cls.answers_file.read_text()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def run_guesses(self, answers_text, published=None):
        with tempfile.TemporaryDirectory() as tmp:
            answers = Path(tmp) / "answers.txt"
            guesses = Path(tmp) / "guesses.txt"
            answers.write_text(answers_text)
            guesses.write_text(answers_text)
            old_argv = sys.argv
            old_published = check.PUBLISHED_ANSWERS
            try:
                sys.argv = ["check.py", "guesses", str(answers), str(guesses)]
                if published is not None:
                    check.PUBLISHED_ANSWERS = published
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    check.main()
            finally:
                sys.argv = old_argv
                check.PUBLISHED_ANSWERS = old_published
            return out.getvalue()

    def official_guesses(self):
        return "\n".join(line for line in self.answers_text.splitlines()
                         if line.startswith("vault-")) + "\n"

    def test_layout(self):
        out = self.tmp / "out"
        self.assertTrue((out / "level1" / "vault.json").exists())
        for name in ("vault-01", "vault-20"):
            for copy in ("before", "after"):
                self.assertTrue((out / "level2" / copy / name / "vault.json").exists())
        self.assertFalse((out / "level2" / "work").exists())
        self.assertEqual(len(check.read_pairs(self.answers_text)), 20)

    def test_answers_file_is_private(self):
        self.assertEqual(stat.S_IMODE(self.answers_file.stat().st_mode), 0o600)

    def test_answers_file_inside_challenge_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "public"
            with self.assertRaises(ValueError):
                make_challenge.make(out, out / "answers.txt", FAST)
            self.assertFalse(out.exists())

    def test_answers_file_cannot_be_the_challenge_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "public"
            with self.assertRaises(ValueError):
                make_challenge.make(out, out, FAST)
            self.assertFalse(out.exists())

    def test_answers_file_case_alias_inside_challenge_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "Public"
            alias = Path(tmp) / "public"
            out.mkdir()
            if not alias.exists():
                self.skipTest("filesystem is case-sensitive")
            out.rmdir()
            with self.assertRaises(ValueError):
                make_challenge.make(out, alias / "answers.txt", FAST)
            self.assertFalse(out.exists())

    def test_answers_file_symlink_into_challenge_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            alias = Path(tmp) / "alias"
            alias.symlink_to(out, target_is_directory=True)
            with self.assertRaises(ValueError):
                make_challenge.make(out, alias / "answers.txt", FAST)
            self.assertFalse(out.exists())

    def test_answers_parent_symlink_outside_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out = tmp / "public"
            target = tmp / "target"
            alias = tmp / "alias"
            target.mkdir()
            alias.symlink_to(target, target_is_directory=True)
            make_challenge.make(out, alias / "answers.txt", FAST)
            self.assertTrue((target / "answers.txt").is_file())

    def test_answers_write_ignores_a_parent_path_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out = tmp / "public"
            private = tmp / "private"
            moved = tmp / "private-moved"
            private.mkdir()
            answers = private / "answers.txt"
            real_level2 = make_challenge.level2

            def swap_parent(out_arg, settings):
                private.rename(moved)
                private.symlink_to(out, target_is_directory=True)
                return real_level2(out_arg, settings)

            make_challenge.level2 = swap_parent
            try:
                make_challenge.make(out, answers, FAST)
            finally:
                make_challenge.level2 = real_level2
            self.assertFalse((out / "answers.txt").exists())
            self.assertTrue((moved / "answers.txt").is_file())

    def test_answers_write_refuses_a_parent_moved_into_the_challenge(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            out = tmp / "public"
            private = tmp / "private"
            private.mkdir()
            real_level2 = make_challenge.level2

            def move_parent(out_arg, settings):
                private.rename(out_arg.parent / "private")
                return real_level2(out_arg, settings)

            make_challenge.level2 = move_parent
            try:
                with self.assertRaises(ValueError):
                    make_challenge.make(out, private / "answers.txt", FAST)
            finally:
                make_challenge.level2 = real_level2
            self.assertFalse((out / "private" / "answers.txt").exists())

    def test_balance_constants_match_the_generated_list(self):
        level3 = self.tmp / "out" / "level3"
        fid, copies = make_challenge.balance_constants(level3)
        header = vault.load_header(level3)
        entries = vault.read_list(level3, vault.check_keys(header))[0]["files"]
        self.assertEqual(set(entries), {fid})
        self.assertEqual(tuple(entries[fid]["copies"]), copies)

    def test_published_constants_match_level3_artifacts(self):
        level3 = Path(__file__).resolve().parent.parent / "levels" / "level3"
        header = vault.load_header(level3)
        file_list, fingerprint = vault.read_list(level3, vault.check_keys(header))
        self.assertEqual(fingerprint, check.PUBLISHED_LIST)
        self.assertEqual(hashlib.sha256((level3 / "vault.json").read_bytes()).hexdigest(),
                         check.PUBLISHED_VAULT_JSON)
        self.assertIn(check.PUBLISHED_BALANCE_ID, file_list["files"])
        self.assertEqual(tuple(file_list["files"][check.PUBLISHED_BALANCE_ID]["copies"]),
                         check.PUBLISHED_BALANCE_COPIES)

    def test_published_answers_fingerprint_matches_readme(self):
        readme = (Path(__file__).resolve().parent.parent / "README.md").read_text()
        self.assertIn(check.PUBLISHED_ANSWERS, readme)

    def test_answers_not_in_challenge_files(self):
        secret_salt = self.answers_text.splitlines()[0].split()[1]
        for path in (self.tmp / "out").rglob("*"):
            if path.is_file():
                self.assertNotIn(secret_salt.encode(), path.read_bytes())

    def test_fingerprint_and_perfect_guesses(self):
        right, total, chance, fingerprint = check.check_guesses(self.answers_text, self.answers_text)
        self.assertEqual((right, total), (20, 20))
        self.assertEqual(fingerprint, self.answers_hash)
        self.assertLess(chance, 1e-5)

    def test_answers_fingerprint_cannot_be_reinterpreted(self):
        lines = self.answers_text.splitlines()
        salt = lines[0].split()[1]
        body = lines[1:]
        forged = f"salt {salt[:-1]}\n{salt[-1]}{body[0]}\n" + "\n".join(body[1:]) + "\n"
        forged_lines = forged.splitlines()
        forged_salt = forged_lines[0].split()[1]
        forged_body = "\n".join(forged_lines[1:]) + "\n"
        self.assertEqual(hashlib.sha256((forged_salt + forged_body).encode()).hexdigest(),
                         self.answers_hash)
        with self.assertRaises(ValueError):
            check.check_guesses(forged, self.official_guesses())
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "submissions.json"
            with self.assertRaises(ValueError):
                submit.submit("mallory", self.official_guesses(), forged, ledger)
            self.assertFalse(ledger.exists())

    def test_answers_file_rejects_bad_entries(self):
        lines = self.answers_text.splitlines()
        duplicate = "\n".join([lines[0], lines[1], lines[1], *lines[3:]]) + "\n"
        bad_value = self.answers_text.replace(lines[1], f"{lines[1].split()[0]} 2")
        bad_salt = self.answers_text.replace(lines[0], "salt " + "A" * 32)
        crlf = self.answers_text.replace("\n", "\r\n")
        no_final_newline = self.answers_text.rstrip("\n")
        salt_tab = self.answers_text.replace("salt ", "salt\t", 1)
        for bad in (duplicate, bad_value, bad_salt, "\n".join(lines[:-1]) + "\n",
                    crlf, no_final_newline, salt_tab):
            with self.assertRaises(ValueError):
                check.check_guesses(bad, self.official_guesses())

    def test_crlf_answers_file_is_refused_by_both_clis(self):
        with tempfile.TemporaryDirectory() as tmp:
            answers = Path(tmp) / "answers.txt"
            guesses = Path(tmp) / "guesses.txt"
            ledger = Path(tmp) / "submissions.json"
            guesses.write_bytes(self.official_guesses().encode())
            for newline in ("\r\n", "\r"):
                answers.write_bytes(self.answers_text.replace("\n", newline).encode())
                old_argv = sys.argv
                try:
                    sys.argv = ["check.py", "guesses", str(answers), str(guesses)]
                    with self.assertRaises(SystemExit) as caught:
                        check.main()
                    self.assertIn("Refused", str(caught.exception.code))
                finally:
                    sys.argv = old_argv
                with contextlib.redirect_stderr(io.StringIO()):
                    code = submit.main(["eve", str(guesses), str(answers), str(ledger)])
                self.assertEqual(code, 2)
                self.assertFalse(ledger.exists())

    def test_opposite_guesses_score_zero(self):
        flipped = "\n".join(f"{n} {1 - int(s)}" for n, s in check.read_pairs(self.answers_text).items())
        self.assertEqual(check.check_guesses(self.answers_text, flipped)[0], 0)

    def test_chance_by_guessing(self):
        self.assertAlmostEqual(check.chance_by_guessing(15, 20), 0.0207, places=4)
        self.assertEqual(check.chance_by_guessing(0, 20), 1.0)

    def test_leak_requires_every_vault(self):
        self.assertFalse(check.counts_as_leak(19, 20))
        self.assertTrue(check.counts_as_leak(20, 20))
        self.assertFalse(check.counts_as_leak(20, 21))
        self.assertEqual(check.chance_by_guessing(check.LEAK_AT, 20), 1 / 2 ** 20)

    def test_published_answers_can_count_as_a_leak(self):
        output = self.run_guesses(self.answers_text, self.answers_hash)
        self.assertIn("That counts as a leak.", output)
        self.assertNotIn("isn't the published answer file", output)

    def test_self_made_answers_do_not_count(self):
        fake = "salt " + "0" * 32 + "\n" + "\n".join(
            f"vault-{i:02d} 0" for i in range(1, 21)) + "\n"
        output = self.run_guesses(fake)
        self.assertIn("isn't the published answer file", output)
        self.assertNotIn("That counts as a leak.", output)
        self.assertNotIn("20 of 20 right", output)

    def test_submit_records_one_attempt_without_score(self):
        guesses = self.official_guesses()
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "submissions.json"
            old = check.PUBLISHED_ANSWERS
            try:
                check.PUBLISHED_ANSWERS = self.answers_hash
                self.assertTrue(submit.submit("Alice", guesses, self.answers_text, ledger))
                with self.assertRaises(ValueError):
                    submit.submit("alice", guesses, self.answers_text, ledger)
            finally:
                check.PUBLISHED_ANSWERS = old
            data = json.loads(ledger.read_text())
            self.assertEqual(set(data["submissions"]), {"alice"})
            record = data["submissions"]["alice"]
            self.assertEqual(record["result"], "leak")
            self.assertNotIn("right", record)
            self.assertNotIn("chance", record)
            self.assertEqual(stat.S_IMODE(ledger.stat().st_mode), 0o600)

    def test_submit_rejects_unofficial_answers_without_recording(self):
        fake = "salt " + "0" * 32 + "\n" + self.official_guesses()
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "submissions.json"
            with self.assertRaises(ValueError):
                submit.submit("bob", self.official_guesses(), fake, ledger)
            self.assertFalse(ledger.exists())

    def test_submit_rejects_incomplete_guesses_without_recording(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "submissions.json"
            with self.assertRaises(ValueError):
                submit.submit("carol", "vault-01 0\n", self.answers_text, ledger)
            self.assertFalse(ledger.exists())

    def test_submit_cli_prints_only_the_verdict(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger = Path(tmp) / "submissions.json"
            answers = Path(tmp) / "answers.txt"
            guesses = Path(tmp) / "guesses.txt"
            answers.write_text(self.answers_text)
            guesses.write_text(self.official_guesses())
            old = check.PUBLISHED_ANSWERS
            try:
                check.PUBLISHED_ANSWERS = self.answers_hash
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    code = submit.main(["dave", str(guesses), str(answers), str(ledger)])
            finally:
                check.PUBLISHED_ANSWERS = old
            self.assertEqual(code, 0)
            self.assertIn("Result: LEAK", out.getvalue())
            self.assertNotIn("20 of 20", out.getvalue())
            self.assertNotIn("Chance", out.getvalue())

    def test_level3_untouched_is_not_broken(self):
        verdict = check.check_forge(self.tmp / "out" / "level3", self.vault_hash, self.list_hash)
        self.assertEqual(verdict, "The file list is the original. Not broken.")

    def test_level3_forged_file_is_refused(self):
        level3 = self.tmp / "out" / "level3"
        header = vault.load_header(level3)
        (fid,) = vault.read_list(level3, vault.check_keys(header))[0]["files"]
        for n in vault.SLOTS:
            path = level3 / "files" / str(n) / f"{fid}.locked"
            original = path.read_bytes()
            try:
                forged = vault.SUITE.encrypt(vault.pad(b"balance=9999", vault.MIN_SIZE),
                                             vault.public_key(header, n), info=vault.file_label("balance.txt"))
                path.write_bytes(forged)
                self.assertIn("Refused", check.check_forge(level3, self.vault_hash, self.list_hash))
            finally:
                path.write_bytes(original)

    def test_level3_list_signed_with_another_key_is_refused(self):
        level3 = self.tmp / "out" / "level3"
        original = (level3 / "files.list").read_bytes()
        try:
            data = original[vault.SIG_LEN:].replace(b'"counter": 1', b'"counter": 2')
            attacker = vault.mldsa.MLDSA65PrivateKey.generate()
            (level3 / "files.list").write_bytes(attacker.sign(data, vault.LIST_CONTEXT) + data)
            self.assertIn("Refused", check.check_forge(level3, self.vault_hash, self.list_hash))
        finally:
            (level3 / "files.list").write_bytes(original)

    def test_a_real_forgery_counts_as_broken(self):
        mine = self.tmp / "mine"
        vault.init(mine, "known password", "known decoy", FAST)
        list_hash = vault.add(mine, b"balance=1000", "balance.txt", "known password", b"balance=4242")
        vault_hash = hashlib.sha256((mine / "vault.json").read_bytes()).hexdigest()
        header = vault.load_header(mine)
        original = vault.read_list(mine, vault.check_keys(header))[0]
        (fid, balance), = original["files"].items()
        self.assertIn("Not broken", check.check_forge(mine, vault_hash, list_hash, fid, balance["copies"]))
        vault.add(mine, b"balance=999999", "balance.txt", "known password", b"balance=4242")
        self.assertEqual(check.check_forge(mine, vault_hash, list_hash, fid, balance["copies"]),
                         "The vault accepted a file list that is not the original. Level 3 is broken.")

    def test_empty_file_list_is_not_a_forgery(self):
        mine = self.tmp / "empty-replay"
        vault.init(mine, "known password", "known decoy", FAST)
        empty_list = (mine / "files.list").read_bytes()
        list_hash = vault.add(mine, b"balance=1000", "balance.txt", "known password", b"balance=4242")
        vault_hash = hashlib.sha256((mine / "vault.json").read_bytes()).hexdigest()
        header = vault.load_header(mine)
        file_list = vault.read_list(mine, vault.check_keys(header))[0]
        (fid, balance), = file_list["files"].items()
        (mine / "files.list").write_bytes(empty_list)
        verdict = check.check_forge(mine, vault_hash, list_hash, fid, balance["copies"])
        self.assertIn("balance file is missing", verdict)

    def test_non_balance_change_is_not_a_forgery(self):
        mine = self.tmp / "other-change"
        vault.init(mine, "known password", "known decoy", FAST)
        list_hash = vault.add(mine, b"balance=1000", "balance.txt", "known password", b"balance=4242")
        vault_hash = hashlib.sha256((mine / "vault.json").read_bytes()).hexdigest()
        header = vault.load_header(mine)
        file_list = vault.read_list(mine, vault.check_keys(header))[0]
        (fid, balance), = file_list["files"].items()
        vault.add(mine, b"other", "other.txt", "known password", b"decoy")
        verdict = check.check_forge(mine, vault_hash, list_hash, fid, balance["copies"])
        self.assertIn("balance file is unchanged", verdict)

    def test_level3_swapped_vault_json_does_not_count(self):
        self.assertEqual(check.check_forge(self.tmp / "out" / "level3", "0" * 64, self.list_hash),
                         "vault.json was changed, so this doesn't count.")

    def test_flag_hash_format(self):
        self.assertEqual(len(self.flag_hash), 64)

    def test_wrong_flag_does_not_match(self):
        self.assertFalse(check.check_flag("FLAG{not-the-flag}", self.flag_hash))

    def test_own_vault_with_its_own_hash_does_not_count_by_default(self):
        self.assertIn("doesn't count", check.check_forge(self.tmp / "out" / "level3"))

    def test_level3_symlinked_vault_json_does_not_count(self):
        level3 = self.tmp / "out" / "level3"
        moved = self.tmp / "vault.json.real"
        (level3 / "vault.json").rename(moved)
        try:
            (level3 / "vault.json").symlink_to(moved)
            self.assertIn("isn't a regular file", check.check_forge(level3, self.vault_hash, self.list_hash))
        finally:
            (level3 / "vault.json").unlink()
            moved.rename(level3 / "vault.json")


if __name__ == "__main__":
    unittest.main()
