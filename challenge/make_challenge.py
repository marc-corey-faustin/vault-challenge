"""Make the break-it challenge files.

Level 1, read the flag: one vault holding a flag file. Its real and decoy passwords are
random 8-word passwords (80 bits each) that are thrown away, so nobody knows them, including me.
The flag's SHA-256 fingerprint is printed, so a winner can prove they read it.

Level 2, spot the real compartment: 20 vaults, each copied twice (before/ and after/) with
5 files added in between, like an attacker who copies a vault a week apart. The answers
(which compartment is real in each vault) go to ANSWERS_FILE, which must stay private.
A fingerprint of the answers is printed, so anyone can check later that they weren't changed.

Level 3, forge a file: one vault holding balance.txt, which says balance=1000. Its passwords
are thrown away, like level 1. The signing key is locked inside the vault, so without a
password nobody can sign a new file list. Change any file in level3/ except vault.json so
that the vault, with its original vault.json, accepts a file list other than the original.
The vault.json and file list fingerprints are printed, so nobody can win by swapping vault.json.

Usage: python make_challenge.py OUT_DIR ANSWERS_FILE
"""
import hashlib
import os
import random
import secrets
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vault"))
import vault  # noqa: E402

LEVEL2_VAULTS = 20
LEVEL3_BALANCE = b"balance=1000"


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def level1(out, settings):
    """Returns the flag's fingerprint. The flag itself and the passwords are not kept."""
    flag = "FLAG{" + secrets.token_hex(16) + "}"
    decoy_flag = "FLAG{" + secrets.token_hex(16) + "}"
    password = vault.make_password()
    vault.init(out, password, vault.make_password(), settings)
    vault.add(out, flag.encode(), "flag.txt", password, decoy_flag.encode())
    return sha256(flag)


def level2(out, settings):
    """Returns the answers text: one line per vault, its name and the real slot."""
    lines = []
    for i in range(1, LEVEL2_VAULTS + 1):
        name = f"vault-{i:02d}"
        work = Path(out) / "work" / name
        password = vault.make_password()
        real, _ = vault.init(work, password, vault.make_password(), settings)
        _, _, signer, name_key = vault.unlock(vault.load_header(work), password)  # unlock once, add 8 times
        for j in range(3):
            size = random.randint(200, 5000)
            vault.add_unlocked(work, real, signer, name_key, os.urandom(size), f"old-{j}.csv", os.urandom(size))
        shutil.copytree(work, Path(out) / "before" / name)
        for j in range(5):
            size = random.randint(200, 5000)
            vault.add_unlocked(work, real, signer, name_key, os.urandom(size), f"pnl-{j}.csv", os.urandom(size))
        shutil.copytree(work, Path(out) / "after" / name)
        lines.append(f"{name} {real}")
    shutil.rmtree(Path(out) / "work")
    return "\n".join(lines) + "\n"


def level3(out, settings):
    """Returns the vault.json and file list fingerprints. The passwords are not kept."""
    password = vault.make_password()
    vault.init(out, password, vault.make_password(), settings)
    decoy = b"balance=" + str(1000 + secrets.randbelow(9000)).encode()
    list_hash = vault.add(out, LEVEL3_BALANCE, "balance.txt", password, decoy)
    return hashlib.sha256((Path(out) / "vault.json").read_bytes()).hexdigest(), list_hash


def make(out_dir, answers_file, settings=vault.DEFAULT_ARGON2):
    out = Path(out_dir)
    if out.exists():
        raise FileExistsError(f"{out} already exists")
    flag_hash = level1(out / "level1", settings)
    answers = level2(out / "level2", settings)
    vault_hash, list_hash = level3(out / "level3", settings)
    salt = secrets.token_hex(16)
    fd = os.open(answers_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            fd = -1
            f.write(f"salt {salt}\n" + answers)
    finally:
        if fd >= 0:
            os.close(fd)
    return flag_hash, sha256(salt + answers), vault_hash, list_hash


def balance_constants(level3_dir):
    """The balance file id and copy hashes to pin in check.py after a regeneration."""
    header = vault.load_header(level3_dir)
    file_list = vault.read_list(level3_dir, vault.check_keys(header))[0]
    (fid, entry), = file_list["files"].items()
    return fid, tuple(entry["copies"])


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    flag_hash, answers_hash, vault_hash, list_hash = make(sys.argv[1], sys.argv[2])
    balance_id, balance_copies = balance_constants(Path(sys.argv[1]) / "level3")
    print(f"Challenge files written to {sys.argv[1]}")
    print(f"Level 1 flag SHA-256:    {flag_hash}")
    print(f"Level 2 answers SHA-256: {answers_hash}")
    print(f"Level 3 vault.json SHA-256: {vault_hash}")
    print(f"Level 3 file list SHA-256:  {list_hash}")
    print(f"Level 3 balance file id:    {balance_id}")
    print(f"Level 3 balance copies:     {balance_copies[0]} {balance_copies[1]}")
    print(f"Keep {sys.argv[2]} private. It holds the level 2 answers.")


if __name__ == "__main__":
    main()
