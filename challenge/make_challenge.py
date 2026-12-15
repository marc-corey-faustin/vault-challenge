"""Make the break-it challenge files.

Level 1, read the flag: one vault holding a flag file. Its real and decoy passwords are
random 16-character strings that are thrown away, so nobody knows them, including me.
The flag's SHA-256 fingerprint is printed, so a winner can prove they read it.

Level 2, spot the real compartment: 20 vaults, each copied twice (before/ and after/) with
5 files added in between, like an attacker who copies a vault a week apart. The answers
(which compartment is real in each vault) go to ANSWERS_FILE, which must stay private.
A fingerprint of the answers is printed, so anyone can check later that they weren't changed.

Level 3, forge a file: one vault whose real password is public (see check.py), holding
balance.txt. Its signing key is thrown away, and the signed file list pins balance.txt. Change any file in level3/ except vault.json so that the vault,
with its original vault.json, opens balance.txt to anything else. The vault.json fingerprint
is printed, so nobody can win by swapping vault.json.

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
LEVEL3_PASSWORD = "level 3 password is public"
LEVEL3_BALANCE = b"balance=1000"


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def level1(out, settings):
    """Returns the flag's fingerprint. The flag itself and the passwords are not kept."""
    flag = "FLAG{" + secrets.token_hex(16) + "}"
    decoy_flag = "FLAG{" + secrets.token_hex(16) + "}"
    real, _, seed = vault.init(out, secrets.token_urlsafe(12), secrets.token_urlsafe(12), settings)
    vault.add(out, flag.encode(), "flag.txt", real, seed, decoy_flag.encode())
    return sha256(flag)


def level2(out, settings):
    """Returns the answers text: one line per vault, its name and the real slot."""
    lines = []
    for i in range(1, LEVEL2_VAULTS + 1):
        name = f"vault-{i:02d}"
        work = Path(out) / "work" / name
        real, _, seed = vault.init(work, secrets.token_urlsafe(12), secrets.token_urlsafe(12),
                                   settings)
        for j in range(3):
            size = random.randint(200, 5000)
            vault.add(work, os.urandom(size), f"old-{j}.csv", real, seed, os.urandom(size))
        shutil.copytree(work, Path(out) / "before" / name)
        for j in range(5):
            size = random.randint(200, 5000)
            vault.add(work, os.urandom(size), f"pnl-{j}.csv", real, seed, os.urandom(size))
        shutil.copytree(work, Path(out) / "after" / name)
        lines.append(f"{name} {real}")
    shutil.rmtree(Path(out) / "work")
    return "\n".join(lines) + "\n"


def level3(out, settings):
    """Returns the vault.json fingerprint. The signing key is not kept."""
    real, _, seed = vault.init(out, LEVEL3_PASSWORD, secrets.token_urlsafe(12), settings)
    decoy = b"balance=" + str(1000 + secrets.randbelow(9000)).encode()
    vault.add(out, LEVEL3_BALANCE, "balance.txt", real, seed, decoy)
    return hashlib.sha256((Path(out) / "vault.json").read_bytes()).hexdigest()


def make(out_dir, answers_file, settings=vault.DEFAULT_ARGON2):
    out = Path(out_dir)
    if out.exists():
        raise FileExistsError(f"{out} already exists")
    flag_hash = level1(out / "level1", settings)
    answers = level2(out / "level2", settings)
    vault_hash = level3(out / "level3", settings)
    salt = secrets.token_hex(16)
    Path(answers_file).write_text(f"salt {salt}\n" + answers)
    return flag_hash, sha256(salt + answers), vault_hash


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    flag_hash, answers_hash, vault_hash = make(sys.argv[1], sys.argv[2])
    print(f"Challenge files written to {sys.argv[1]}")
    print(f"Level 1 flag SHA-256:    {flag_hash}")
    print(f"Level 2 answers SHA-256: {answers_hash}")
    print(f"Level 3 vault.json SHA-256: {vault_hash}")
    print(f"Keep {sys.argv[2]} private. It holds the level 2 answers.")


if __name__ == "__main__":
    main()
