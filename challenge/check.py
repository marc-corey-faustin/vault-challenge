"""Check challenge answers against the fingerprints published in the README.

Level 1: python check.py flag "FLAG{...}"
  Says whether a claimed flag matches the published fingerprint.
Level 2: python check.py guesses ANSWERS_FILE GUESSES_FILE
  GUESSES_FILE has one line per vault: "vault-01 0". Counts right guesses, and gives the
  chance of doing at least that well by guessing. 15 or more of 20 counts as a leak
  (about 2% by chance). Only the answers file's owner can run this.
Level 3: python check.py forge LEVEL3_DIR
  Checks vault.json is the published original, then runs the same checks the vault runs
  before it opens a file: the file list's signature, and both compartments' copies of every
  listed file against that list (file names are hidden, so every file is checked). No password is needed for those checks. If they all pass and the file
  list isn't the published original, a forged list got through.

The fingerprints are fixed below, so the checker can't be pointed at a vault or flag of
someone's own making.
"""
import hashlib
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vault"))
import vault  # noqa: E402

LEAK_AT = 15
PUBLISHED_FLAG = "30386f05079383168724a05136d73e2ad2ce82318a58617f6240e90c9af34e7a"
PUBLISHED_VAULT_JSON = "bc3c85d9a19570c266b194afb76e8a63437d0dd090eb1702670456b607cd7b7a"
PUBLISHED_LIST = "ea9d748d5a7ff9c556fe4d3d7a2a6cbde4cfbd6b9a89077b44a1e7d14526acd9"


def read_pairs(text):
    pairs = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0].startswith("vault-"):
            pairs[parts[0]] = parts[1]
    return pairs


def chance_by_guessing(right, total):
    """Chance of getting at least `right` of `total` by flipping a coin."""
    return sum(comb(total, k) for k in range(right, total + 1)) / 2 ** total


def check_guesses(answers_text, guesses_text):
    """Returns (right, total, chance, answers fingerprint)."""
    lines = answers_text.splitlines()
    salt = lines[0].split()[1]
    answers_body = "\n".join(lines[1:]) + "\n"
    answers = read_pairs(answers_body)
    guesses = read_pairs(guesses_text)
    right = sum(guesses.get(name) == slot for name, slot in answers.items())
    fingerprint = hashlib.sha256((salt + answers_body).encode()).hexdigest()
    return right, len(answers), chance_by_guessing(right, len(answers)), fingerprint


def check_flag(flag, flag_hash=PUBLISHED_FLAG):
    return hashlib.sha256(flag.encode()).hexdigest() == flag_hash


def check_forge(level3_dir, vault_json_hash=PUBLISHED_VAULT_JSON, list_hash=PUBLISHED_LIST):
    """Returns a one-line verdict for level 3.

    vault.json is read once: the same bytes are fingerprinted and then used for the checks.
    """
    path = Path(level3_dir) / "vault.json"
    if path.is_symlink() or not path.is_file():
        return "vault.json isn't a regular file, so this doesn't count."
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != vault_json_hash:
        return "vault.json was changed, so this doesn't count."
    try:
        public = vault.check_keys(vault.parse_json(raw))
        file_list, fingerprint = vault.read_list(level3_dir, public)
        for fid in file_list["files"]:
            vault.read_listed(level3_dir, public, fid)
    except Exception as e:
        return f"Refused: {e}. Not broken."
    if fingerprint == list_hash:
        return "The file list is the original. Not broken."
    return "The vault accepted a file list that is not the original. Level 3 is broken."


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "flag":
        ok = check_flag(sys.argv[2])
        print("Flag matches. Level 1 is broken." if ok else "Flag doesn't match.")
    elif len(sys.argv) == 4 and sys.argv[1] == "guesses":
        right, total, chance, fingerprint = check_guesses(
            open(sys.argv[2]).read(), open(sys.argv[3]).read())
        print(f"{right} of {total} right. Chance of that by guessing: {100 * chance:.2f}%")
        print("That counts as a leak." if right >= LEAK_AT else "Not a leak.")
        print(f"Answers fingerprint (should match the published one): {fingerprint}")
    elif len(sys.argv) == 3 and sys.argv[1] == "forge":
        print(check_forge(sys.argv[2]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
