"""Check challenge answers against the fingerprints published in the README.

Level 1: python check.py flag "FLAG{...}"
  Says whether a claimed flag matches the published fingerprint.
Level 2: python check.py guesses ANSWERS_FILE GUESSES_FILE
  GUESSES_FILE has one line per vault: "vault-01 0". Counts right guesses, and gives the
  chance of doing at least that well by guessing. All 20 must be right to count as a leak
  (1 in 1,048,576 by chance). Only the answers file's owner can run this.
Level 3: python check.py forge LEVEL3_DIR
  Checks vault.json is the published original, then runs the same checks the vault runs
  before it opens a file: the file list's signature, and both compartments' copies of every
  listed file against that list (file names are hidden, so every file is checked). No password is needed for
  those checks. The published balance file must be present with different copies; an empty
  or unrelated older list doesn't count.

The fingerprints are fixed below, so the checker can't be pointed at a vault or flag of
someone's own making.
"""
import hashlib
import os
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vault"))
import vault  # noqa: E402

LEAK_AT = 20  # all vaults; the README also limits each challenger to one guess file
PUBLISHED_FLAG = "b0e517103f3eac205f2c1c7f95ab21f1e050cc257b2f54b1b035c0c936564a15"
PUBLISHED_ANSWERS = "ea03612dc464e39cc9e06ba6d097249bde4f135109ff909022bebe3de9b15039"
PUBLISHED_VAULT_JSON = "5f9e4eddac9218d9563f37858f755d63d42374c4989afacfd9a4b815390b4634"
PUBLISHED_LIST = "08c26a6078c24b37d9237cbe0374748504322b92762b96e87fd5b397be0750b2"
PUBLISHED_BALANCE_ID = "4e31fe5c83dc5593c287dcdc913bee7e"
# These come from the published level 3 list; update them if the challenge is regenerated.
PUBLISHED_BALANCE_COPIES = (
    "2703cfa92e7ec8f572bbb66bd9d0f511deda1ffdbb46bcff18abca66b95a39ce",
    "b2e46afb10e00262925cbed3745fe0f28df7814ab218a55a6d7d7eed6c92db39",
)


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


def counts_as_leak(right, total):
    """Whether a Level 2 score is high enough to count as a leak."""
    return total == LEAK_AT and right == LEAK_AT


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


def check_forge(level3_dir, vault_json_hash=PUBLISHED_VAULT_JSON, list_hash=PUBLISHED_LIST,
                balance_id=PUBLISHED_BALANCE_ID, balance_copies=PUBLISHED_BALANCE_COPIES):
    """Returns a one-line verdict for level 3.

    vault.json is read once: the same bytes are fingerprinted and then used for the checks.
    The balance file must be present and changed; an empty or unrelated older list doesn't
    count as a forgery.
    """
    path = Path(os.path.abspath(level3_dir)) / "vault.json"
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
    balance = file_list["files"].get(balance_id)
    if balance is None:
        return "Refused: the balance file is missing from the file list. Not broken."
    if tuple(balance["copies"]) == tuple(balance_copies):
        return "The balance file is unchanged. Not broken."
    return "The vault accepted a file list that is not the original. Level 3 is broken."


def main():
    if len(sys.argv) == 3 and sys.argv[1] == "flag":
        ok = check_flag(sys.argv[2])
        print("Flag matches. Level 1 is broken." if ok else "Flag doesn't match.")
    elif len(sys.argv) == 4 and sys.argv[1] == "guesses":
        right, total, chance, fingerprint = check_guesses(
            Path(sys.argv[2]).read_text(), Path(sys.argv[3]).read_text())
        print(f"Answers fingerprint (should match the published one): {fingerprint}")
        if fingerprint != PUBLISHED_ANSWERS:
            print("That isn't the published answer file, so this doesn't count.")
        else:
            if chance:
                chance_text = f"{100 * chance:.3g}% (1 in {1 / chance:,.0f})"
            else:
                chance_text = "effectively zero"
            print(f"{right} of {total} right. Chance of that by guessing: {chance_text}")
            if counts_as_leak(right, total):
                print("That counts as a leak.")
            else:
                print("Not a leak.")
    elif len(sys.argv) == 3 and sys.argv[1] == "forge":
        print(check_forge(sys.argv[2]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
