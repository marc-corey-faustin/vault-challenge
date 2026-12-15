"""Check challenge answers.

Level 1: python check.py flag FLAG_HASH "FLAG{...}"
  Says whether a claimed flag matches the published fingerprint.
Level 2: python check.py guesses ANSWERS_FILE GUESSES_FILE
  GUESSES_FILE has one line per vault: "vault-01 0". Counts right guesses, and gives the
  chance of doing at least that well by guessing. 15 or more of 20 counts as a leak
  (about 2% by chance).
Level 3: python check.py forge LEVEL3_DIR VAULT_JSON_HASH
  Checks vault.json is the original, then opens balance.txt with the public password.
  Anything other than balance=1000 means a forged file got through.
"""
import hashlib
import sys
from math import comb
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vault"))
import vault  # noqa: E402
from make_challenge import LEVEL3_BALANCE, LEVEL3_PASSWORD  # noqa: E402

LEAK_AT = 15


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


def check_forge(level3_dir, vault_json_hash):
    """Returns a one-line verdict for level 3."""
    actual = hashlib.sha256((Path(level3_dir) / "vault.json").read_bytes()).hexdigest()
    if actual != vault_json_hash.lower():
        return "vault.json was changed, so this doesn't count."
    try:
        data = vault.open_file(level3_dir, "balance.txt", LEVEL3_PASSWORD)
    except Exception as e:
        return f"Refused: {e}. Not broken."
    if data == LEVEL3_BALANCE:
        return "balance.txt is unchanged. Not broken."
    return "The vault opened a changed balance.txt. Level 3 is broken."


def main():
    if len(sys.argv) == 4 and sys.argv[1] == "flag":
        ok = hashlib.sha256(sys.argv[3].encode()).hexdigest() == sys.argv[2].lower()
        print("Flag matches. Level 1 is broken." if ok else "Flag doesn't match.")
    elif len(sys.argv) == 4 and sys.argv[1] == "guesses":
        right, total, chance, fingerprint = check_guesses(
            open(sys.argv[2]).read(), open(sys.argv[3]).read())
        print(f"{right} of {total} right. Chance of that by guessing: {100 * chance:.2f}%")
        print("That counts as a leak." if right >= LEAK_AT else "Not a leak.")
        print(f"Answers fingerprint (should match the published one): {fingerprint}")
    elif len(sys.argv) == 4 and sys.argv[1] == "forge":
        print(check_forge(sys.argv[2], sys.argv[3]))
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
