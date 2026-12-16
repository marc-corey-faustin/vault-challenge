"""Snapshot test: can two copies of a vault, taken on different days, give away the real slot?

An attacker copies the vault folder twice, say a week apart, while new P&L files are added.
They don't know either password. They guess which slot is real with two simple rules:
- Changes: the slot with more new or changed files is real.
- Newest: the slot holding the most recently written file is real.
Ties are a coin flip. A guess right about 50% of the time means the snapshots give nothing away.

Two setups are compared:
- Real slot only: files are written to the real slot and nothing to the decoy.
- Vault as built: every add writes both slots, same name and size, in random order.
"""
import math
import os
import random
import shutil
import sys
import tempfile
from pathlib import Path

import vault

FAST = {"memory_mib": 8, "passes": 1, "lanes": 1}  # the password lock isn't what's tested here
TRIALS = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
FILES_BEFORE, FILES_BETWEEN = 3, 5


def snapshot(vault_dir):
    """What an attacker sees per slot: each file's size and last-written time."""
    return {n: {p.name: (p.stat().st_size, p.stat().st_mtime_ns)
                for p in (Path(vault_dir) / "files" / str(n)).iterdir()} for n in vault.SLOTS}


def real_slot_only(vault_dir, data, name, slot, keys):
    header = vault.load_header(vault_dir)
    locked = vault.SUITE.encrypt(vault.pad(data, len(data)), vault.public_key(header, slot),
                                 info=vault.file_label(name))
    (Path(vault_dir) / "files" / str(slot) / f"{vault.file_id(keys[1], name)}.locked").write_bytes(locked)


def as_built(vault_dir, data, name, slot, keys):
    vault.add_unlocked(vault_dir, slot, keys[0], keys[1], data, name, os.urandom(len(data)))


def guess(scores):
    """Pick the slot with the higher score, coin flip on a tie."""
    if scores[0] == scores[1]:
        return random.choice(vault.SLOTS)
    return 0 if scores[0] > scores[1] else 1


def trial(add_file):
    tmp = tempfile.mkdtemp()
    try:
        real, _ = vault.init(tmp, "real password", "decoy password", FAST)
        keys = vault.unlock(vault.load_header(tmp), "real password")[2:]  # signing key, name key
        for i in range(FILES_BEFORE):
            add_file(tmp, os.urandom(random.randint(200, 5000)), f"old-{i}.csv", real, keys)
        before = snapshot(tmp)
        for i in range(FILES_BETWEEN):
            add_file(tmp, os.urandom(random.randint(200, 5000)), f"pnl-{i}.csv", real, keys)
        after = snapshot(tmp)
        changes = [sum(after[n].get(f) != before[n].get(f) for f in after[n]) for n in vault.SLOTS]
        newest = [max(t for _, t in after[n].values()) if after[n] else 0 for n in vault.SLOTS]
        return guess(changes) == real, guess(newest) == real
    finally:
        shutil.rmtree(tmp)


def share_with_range(hits, n):
    """Percent right with a 95% Wilson interval."""
    p, z = hits / n, 1.96
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return f"{100 * p:.1f}% ({100 * (centre - half):.1f} to {100 * (centre + half):.1f})"


def main():
    print(f"{TRIALS} vaults per setup, {FILES_BETWEEN} files added between the two copies.\n")
    print("| Setup | Attacker rule | Right guesses (95% range) |\n|---|---|---|")
    for label, add_file in (("Real slot only", real_slot_only), ("Vault as built", as_built)):
        results = [trial(add_file) for _ in range(TRIALS)]
        for i, rule in enumerate(("Changes", "Newest")):
            hits = sum(r[i] for r in results)
            print(f"| {label} | {rule} | {share_with_range(hits, TRIALS)} |")
    print("\n50% means the attacker is only guessing.")


if __name__ == "__main__":
    main()
