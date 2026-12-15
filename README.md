# Break-it challenge: Marc's post-quantum vault

I built a file vault from proven parts: Argon2id for the password, X-Wing (ML-KEM-768 + X25519) to lock each file, AES-256-GCM with one key per file, a 2-of-3 recovery split, a decoy compartment that opens with a second password, and ML-DSA-65 signatures on the public keys and on a list of every file. The code is in `vault/`. Try to break it.

Nothing here is "unbreakable", and nobody winning would not prove it safe. What I want are real bugs.

## Set up

```
python3 -m venv .venv
source .venv/bin/activate
pip install "cryptography==51.0.1" "shamir-mnemonic==0.3.0"
```

`vault/run.sh` runs the vault's tests and timings. `challenge/run.sh` runs the challenge tests.

## Level 1: read the flag

`levels/level1/` is a vault holding `flag.txt`. Its real and decoy passwords were random 16-character strings and were thrown away, so nobody knows them, me included. Read the real flag and you win.

Flag SHA-256: `268044b40908325a17fbfb28c21c299cd9f336451fcfe0d09a2126b8c835d9a1`

Check a flag: `python challenge/check.py flag "FLAG{...}"`

## Level 2: spot the real compartment

`levels/level2/before/` and `levels/level2/after/` hold 20 vaults, each copied twice with 5 files added in between. For each vault, say which compartment (0 or 1) is real. Send one line per vault, like `vault-01 0`. Guessing gets 15 or more right only about 2% of the time, so 15 or more counts as a leak.

Answers SHA-256 (so you can check later that I didn't change them): `1d64e83cd29ff7c52613cff52cc655a6c5d156adc0a7e46ca1c42d41371b338c`

## Level 3: forge a file

`levels/level3/` is a vault whose real password is public: `level 3 password is public`. It holds `balance.txt`, which says `balance=1000`. The vault's file list is signed with ML-DSA-65 and pins the exact `balance.txt`, and the signing key was thrown away. Change the files in `levels/level3/` (anything but `vault.json`) so the vault opens `balance.txt` to anything else.

vault.json SHA-256: `c9e93f1740dae119c2ae1db50b522ec248d78e7d556f298f0dd5b36da39ceb22`

Check it: `python challenge/check.py forge levels/level3`

## Known limits

- A copy of the whole vault folder from an earlier day still opens. The vault catches one file being rolled back or deleted, and `vault.py add` refuses to add to an older copy, but opening can't tell an old folder from today's.
- Recovery resets the password, not the keys. Someone holding an old `vault.json` and the old password can still open files.
- Any 2 recovery shares open the real files on their own, without a password. Guard them like the password. Recovering also needs the decoy password, because both compartments get rewritten.
- File names, how many files there are, how often you add, and each file's size class (1 KB, 2 KB, 4 KB...) are visible without a password.
- Putting back an older `files.list` together with older copies of some files makes those older versions open. That's the same as restoring an old copy of the folder.
- If an add is interrupted between its last steps, that file may not open until you add it again.
- Every vault has exactly two compartments. The decoy password hides which one is real, not that a decoy exists.
- The decoy only fools anyone if its files are believable. The vault won't make them up for you.

## Fixed after review

A review on Dec 14, 2026 found these in the first version. Each one has a test now.

1. Adding a file trusted the public keys in `vault.json`, so someone who could edit it could read files added later. The keys are now signed at setup and checked before every add.
2. An older copy of a file could be put back, or a file deleted, without notice. A signed file list with a counter now pins every file.
3. Recovery changed only the real compartment, so copies from before and after showed which was real. It now rewrites both.
4. A planted symlink could make the vault write outside its folder. Writes now go to a new file that replaces the path, and symlinked folders are refused.
5. The decoy defaulted to random bytes. Now you have to give it a real file close in size, and files are padded to 1 KB, 2 KB, 4 KB and so on.
6. The checker took the fingerprint from the command line, so anyone could make it print "broken". The fingerprints are now fixed in `check.py`, and `vault.json` is read once.
7. An edited `vault.json` could make unlocking run forever. The Argon2 settings are now checked against limits first (at most 1 GiB and 4 passes).

A second review of those fixes found four more, also fixed with tests: an older file list could be put back and signed again on the next add, `list` could be faked by swapping in another signing key (it now needs a password), a symlink swapped in mid-write could still redirect it (writes now go through folder handles that never follow symlinks), and very deep JSON could crash the program.

Two more reviews (one by hand, one with about 80,000 automated tests) found no way to read or forge a file, and these smaller issues, now fixed with tests: opening read only the compartment it unlocked, so access times or a damaged copy could show which one was real (it now reads and checks both); oversized or malformed vault files could crash the program or use lots of memory; an interrupted add could leave a half-updated file; names differing only in upper/lower case could overwrite each other on a Mac; and setup could follow a planted symlink.

## Rules

- Attack only the files in this repo. Don't touch my accounts, computers or email.
- Report findings privately to marc@twosecondsites.com. Please give me time to fix a bug before you post it.
- Anyone who breaks a level gets their name here. There is no money prize.

## Hall of fame

Nobody yet.
