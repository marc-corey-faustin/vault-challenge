# Break-it challenge: Marc's post-quantum vault

I built a file vault from proven parts: Argon2id for the password, X-Wing (ML-KEM-768 + X25519) to lock each file, AES-256-GCM with one key per file, a 2-of-3 recovery split, a decoy compartment that opens with a second password, and ML-DSA-65 signatures on the public keys and on a list of every file. The vault makes its own passwords, 8 random words each. The code is in `vault/`. Try to break it.

Nothing here is "unbreakable", and nobody winning would not prove it safe. What I want are real bugs.

## Set up

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`vault/run.sh` runs the vault's tests and timings. `challenge/run.sh` runs the challenge tests.

## Level 1: read the flag

`levels/level1/` is a vault holding `flag.txt`. Its real and decoy passwords were made by the vault (8 random words, 80 bits each) and were thrown away, so nobody knows them, me included. Read the real flag and you win.

Flag SHA-256: `b0e517103f3eac205f2c1c7f95ab21f1e050cc257b2f54b1b035c0c936564a15`

Check a flag: `python challenge/check.py flag "FLAG{...}"`

## Level 2: spot the real compartment

`levels/level2/before/` and `levels/level2/after/` hold 20 vaults, each copied twice with 5 files added in between. For each vault, say which compartment (0 or 1) is real. Send one line per vault, like `vault-01 0`. Only one guess file per challenger is accepted. All 20 must be right to count as a leak; a random file has a 1 in 1,048,576 chance of doing that. The checker also refuses to give a verdict for an answer file whose fingerprint isn't the published one.

To submit, send your guess file privately to the organizer and identify yourself. The organizer verifies that identity, then runs:

```
python challenge/submit.py CHALLENGER_ID guesses.txt /path/to/answers.txt
```

The helper checks the official answer file, records one attempt in `challenge/.submissions.json`, and prints only `Result: LEAK` or `Result: NOT A LEAK`; it does not reveal the score or chance. It refuses a second attempt from the same ID, but IDs are self-asserted, so the organizer must verify identity out of band. Keep the answers file and submission ledger private; back up the ledger if you need to preserve the one-attempt history. Use this helper for submissions rather than running `check.py guesses` repeatedly, since that diagnostic command does print the score.

Answers SHA-256 (so you can check later that I didn't change them): `ea03612dc464e39cc9e06ba6d097249bde4f135109ff909022bebe3de9b15039`

## Level 3: forge a file

`levels/level3/` is a vault holding `balance.txt`, which says `balance=1000`. Its passwords were thrown away, like level 1. The vault's file list is signed with ML-DSA-65 and pins the exact `balance.txt`. The signing key is locked inside the vault, so nobody without a password can sign a new list. Change the files in `levels/level3/` (anything but `vault.json`) so the vault accepts a file list other than the original and the `balance.txt` entry has different copies. The checker runs the same checks the vault runs before it opens a file, and those need no password. It also requires the published balance file to be present and changed; an empty or unrelated older list doesn't count.

vault.json SHA-256: `5f9e4eddac9218d9563f37858f755d63d42374c4989afacfd9a4b815390b4634`

File list SHA-256: `08c26a6078c24b37d9237cbe0374748504322b92762b96e87fd5b397be0750b2`

Check it: `python challenge/check.py forge levels/level3`

## Known limits

- On a computer that has never seen the vault, a copy of the whole folder from an earlier day still opens. A computer that made the vault or added to it remembers the newest file list and refuses an older copy, until you run `vault.py trust`.
- Either password can add files. Someone you give the decoy password to can add or replace files in both compartments. They still can't read the real ones. They can also re-sign a damaged `vault.json` with the shared signing key, so the real password and recovery can stop working.
- Anyone with write access to the vault folder can delete or corrupt the vault. Keep backups if availability matters.
- The vault folder path itself must not be a symlink; symlinked folders inside it are refused.
- Add with the real password. The password you type decides which compartment gets your file, so adding with the decoy password puts the two files the other way round.
- The vault doesn't delete your original files, and a file you open to disk stays unlocked. `vault.py open VAULT NAME -` prints a file without saving it.
- Malware on your unlocked computer can read a password as you type it. Nothing in the vault stops that.
- Recovery resets the password, not the keys. Someone holding an old `vault.json` and the old password can still open files.
- Any 2 recovery shares can reset the real password and open the real files on their own,
  without either password. Guard them like the password. Recovery asks for the decoy password
  too, because both compartments get rewritten. If you recover without it, the real password
  is still reset, but the old decoy password stops working for good.
- How many files there are, how often you add, and each file's size class (1 KB, 2 KB, 4 KB...) are visible without a password. Replacing a file shows too, because it keeps its id.
- File names are hidden without a password, but either password shows all of them, because each real file and its decoy share a name. Pick names that fit the decoy too.
- On a computer that has never seen the vault, putting back an older `files.list` together with older copies of some files makes those older versions open. That's the same as restoring an old copy of the folder.
- If an add is interrupted, that file may not open until you add it again. This computer also refuses the vault until you run `vault.py trust VAULT_DIR`.
- File paths and `--name` values passed on the command line can appear in shell history and process listings. The CLI does not hide them on shared computers.
- Every vault has exactly two compartments. A vault made with `init --one-password` locks the second one with a key nobody has, and looks the same on disk as a vault with a decoy password. So the files don't show whether you hold a second password, and they can't prove you don't.
- In a vault with a decoy password, always add with `--decoy`. Without it the decoy compartment gets an empty file, and whoever opens it with the decoy password sees that.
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

## Closed on Dec 16, 2026

The first challenge showed the locked files were hard to break. The easy ways in were around them. Format 5 closes these, each with a test:

1. You could type any password, and a made-up one falls fast. Setup and recovery now make the password for you: 8 random words, 80 bits.
2. `add --slot N` stayed in shell history and said which compartment is real. The slot number is gone. The password you type picks the compartment.
3. The signing key sat in a plain file, and anyone holding it could forge files. It's now locked inside both compartments, so there's no key file.
4. An older copy of the whole folder opened without notice. Your computer now remembers the newest file list and refuses an older one.
5. Opening a file always left an unlocked copy on disk. `open VAULT NAME -` prints it instead.

The first set of challenge files (format 4, Dec 15, 2026) was retired with this change. Nobody had broken a level.

## Added later on Dec 16, 2026 (format 6)

1. File names were readable without a password. Files now go by a random-looking id, and the names are stored locked and padded to 100 bytes.
2. Every vault had a decoy, so a decoy password was always worth asking for. `init --one-password` makes a vault with no decoy password that looks the same on disk as one that has one.

The format 5 challenge files were retired with this change. Nobody had broken a level.

## Reset on Dec 18, 2026 (format 7)

A review of the format 6 signing found that `locked_keys` and `recovery_locked_keys` weren't signed. Someone who could write `vault.json` could break recovery without a password. Format 7 signs both fields. The level 1 to 3 files were regenerated, with new fingerprints above. The format 6 level files are kept in `archive/format-6/`, and they are refused now. Nobody had broken a level.

## Rules

- Attack only the files in this repo. Don't touch my accounts, computers or email.
- Report findings privately to marc@twosecondsites.com. Please give me time to fix a bug before you post it.
- Security policy and scope: [.github/SECURITY.md](.github/SECURITY.md).
- Anyone who breaks a level gets their name here. There is no money prize.

## Copyright and use

Copyright (c) 2026 Marc-Corey Faustin. All rights reserved.

You may clone this repo to try the challenge and to report bugs. You may not republish this code or the challenge, in whole or in part, as your own work.

## Hall of fame

Nobody yet.
