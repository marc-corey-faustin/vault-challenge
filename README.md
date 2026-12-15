# Break-it challenge: Marc's post-quantum vault

I built a file vault from proven parts: Argon2id for the password, X-Wing (ML-KEM-768 + X25519) to lock each file, AES-256-GCM with one key per file, a 2-of-3 recovery split, and a decoy compartment that opens with a second password, and an ML-DSA-65 signature on every file. The code is in `vault/`. Try to break it.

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

Flag SHA-256: `0a600a971af78d4f21e0798ffd0e65da2887b3699e0b8a3a5a7d76a30c806811`

Check a flag: `python challenge/check.py flag 0a600a971af78d4f21e0798ffd0e65da2887b3699e0b8a3a5a7d76a30c806811 "FLAG{...}"`

## Level 2: spot the real compartment

`levels/level2/before/` and `levels/level2/after/` hold 20 vaults, each copied twice with 5 files added in between. For each vault, say which compartment (0 or 1) is real. Send one line per vault, like `vault-01 0`. Guessing gets 15 or more right only about 2% of the time, so 15 or more counts as a leak.

Answers SHA-256 (so you can check later that I didn't change them): `5bb3945410ebdc668b293c43a07d61465baf6b5bd318b66fbcd378f85a99ced1`

## Level 3: forge a file

`levels/level3/` is a vault whose real password is public: `level 3 password is public`. It holds `balance.txt`, which says `balance=1000`. Every file in the vault is signed with ML-DSA-65, and the signing key was thrown away. Change the files in `levels/level3/files/` so the vault opens `balance.txt` to anything else, with the original `vault.json`.

vault.json SHA-256: `5369d763c37ae9f3de228c266961914965e45c91405e709b81a0aa3476f48249`

Check it: `python challenge/check.py forge levels/level3 5369d763c37ae9f3de228c266961914965e45c91405e709b81a0aa3476f48249`

## Rules

- Attack only the files in this repo. Don't touch my accounts, computers or email.
- Report findings privately to marc@twosecondsites.com. Please give me time to fix a bug before you post it.
- Anyone who breaks a level gets their name here. There is no money prize.

## Hall of fame

Nobody yet.
