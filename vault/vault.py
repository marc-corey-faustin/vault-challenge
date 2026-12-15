"""Vault: a password lock, two key locks at once, one key per file, recovery, a decoy and signatures.

Layers:
1. Password lock: Argon2id turns the password into a key. That key unlocks a set of private
   keys, which are stored locked with AES-256-GCM.
2. Two key locks at once: every file is locked to a public key with HPKE using
   ML-KEM-768 + X25519 (X-Wing), from the pyca cryptography library. Breaking a file means
   breaking both ML-KEM-768 and X25519.
3. One key per file: HPKE makes a fresh AES-256-GCM key for every file. The file's name is
   bound in, so a locked file can't be renamed or swapped for another one.
4. Recovery: at setup the vault makes a random recovery key and splits it into 3 word lists
   (SLIP-39, Trezor's shamir-mnemonic library). Any 2 of them reset the real password.
5. Decoy: the vault has two compartments (slots) that look the same. The real password opens
   one, the decoy password opens the other. Nothing in the files says which is real. Every
   add writes both slots with the same name and the same size, in random order, so two
   copies of the vault from different days don't show which slot is in use.
6. Signatures: every locked file is signed with ML-DSA-65. Setup writes the signing key to a
   file you keep outside the vault. Opening refuses any file without a valid signature, so
   someone who can write to the vault folder can't swap in a file of their own.

Adding a file needs the public keys, the real slot's number and the signing key file, no
password. Keep the slot number and the signing key with your own settings, not next to the vault.

Usage:
  python vault.py init    VAULT_DIR SIGNING_KEY_FILE
  python vault.py add     VAULT_DIR FILE --slot N --key SIGNING_KEY_FILE [--decoy DECOY_FILE] [--name NAME]
  python vault.py open    VAULT_DIR NAME OUT_FILE
  python vault.py list    VAULT_DIR
  python vault.py recover VAULT_DIR
  python vault.py bench
"""
import argparse
import base64
import getpass
import json
import os
import secrets
import statistics
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives import hpke
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import shamir_mnemonic

FORMAT = 3
# 426 to 762 ms for one unlock on Marc's Mac (steps 2 and 3), still under a second.
DEFAULT_ARGON2 = {"memory_mib": 256, "passes": 3, "lanes": 1}
SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
SLOTS = (0, 1)
SIG_LEN = 3309  # ML-DSA-65 signature size in bytes


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text)


def password_key(password, settings):
    """Layer 1: the slow password lock. Both slots share one salt, so one unlock costs one run."""
    kdf = Argon2id(salt=unb64(settings["salt"]), length=32, iterations=settings["passes"],
                   lanes=settings["lanes"], memory_cost=settings["memory_mib"] * 1024)
    return kdf.derive(password.encode())


def keys_label(header, n):
    """Bind a slot's locked keys to its public keys, its number and the settings."""
    slot = header["slots"][n]
    return json.dumps({"format": header["format"], "argon2": header["argon2"], "slot": n,
                       "sign_public": header["sign_public"],
                       "mlkem_public": slot["mlkem_public"],
                       "x25519_public": slot["x25519_public"]}, sort_keys=True).encode()


def lock_keys(key, secret, header, n):
    nonce = os.urandom(12)
    return b64(nonce + AESGCM(key).encrypt(nonce, secret, keys_label(header, n)))


def unlock_keys(key, locked, header, n):
    """A wrong key or an edited vault.json raises InvalidTag."""
    blob = unb64(locked)
    return AESGCM(key).decrypt(blob[:12], blob[12:], keys_label(header, n))


def find_slot(key, field, header):
    """Return (slot number, secret) for the slot this key opens. Tries both slots every time."""
    found = None
    for n in SLOTS:
        try:
            secret = unlock_keys(key, header["slots"][n][field], header, n)
            found = (n, secret)
        except Exception:
            pass
    if found is None:
        raise ValueError("wrong password or recovery shares, or the vault was changed")
    return found


def save_header(vault_dir, header):
    tmp = Path(vault_dir) / "vault.json.tmp"
    tmp.write_text(json.dumps(header, indent=2) + "\n")
    os.replace(tmp, Path(vault_dir) / "vault.json")


def load_header(vault_dir):
    return json.loads((Path(vault_dir) / "vault.json").read_text())


def check_name(name):
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise ValueError(f"bad file name: {name!r}")
    return name


def init(vault_dir, password, decoy_password, settings=DEFAULT_ARGON2):
    """Make a vault. Returns (real slot number, 3 recovery shares, 32-byte signing key seed)."""
    if password == decoy_password:
        raise ValueError("the real and decoy passwords must be different")
    vault_dir = Path(vault_dir)
    if (vault_dir / "vault.json").exists():
        raise FileExistsError(f"{vault_dir} already has a vault")
    signing_key = mldsa.MLDSA65PrivateKey.generate()
    header = {"format": FORMAT, "argon2": dict(settings, salt=b64(os.urandom(16))),
              "sign_public": b64(signing_key.public_key().public_bytes_raw()), "slots": []}
    secrets_by_slot = []
    for _ in SLOTS:
        mlkem_key = mlkem.MLKEM768PrivateKey.generate()
        x_key = x25519.X25519PrivateKey.generate()
        header["slots"].append({
            "mlkem_public": b64(mlkem_key.public_key().public_bytes_raw()),
            "x25519_public": b64(x_key.public_key().public_bytes_raw()),
        })
        secrets_by_slot.append(mlkem_key.private_bytes_raw() + x_key.private_bytes_raw())
    real = secrets.randbelow(2)
    recovery_keys = [os.urandom(32), os.urandom(32)]  # the decoy's is thrown away
    for n in SLOTS:
        pw = password if n == real else decoy_password
        slot = header["slots"][n]
        slot["locked_keys"] = lock_keys(password_key(pw, header["argon2"]),
                                        secrets_by_slot[n], header, n)
        slot["recovery_locked_keys"] = lock_keys(recovery_keys[n], secrets_by_slot[n], header, n)
        (vault_dir / "files" / str(n)).mkdir(parents=True, exist_ok=True)
    save_header(vault_dir, header)
    shares = shamir_mnemonic.generate_mnemonics(1, [(2, 3)], recovery_keys[real])[0]
    return real, shares, signing_key.private_bytes_raw()


def public_key(header, n):
    slot = header["slots"][n]
    return hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(unb64(slot["mlkem_public"])),
        x25519.X25519PublicKey.from_public_bytes(unb64(slot["x25519_public"])))


def private_key(secret):
    return hpke.MLKEM768X25519PrivateKey(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(secret[:64]),
        x25519.X25519PrivateKey.from_private_bytes(secret[64:]))


def unlock(header, password):
    """Return (slot number, private key) for the slot this password opens."""
    n, secret = find_slot(password_key(password, header["argon2"]), "locked_keys", header)
    return n, private_key(secret)


def file_label(name):
    return b"vault-v3|file|" + name.encode()


def signed_message(n, name, locked):
    """What gets signed: the slot, the file name and the locked bytes."""
    return b"vault-v3|sign|" + str(n).encode() + b"|" + name.encode() + b"|" + locked


def pad(data, size):
    """8-byte length, the data, then zeros up to `size`, so both slots' files match in size."""
    return len(data).to_bytes(8, "big") + data + bytes(size - len(data))


def unpad(blob):
    return blob[8:8 + int.from_bytes(blob[:8], "big")]


def add(vault_dir, data, name, slot, signing_seed, decoy_data=None):
    """Lock `data` into the real slot and `decoy_data` (random bytes by default) into the other.

    Both get the same name and size, are signed, and are written in random order.
    Needs the signing key seed, not the password.
    """
    name = check_name(name)
    if slot not in SLOTS:
        raise ValueError("slot must be 0 or 1")
    if decoy_data is None:
        decoy_data = os.urandom(len(data))
    header = load_header(vault_dir)
    signing_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(signing_seed)
    if b64(signing_key.public_key().public_bytes_raw()) != header["sign_public"]:
        raise ValueError("this signing key doesn't belong to this vault")
    size = max(len(data), len(decoy_data))
    contents = {slot: data, 1 - slot: decoy_data}
    order = list(SLOTS)
    secrets.SystemRandom().shuffle(order)
    for n in order:
        locked = SUITE.encrypt(pad(contents[n], size), public_key(header, n), info=file_label(name))
        signature = signing_key.sign(signed_message(n, name, locked))
        (Path(vault_dir) / "files" / str(n) / f"{name}.locked").write_bytes(signature + locked)


def open_file(vault_dir, name, password):
    """The real password returns the real file, the decoy password the decoy file."""
    name = check_name(name)
    header = load_header(vault_dir)
    n, key = unlock(header, password)
    blob = (Path(vault_dir) / "files" / str(n) / f"{name}.locked").read_bytes()
    signature, locked = blob[:SIG_LEN], blob[SIG_LEN:]
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(unb64(header["sign_public"])).verify(
            signature, signed_message(n, name, locked))
    except InvalidSignature:
        raise ValueError(f"{name} isn't signed by this vault's signing key") from None
    return unpad(SUITE.decrypt(locked, key, info=file_label(name)))


def list_files(vault_dir):
    return sorted(p.name[:-len(".locked")]
                  for p in (Path(vault_dir) / "files" / "0").glob("*.locked"))


def recover(vault_dir, shares, new_password):
    """Use 2 of the 3 shares to set a new real password. The decoy password keeps working.

    Fewer than 2 shares raise MnemonicError. Shares from another vault raise ValueError.
    """
    header = load_header(vault_dir)
    n, secret = find_slot(shamir_mnemonic.combine_mnemonics(shares),
                          "recovery_locked_keys", header)
    key = password_key(new_password, header["argon2"])
    try:
        unlock_keys(key, header["slots"][1 - n]["locked_keys"], header, 1 - n)
    except Exception:
        pass
    else:
        raise ValueError("the new password can't be the decoy password")
    header["slots"][n]["locked_keys"] = lock_keys(key, secret, header, n)
    save_header(vault_dir, header)


def median_ms(fn, runs):
    times = []
    for _ in range(runs):
        t = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t) * 1000)
    return statistics.median(times)


def alternate_ms(fn_a, fn_b, runs):
    """Time two steps taking turns, so a slow stretch on the computer hits both the same."""
    a, b = [], []
    for i in range(runs):
        for fn, times in ((fn_a, a), (fn_b, b)) if i % 2 == 0 else ((fn_b, b), (fn_a, a)):
            t = time.perf_counter()
            fn()
            times.append((time.perf_counter() - t) * 1000)
    return statistics.median(a), statistics.median(b)


def open_signed(vault_dir, header, n, key, name="x"):
    """Open step without the password lock: check the signature, then decrypt."""
    blob = (Path(vault_dir) / "files" / str(n) / f"{name}.locked").read_bytes()
    mldsa.MLDSA65PublicKey.from_public_bytes(unb64(header["sign_public"])).verify(
        blob[:SIG_LEN], signed_message(n, name, blob[SIG_LEN:]))
    return unpad(SUITE.decrypt(blob[SIG_LEN:], key, info=file_label(name)))


def bench(runs=5, size=100_000):
    """Time each step and size each file, median of `runs`."""
    password, decoy = "correct horse battery staple", "decoy password"
    data = os.urandom(size)
    with tempfile.TemporaryDirectory() as tmp:
        real, shares, seed = init(tmp, password, decoy)
        header = load_header(tmp)
        pub = public_key(header, real)
        _, priv = unlock(header, password)
        locked = SUITE.encrypt(pad(data, size), pub, info=file_label("x"))
        real_ms, decoy_ms = alternate_ms(lambda: unlock(header, password),
                                         lambda: unlock(header, decoy), runs)
        rows = [
            ("Unlock the vault (Argon2id 256 MiB, 3 passes)", real_ms),
            ("Unlock with the decoy password (timed taking turns with the real one)", decoy_ms),
            (f"Add one {size // 1000} KB file (both slots, encrypted and signed)",
             median_ms(lambda: add(tmp, data, "x", real, seed), runs)),
            (f"Open one {size // 1000} KB file (check signature, decrypt; password not included)",
             median_ms(lambda: open_signed(tmp, header, real, priv), runs)),
            ("Recover with 2 of 3 shares and set a new password",
             median_ms(lambda: recover(tmp, shares[:2], password), runs)),
        ]
    print(f"| Step | Median of {runs} |\n|---|---|")
    for label, ms in rows:
        print(f"| {label} | {ms:.2f} ms |")
    print(f"\nExtra bytes per locked file: {len(locked) - size + SIG_LEN} (ML-DSA-65 signature "
          f"{SIG_LEN} + X-Wing ciphertext {hpke.KEM.MLKEM768_X25519.enc_length()} + 8-byte length "
          f"+ 16-byte GCM tag), and every file is stored twice, once per slot.")


def ask_password(prompt="Vault password: ", confirm=False):
    password = getpass.getpass(prompt)
    if confirm and getpass.getpass("Same password again: ") != password:
        sys.exit("Passwords don't match.")
    return password


def main():
    parser = argparse.ArgumentParser(description="Vault: Argon2id + X-Wing + one key per file.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("vault")
    p.add_argument("signing_key_file", help="where to save the signing key, outside the vault")
    p = sub.add_parser("add")
    p.add_argument("vault")
    p.add_argument("file")
    p.add_argument("--slot", type=int, required=True, help="the real slot number from init")
    p.add_argument("--key", required=True, help="the signing key file from init")
    p.add_argument("--decoy", help="file to put in the decoy slot (default: random bytes)")
    p.add_argument("--name")
    p = sub.add_parser("open")
    p.add_argument("vault")
    p.add_argument("name")
    p.add_argument("out")
    sub.add_parser("list").add_argument("vault")
    sub.add_parser("recover").add_argument("vault")
    sub.add_parser("bench")
    args = parser.parse_args()

    if args.cmd == "init":
        key_file = Path(args.signing_key_file)
        if key_file.exists():
            sys.exit(f"{key_file} already exists.")
        real, shares, seed = init(args.vault, ask_password(confirm=True),
                                  ask_password("Decoy password: ", confirm=True))
        key_file.write_text(b64(seed) + "\n")
        key_file.chmod(0o600)
        print(f"Vault made in {args.vault}")
        print(f"Signing key saved to {key_file}. Anyone with it can add files, so keep it private.\n")
        print(f"Real slot number: {real}. Use it with add --slot. Keep it with your own")
        print("settings, not next to the vault, because it says which slot is real.\n")
        print("Recovery shares. Write each one down and keep them in 3 different places.")
        print("Any 2 can reset your real password. They are shown only this once.\n")
        for i, share in enumerate(shares, 1):
            print(f"Share {i}:\n{share}\n")
    elif args.cmd == "add":
        name = args.name or Path(args.file).name
        decoy = Path(args.decoy).read_bytes() if args.decoy else None
        seed = unb64(Path(args.key).read_text().strip())
        add(args.vault, Path(args.file).read_bytes(), name, args.slot, seed, decoy)
        print(f"Locked {name}")
    elif args.cmd == "open":
        try:
            data = open_file(args.vault, args.name, ask_password())
        except Exception:
            sys.exit("Couldn't open it: wrong password, an unsigned or changed file, or the "
                     "vault was changed.")
        Path(args.out).write_bytes(data)
        print(f"Opened {args.name} to {args.out}")
    elif args.cmd == "recover":
        shares = [input(f"Paste share {i}: ").strip() for i in (1, 2)]
        try:
            recover(args.vault, shares, ask_password("New password: ", confirm=True))
        except Exception:
            sys.exit("Couldn't recover: the shares are wrong, from another vault, or the new "
                     "password matches the decoy password.")
        print("New password set. Your shares and decoy password still work.")
    elif args.cmd == "list":
        print("\n".join(list_files(args.vault)))
    else:
        bench()


if __name__ == "__main__":
    main()
