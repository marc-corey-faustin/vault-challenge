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
   add writes both slots with the same name and padded size, in random order, so two
   copies of the vault from different days don't show which slot is in use. Recovery
   rewrites both slots too. The decoy file has to be a believable file you give it.
6. Signatures: ML-DSA-65 signs both slots' public keys at setup, and a file list holding
   every locked file's SHA-256 and a counter after each add. Setup writes the signing key to
   a file you keep outside the vault. Adding refuses public keys that weren't signed, and
   opening refuses any file that isn't the listed version, so someone who can write to the
   vault folder can't swap in their own keys, their own file, or an older copy of a file.

Limits: a copy of the whole vault folder from an earlier day still opens; the command line
keeps the file list's fingerprint next to the signing key, so adding to an older copy is
refused. Every vault has exactly two compartments, so the decoy password hides which one is
real, not that a decoy exists. Recovery resets the password, not the keys: someone holding
an old vault.json and the old password can still open files.

Adding a file needs the public keys, the real slot's number and the signing key file, no
password. Keep the slot number and the signing key with your own settings, not next to the vault.

Usage:
  python vault.py init    VAULT_DIR SIGNING_KEY_FILE
  python vault.py add     VAULT_DIR FILE --slot N --key SIGNING_KEY_FILE --decoy DECOY_FILE [--name NAME]
  python vault.py open    VAULT_DIR NAME OUT_FILE
  python vault.py list    VAULT_DIR
  python vault.py recover VAULT_DIR
  python vault.py bench
"""
import argparse
import base64
import getpass
import hashlib
import json
import os
import re
import secrets
import stat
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

FORMAT = 4
# 404 to 762 ms for one unlock on Marc's Mac, still under a second.
DEFAULT_ARGON2 = {"memory_mib": 256, "passes": 3, "lanes": 1}
# vault.json is checked against these before any hashing, so an edited file can't make unlock hang.
ARGON2_LIMITS = {"memory_mib": (8, 1024), "passes": (1, 4), "lanes": (1, 4)}
SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
SLOTS = (0, 1)
SIG_LEN = 3309  # ML-DSA-65 signature size in bytes
MIN_SIZE = 1024  # files are padded to 1 KB, 2 KB, 4 KB, ... so sizes give little away
NAME_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
KEYS_CONTEXT = b"vault-v4 keys"
LIST_CONTEXT = b"vault-v4 file list"
MAX_JSON = 10_000_000  # bytes; vault.json and files.list are far smaller
MAX_FILE = 2 ** 30  # largest file the vault takes, 1 GiB
MAX_LOCKED = MAX_FILE + 8 + 1120 + 16  # padded file + length + X-Wing ciphertext + GCM tag


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text, validate=True)


def parse_json(raw):
    """json.loads that refuses repeated keys and NaN/Infinity instead of quietly accepting them."""
    def no_repeats(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("repeated key in a vault file")
        return dict(pairs)

    def no_constants(word):
        raise ValueError(f"{word} isn't allowed in a vault file")
    if len(raw) > MAX_JSON:
        raise ValueError("vault file is too big")
    try:
        return json.loads(raw, object_pairs_hook=no_repeats, parse_constant=no_constants)
    except RecursionError:
        raise ValueError("vault file is nested too deeply") from None


def open_folder(vault_dir, *parts):
    """Open a folder inside the vault without following symlinks on the way.

    Returns a folder handle; reads and writes go through it, so swapping a folder for a
    symlink halfway through can't send a write outside the vault.
    """
    try:
        fd = os.open(vault_dir, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        raise ValueError(f"{vault_dir} isn't a vault folder") from None
    try:
        for part in parts:
            try:
                new = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise ValueError(f"{part} is missing or is a symlink") from None
            os.close(fd)
            fd = new
        return fd
    except BaseException:
        os.close(fd)
        raise


def read_file(vault_dir, *parts, limit):
    """Read a regular file inside the vault, up to `limit` bytes. Anything else is refused."""
    folder = open_folder(vault_dir, *parts[:-1])
    try:
        try:
            fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
        except OSError:
            raise ValueError(f"{parts[-1]} is missing or isn't a regular file") from None
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ValueError(f"{parts[-1]} isn't a regular file")
            if info.st_size > limit:
                raise ValueError(f"{parts[-1]} is too big")
            with os.fdopen(fd, "rb") as f:
                fd = -1
                data = f.read(limit + 1)
        finally:
            if fd >= 0:
                os.close(fd)
        if len(data) > limit:
            raise ValueError(f"{parts[-1]} is too big")
        return data
    finally:
        os.close(folder)


def write_files(vault_dir, items):
    """Write each (path parts, data) to a new temp file in its folder, then rename them all.

    Every file is fully written before any rename, so an interruption can't leave a
    half-written file. A symlink planted at a target gets replaced, never followed, so nothing
    outside the vault can be overwritten.
    """
    staged = []
    try:
        for parts, data in items:
            folder = open_folder(vault_dir, *parts[:-1])
            tmp = f".tmp-{secrets.token_hex(8)}"
            staged.append((folder, tmp, parts[-1]))
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600,
                         dir_fd=folder)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        for folder, tmp, target in staged:
            try:
                if stat.S_ISDIR(os.stat(target, dir_fd=folder, follow_symlinks=False).st_mode):
                    raise ValueError(f"{target} is a folder, not a file")
            except FileNotFoundError:
                pass
        for folder, tmp, target in staged:
            os.replace(tmp, target, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        for folder, tmp, _ in staged:
            try:
                os.unlink(tmp, dir_fd=folder)
            except OSError:
                pass
        raise
    finally:
        for folder, _, _ in staged:
            os.close(folder)


def write_file(vault_dir, *parts, data):
    write_files(vault_dir, [(parts, data)])


def check_settings(settings):
    if not isinstance(settings, dict) or not isinstance(settings.get("salt"), str):
        raise ValueError("Argon2 settings are malformed")
    for field, (low, high) in ARGON2_LIMITS.items():
        value = settings.get(field)
        if type(value) is not int or not low <= value <= high:
            raise ValueError(f"Argon2 setting {field} is out of range")
    if len(unb64(settings["salt"])) != 16:
        raise ValueError("Argon2 salt must be 16 bytes")


def password_key(password, settings):
    """Layer 1: the slow password lock. Both slots share one salt, so one unlock costs one run."""
    check_settings(settings)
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


def keys_message(header):
    """What the keys signature covers: the settings and both slots' public keys."""
    return json.dumps({"format": header["format"], "argon2": header["argon2"],
                       "sign_public": header["sign_public"],
                       "slots": [{"mlkem_public": s["mlkem_public"],
                                  "x25519_public": s["x25519_public"]} for s in header["slots"]]},
                      sort_keys=True).encode()


def check_keys(header):
    """Refuse a vault.json whose public keys weren't signed at setup. Returns the signing public key.

    Without this, someone who can edit vault.json could swap in their own public keys and read
    every file added afterwards.
    """
    if not (isinstance(header, dict) and isinstance(header.get("slots"), list)
            and len(header["slots"]) == len(SLOTS) and isinstance(header.get("argon2"), dict)
            and all(isinstance(header.get(k), str) for k in ("sign_public", "keys_signature"))
            and all(isinstance(s, dict) and all(isinstance(s.get(k), str) for k in
                    ("mlkem_public", "x25519_public", "locked_keys", "recovery_locked_keys"))
                    for s in header["slots"])):
        raise ValueError("vault.json is malformed")
    try:
        public = mldsa.MLDSA65PublicKey.from_public_bytes(unb64(header["sign_public"]))
        public.verify(unb64(header["keys_signature"]), keys_message(header), KEYS_CONTEXT)
    except (InvalidSignature, KeyError, TypeError, ValueError):
        raise ValueError("vault.json's public keys aren't signed by this vault's signing key") from None
    if header.get("format") != FORMAT or len(header.get("slots", [])) != len(SLOTS):
        raise ValueError("unknown vault format")
    return public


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
    write_file(vault_dir, "vault.json", data=(json.dumps(header, indent=2) + "\n").encode())


def load_header(vault_dir):
    return parse_json(read_file(vault_dir, "vault.json", limit=MAX_JSON))


def read_list(vault_dir, public):
    """The signed file list: a counter and, for each name, the SHA-256 of both slots' files.

    Returns (list, its fingerprint).
    """
    blob = read_file(vault_dir, "files.list", limit=SIG_LEN + MAX_JSON)
    try:
        public.verify(blob[:SIG_LEN], blob[SIG_LEN:], LIST_CONTEXT)
    except InvalidSignature:
        raise ValueError("the file list isn't signed by this vault's signing key") from None
    file_list = parse_json(blob[SIG_LEN:])
    if not (isinstance(file_list, dict) and type(file_list.get("counter")) is int
            and isinstance(file_list.get("files"), dict)):
        raise ValueError("files.list is malformed")
    for name, hashes in file_list["files"].items():
        check_name(name)
        if not (isinstance(hashes, list) and len(hashes) == len(SLOTS)
                and all(isinstance(h, str) for h in hashes)):
            raise ValueError("files.list is malformed")
    return file_list, hashlib.sha256(blob[SIG_LEN:]).hexdigest()


def write_list(vault_dir, signing_key, file_list):
    """Sign and save the file list. Returns its fingerprint, to keep next to the signing key."""
    data = json.dumps(file_list, sort_keys=True).encode()
    write_file(vault_dir, "files.list", data=signing_key.sign(data, LIST_CONTEXT) + data)
    return hashlib.sha256(data).hexdigest()


def check_name(name):
    if not isinstance(name, str) or not NAME_OK.fullmatch(name):
        raise ValueError(f"bad file name: {name!r} (use letters, digits, . _ - and up to 100 characters)")
    return name


def init(vault_dir, password, decoy_password, settings=DEFAULT_ARGON2):
    """Make a vault. Returns (real slot number, 3 recovery shares, 32-byte signing key seed)."""
    if password == decoy_password:
        raise ValueError("the real and decoy passwords must be different")
    vault_dir = Path(vault_dir)
    vault_dir.mkdir(parents=True, exist_ok=True)
    top = open_folder(vault_dir)
    try:
        try:
            os.mkdir("files", 0o700, dir_fd=top)  # refuses an existing folder or planted symlink
        except FileExistsError:
            raise ValueError(f"{vault_dir} already has a vault") from None
        files = os.open("files", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=top)
        try:
            for n in SLOTS:
                os.mkdir(str(n), 0o700, dir_fd=files)
        finally:
            os.close(files)
    finally:
        os.close(top)
    signing_key = mldsa.MLDSA65PrivateKey.generate()
    header = {"format": FORMAT, "argon2": dict(settings, salt=b64(os.urandom(16))),
              "sign_public": b64(signing_key.public_key().public_bytes_raw()), "slots": []}
    check_settings(header["argon2"])
    secrets_by_slot = []
    for _ in SLOTS:
        mlkem_key = mlkem.MLKEM768PrivateKey.generate()
        x_key = x25519.X25519PrivateKey.generate()
        header["slots"].append({
            "mlkem_public": b64(mlkem_key.public_key().public_bytes_raw()),
            "x25519_public": b64(x_key.public_key().public_bytes_raw()),
        })
        secrets_by_slot.append(mlkem_key.private_bytes_raw() + x_key.private_bytes_raw())
    header["keys_signature"] = b64(signing_key.sign(keys_message(header), KEYS_CONTEXT))
    real = secrets.randbelow(2)
    recovery_keys = [os.urandom(32), os.urandom(32)]  # the decoy's is thrown away
    for n in SLOTS:
        pw = password if n == real else decoy_password
        slot = header["slots"][n]
        slot["locked_keys"] = lock_keys(password_key(pw, header["argon2"]),
                                        secrets_by_slot[n], header, n)
        slot["recovery_locked_keys"] = lock_keys(recovery_keys[n], secrets_by_slot[n], header, n)
    save_header(vault_dir, header)
    write_list(vault_dir, signing_key, {"counter": 0, "files": {}})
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
    return b"vault-v4|file|" + check_name(name).encode()


def padded_size(n):
    size = MIN_SIZE
    while size < n:
        size *= 2
    return size


def pad(data, size):
    """8-byte length, the data, then zeros up to `size`, so both slots' files match in size."""
    return len(data).to_bytes(8, "big") + data + bytes(size - len(data))


def unpad(blob):
    length = int.from_bytes(blob[:8], "big")
    if length > len(blob) - 8:
        raise ValueError("bad padding")
    return blob[8:8 + length]


def add(vault_dir, data, name, slot, signing_seed, decoy_data, last_list=None):
    """Lock `data` into the real slot and `decoy_data` into the other.

    The decoy has to be a believable file of your own: random bytes would give it away the
    moment someone opens it. Both get the same name and padded size, are written in random
    order, and both are recorded in the signed file list. Needs the signing key seed, not the
    password.

    `last_list` is the fingerprint add() returned last time (the command line keeps it next to
    the signing key). If given, an older file list put back into the vault is refused instead
    of being signed again. Returns the new fingerprint.
    """
    name = check_name(name)
    if slot not in SLOTS:
        raise ValueError("slot must be 0 or 1")
    if max(len(data), len(decoy_data)) > MAX_FILE:
        raise ValueError("files over 1 GiB aren't supported")
    if padded_size(len(data)) != padded_size(len(decoy_data)):
        raise ValueError("the real and decoy files are too different in size: they must pad to "
                         f"the same size ({padded_size(len(data))} vs {padded_size(len(decoy_data))} bytes)")
    header = load_header(vault_dir)
    public = check_keys(header)
    signing_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(signing_seed)
    if signing_key.public_key().public_bytes_raw() != public.public_bytes_raw():
        raise ValueError("this signing key doesn't belong to this vault")
    file_list, fingerprint = read_list(vault_dir, public)
    if last_list is not None and fingerprint != last_list:
        raise ValueError("files.list isn't the one from your last add: someone may have put back "
                         "an older copy")
    for other in file_list["files"]:
        if other != name and other.casefold() == name.casefold():
            raise ValueError(f"{name} clashes with {other} on disks that ignore upper/lower case")
    size = padded_size(len(data))
    contents = {slot: data, 1 - slot: decoy_data}
    order = list(SLOTS)
    secrets.SystemRandom().shuffle(order)
    locked = {n: SUITE.encrypt(pad(contents[n], size), public_key(header, n), info=file_label(name))
              for n in order}
    write_files(vault_dir, [(("files", str(n), f"{name}.locked"), locked[n]) for n in order])
    hashes = {n: hashlib.sha256(locked[n]).hexdigest() for n in SLOTS}
    file_list["files"][name] = [hashes[n] for n in SLOTS]
    file_list["counter"] += 1
    return write_list(vault_dir, signing_key, file_list)


def open_locked(vault_dir, header, public, n, key, name):
    """Open one file: both slots' copies must be the exact versions in the signed file list.

    Both slots are read and checked every time, whichever password was used, so access times
    and a tampered copy in one slot don't show which slot is real. Only this slot is decrypted.
    """
    listed = read_list(vault_dir, public)[0]["files"].get(name)
    copies = [read_file(vault_dir, "files", str(m), f"{name}.locked", limit=MAX_LOCKED)
              if listed is not None else b"" for m in SLOTS]
    if listed is None or any(hashlib.sha256(copies[m]).hexdigest() != listed[m] for m in SLOTS):
        raise ValueError(f"{name} isn't the version in the vault's signed file list")
    return unpad(SUITE.decrypt(copies[n], key, info=file_label(name)))


def open_file(vault_dir, name, password, header=None):
    """The real password returns the real file, the decoy password the decoy file."""
    name = check_name(name)
    header = header if header is not None else load_header(vault_dir)
    public = check_keys(header)
    n, key = unlock(header, password)
    return open_locked(vault_dir, header, public, n, key, name)


def list_files(vault_dir, password):
    """Names from the signed file list, so a deleted file still shows up (and then won't open).

    Needs either password: unlocking proves vault.json's signing key is the vault's own, so a
    swapped-in key and file list can't fake the listing.
    """
    header = load_header(vault_dir)
    public = check_keys(header)
    unlock(header, password)
    return sorted(read_list(vault_dir, public)[0]["files"])


def recover(vault_dir, shares, new_password, decoy_password):
    """Use 2 of the 3 shares to set a new real password.

    Asks for the decoy password too, because both slots' locked keys are rewritten: changing
    only the real one would show which slot is real to anyone with copies from before and after.
    Fewer than 2 shares raise MnemonicError. Shares from another vault raise ValueError.
    """
    if new_password == decoy_password:
        raise ValueError("the new password can't be the decoy password")
    header = load_header(vault_dir)
    check_keys(header)
    n, secret = find_slot(shamir_mnemonic.combine_mnemonics(shares),
                          "recovery_locked_keys", header)
    decoy_key = password_key(decoy_password, header["argon2"])
    try:
        decoy_secret = unlock_keys(decoy_key, header["slots"][1 - n]["locked_keys"], header, 1 - n)
    except Exception:
        raise ValueError("that isn't the decoy password") from None
    header["slots"][n]["locked_keys"] = lock_keys(password_key(new_password, header["argon2"]),
                                                  secret, header, n)
    header["slots"][1 - n]["locked_keys"] = lock_keys(decoy_key, decoy_secret, header, 1 - n)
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


def bench(runs=5, size=100_000):
    """Time each step and size each file, median of `runs`."""
    password, decoy = "correct horse battery staple", "decoy password"
    data = os.urandom(size)
    with tempfile.TemporaryDirectory() as tmp:
        real, shares, seed = init(tmp, password, decoy)
        header = load_header(tmp)
        sign_public = check_keys(header)
        _, priv = unlock(header, password)
        add(tmp, data, "x", real, seed, os.urandom(size))
        locked = (Path(tmp) / "files" / str(real) / "x.locked").read_bytes()
        real_ms, decoy_ms = alternate_ms(lambda: unlock(header, password),
                                         lambda: unlock(header, decoy), runs)
        rows = [
            ("Unlock the vault (Argon2id 256 MiB, 3 passes)", real_ms),
            ("Unlock with the decoy password (timed taking turns with the real one)", decoy_ms),
            (f"Add one {size // 1000} KB file (both slots, encrypted and signed)",
             median_ms(lambda: add(tmp, data, "x", real, seed, os.urandom(size)), runs)),
            (f"Open one {size // 1000} KB file (check signed list, decrypt; password not included)",
             median_ms(lambda: open_locked(tmp, header, sign_public, real, priv, "x"), runs)),
            ("Recover with 2 of 3 shares and set a new password (both slots rewritten)",
             median_ms(lambda: recover(tmp, shares[:2], password, decoy), runs)),
        ]
    print(f"| Step | Median of {runs} |\n|---|---|")
    for label, ms in rows:
        print(f"| {label} | {ms:.2f} ms |")
    print(f"\nLocked file size for a {size // 1000} KB file: {len(locked):,} bytes (padded to "
          f"{padded_size(size):,} + 8-byte length + X-Wing ciphertext "
          f"{hpke.KEM.MLKEM768_X25519.enc_length()} + 16-byte GCM tag), stored once per slot.")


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
    p.add_argument("--decoy", required=True,
                   help="a believable file of yours for the decoy slot, close in size")
    p.add_argument("--name")
    p = sub.add_parser("open")
    p.add_argument("vault")
    p.add_argument("name")
    p.add_argument("out")
    sub.add_parser("list").add_argument("vault")
    sub.add_parser("recover").add_argument("vault")
    sub.add_parser("bench")
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, OSError, shamir_mnemonic.MnemonicError) as e:
        sys.exit(f"Stopped: {e}")


def run(args):
    if args.cmd == "init":
        key_file = Path(args.signing_key_file)
        if key_file.exists():
            sys.exit(f"{key_file} already exists.")
        real, shares, seed = init(args.vault, ask_password(confirm=True),
                                  ask_password("Decoy password: ", confirm=True))
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(b64(seed) + "\n")
        print(f"Vault made in {args.vault}")
        print(f"Signing key saved to {key_file}. Anyone with it can add files, so keep it private.\n")
        print(f"Real slot number: {real}. Use it with add --slot. Keep it with your own")
        print("settings, not next to the vault, because it says which slot is real.\n")
        print("Recovery shares. Write each one down and keep them in 3 different places.")
        print("Any 2 can reset your real password and can open your real files, so guard them")
        print("like your password. They are shown only this once.\n")
        for i, share in enumerate(shares, 1):
            print(f"Share {i}:\n{share}\n")
    elif args.cmd == "add":
        name = args.name or Path(args.file).name
        decoy = Path(args.decoy).read_bytes()
        seed = unb64(Path(args.key).read_text().strip())
        state = Path(args.key + ".list")  # fingerprint of the file list after your last add
        last = state.read_text().strip() if state.exists() else None
        new = add(args.vault, Path(args.file).read_bytes(), name, args.slot, seed, decoy, last)
        state.write_text(new + "\n")
        print(f"Locked {name}")
    elif args.cmd == "open":
        try:
            data = open_file(args.vault, args.name, ask_password())
        except Exception:
            sys.exit("Couldn't open it: wrong password, a changed or older copy of the file, "
                     "or the vault was changed.")
        Path(args.out).write_bytes(data)
        print(f"Opened {args.name} to {args.out}")
    elif args.cmd == "recover":
        shares = [input(f"Paste share {i}: ").strip() for i in (1, 2)]
        recover(args.vault, shares, ask_password("New password: ", confirm=True),
                ask_password("Decoy password: "))
        print("New password set. Your shares and decoy password still work.")
    elif args.cmd == "list":
        try:
            print("\n".join(list_files(args.vault, ask_password())))
        except Exception:
            sys.exit("Couldn't list it: wrong password, or the vault was changed.")
    else:
        bench()


if __name__ == "__main__":
    main()
