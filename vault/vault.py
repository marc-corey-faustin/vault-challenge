"""Vault: a password lock, two key locks at once, one key per file, recovery, a decoy and signatures.

Layers:
1. Password lock: Argon2id turns the password into a key. That key unlocks a set of private
   keys, which are stored locked with AES-256-GCM. The command line makes both passwords for
   you (8 random words each, 80 bits), because a made-up password is the easiest way in.
2. Two key locks at once: every file is locked to a public key with HPKE using
   ML-KEM-768 + X25519 (X-Wing), from the pyca cryptography library. Breaking a file means
   breaking both ML-KEM-768 and X25519.
3. One key per file: HPKE makes a fresh AES-256-GCM key for every file. The file's name is
   bound in, so a locked file can't be renamed or swapped for another one.
   Hidden names: on disk and in the file list a file goes by a random-looking id, made from
   its name with a key that's locked inside both slots. The name itself is stored locked
   with that key and padded to 100 bytes, so without a password the names and their lengths
   don't show.
4. Recovery: at setup the vault makes a random recovery key and splits it into 3 word lists
   (SLIP-39, Trezor's shamir-mnemonic library). Any 2 of them reset the real password.
5. Decoy: the vault has two compartments (slots) that look the same. The real password opens
   one, the decoy password opens the other. Nothing in the files says which is real. Every
   add writes both slots with the same name and padded size, in random order, so two
   copies of the vault from different days don't show which slot is in use. Recovery
   rewrites both slots too. The decoy file has to be a believable file you give it.
   One-password vaults: `init --one-password` locks the second slot with a random key that
   is thrown away, and adds without --decoy fill it with an empty file padded to the same
   size. On disk that looks the same as a vault with a decoy password, so having the vault
   doesn't show whether you hold a second password.
6. Signatures: ML-DSA-65 signs both slots' public keys at setup, and a file list holding
   every locked file's SHA-256 and a counter after each add. The signing key is locked inside
   both slots, next to their other keys, so there is no key file to steal and no slot number
   to type. Adding asks for a password and puts your file in the slot that password opens.
   Adding refuses public keys that weren't signed, and opening refuses any file that isn't
   the listed version, so someone who can write to the vault folder but has no password can't
   swap in their own keys, their own file, or an older copy of a file.
7. Older copies: this computer remembers the file list's fingerprint after every add (in
   ~/.vault-state). Adding, opening and listing refuse a vault whose list isn't that one, so an
   older copy of the whole folder doesn't open here. `trust` accepts the current copy on purpose.

Limits: on a computer that has never seen the vault, an older copy of the whole folder still
opens. Every vault has exactly two slots, so anyone who knows the vault knows a second slot
exists; they can't tell from the files whether anyone has its password. Recovery resets the
password, not the keys: someone holding an old vault.json and the old password can still
open files. Either password can add files,
so a person you give the decoy password to can add or replace files in both compartments.
They can also re-sign a damaged vault.json with the shared signing key, so the real password
and recovery can stop working. They still can't read the real ones. Anyone with write access
can delete or corrupt the vault, so keep backups if availability matters.
Add with the real password: the password you type decides which compartment gets your file.

Usage:
  python vault.py init    VAULT_DIR [--one-password]
  python vault.py add     VAULT_DIR FILE [--decoy DECOY_FILE] [--name NAME]
  python vault.py open    VAULT_DIR NAME OUT_FILE     (OUT_FILE - prints the file instead of saving it)
  python vault.py list    VAULT_DIR
  python vault.py recover VAULT_DIR
  python vault.py trust   VAULT_DIR
  python vault.py bench
"""
import argparse
import base64
import getpass
import hashlib
import hmac
import json
import math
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
from shamir_mnemonic.wordlist import WORDLIST

FORMAT = 7
# 404 to 762 ms for one unlock on Marc's Mac, still under a second.
DEFAULT_ARGON2 = {"memory_mib": 256, "passes": 3, "lanes": 1}
# vault.json is checked against these before any hashing, so an edited file can't make unlock hang.
ARGON2_LIMITS = {"memory_mib": (8, 1024), "passes": (1, 4), "lanes": (1, 4)}
SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
SLOTS = (0, 1)
SIG_LEN = 3309  # ML-DSA-65 signature size in bytes
MIN_SIZE = 1024  # files are padded to 1 KB, 2 KB, 4 KB, ... so sizes give little away
NAME_OK = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")
NAME_MAX = 100  # names are padded to this many bytes before they're locked
ID_OK = re.compile(r"[0-9a-f]{32}")
KEYS_CONTEXT = b"vault-v7 keys"
LIST_CONTEXT = b"vault-v7 file list"
SECRET_LEN = 64 + 32 + 32 + 32  # ML-KEM seed, X25519 key, ML-DSA seed, name key
PASSWORD_WORDS = 8  # 8 words from a 1,024-word list is 80 bits
MAX_JSON = 10_000_000  # bytes; vault.json and files.list are far smaller
MAX_DEPTH = 200  # nested arrays/objects; Python 3.15's JSON decoder no longer raises on these
MAX_FILE = 2 ** 30  # largest file the vault takes, 1 GiB
MAX_LOCKED = MAX_FILE + 8 + 1120 + 16  # padded file + length + X-Wing ciphertext + GCM tag


def b64(data):
    return base64.b64encode(data).decode()


def unb64(text):
    return base64.b64decode(text, validate=True)


def check_depth(value):
    """Refuse deeply nested JSON without relying on the decoder's recursion limit."""
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > MAX_DEPTH:
            raise ValueError("vault file is nested too deeply")
        stack.extend((child, depth + 1) for child in children)


def parse_json(raw):
    """json.loads that refuses repeated keys and non-finite numbers instead of accepting them."""
    def no_repeats(pairs):
        if len({k for k, _ in pairs}) != len(pairs):
            raise ValueError("repeated key in a vault file")
        return dict(pairs)

    def no_constants(word):
        raise ValueError(f"{word} isn't allowed in a vault file")

    def finite_float(text):
        try:
            value = float(text)
        except (OverflowError, ValueError):
            raise ValueError(f"{text} isn't a finite number") from None
        if not math.isfinite(value):
            raise ValueError(f"{text} isn't a finite number")
        return value

    if len(raw) > MAX_JSON:
        raise ValueError("vault file is too big")
    try:
        value = json.loads(raw, object_pairs_hook=no_repeats, parse_constant=no_constants,
                           parse_float=finite_float)
    except RecursionError:
        raise ValueError("vault file is nested too deeply") from None
    check_depth(value)
    return value


def open_folder(vault_dir, *parts, follow_top=True):
    """Open a folder inside the vault without following symlinks on the way.

    Returns a folder handle; reads and writes go through it, so swapping a folder for a
    symlink halfway through can't send a write outside the vault. Vault operations pass
    follow_top=False so the vault folder itself can't be a symlink and `..` is resolved
    lexically before opening, not after following a symlink.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | (0 if follow_top else os.O_NOFOLLOW)
    try:
        fd = os.open(Path(vault_dir) if follow_top else os.path.abspath(vault_dir), flags)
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


def read_file(vault_dir, *parts, limit, follow_top=True):
    """Read a regular file inside the vault, up to `limit` bytes. Anything else is refused."""
    folder = open_folder(vault_dir, *parts[:-1], follow_top=follow_top)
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


def write_files(vault_dir, items, follow_top=True):
    """Write each (path parts, data) to a new temp file in its folder, then rename them all.

    Every file is fully written before any rename, so an interruption can't leave a
    half-written file. A symlink planted at a target gets replaced, never followed, so nothing
    outside the vault can be overwritten.
    """
    staged = []
    try:
        for parts, data in items:
            folder = open_folder(vault_dir, *parts[:-1], follow_top=follow_top)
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
    write_files(vault_dir, [(parts, data)], follow_top=False)


def make_password():
    """A random password: 8 words from the recovery library's 1,024-word list, 80 bits.

    The command line always uses this instead of asking you to make one up.
    """
    return "-".join(secrets.choice(WORDLIST) for _ in range(PASSWORD_WORDS))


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
    """What the keys signature covers: the settings, both slots' public keys and their locked keys.

    The locked keys are covered too, so nobody can swap a slot's password lock or recovery lock
    into the other slot, or break recovery, without the signing key.
    """
    return json.dumps({"format": header["format"], "argon2": header["argon2"],
                       "sign_public": header["sign_public"],
                       "slots": [{"mlkem_public": s["mlkem_public"],
                                  "x25519_public": s["x25519_public"],
                                  "locked_keys": s["locked_keys"],
                                  "recovery_locked_keys": s["recovery_locked_keys"]}
                                 for s in header["slots"]]},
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
    return parse_json(read_file(vault_dir, "vault.json", limit=MAX_JSON, follow_top=False))


def read_list(vault_dir, public):
    """The signed file list: a counter and, for each file id, the SHA-256 of both slots' files
    and the file's locked name. Checking it needs no password.

    Returns (list, its fingerprint).
    """
    blob = read_file(vault_dir, "files.list", limit=SIG_LEN + MAX_JSON, follow_top=False)
    try:
        public.verify(blob[:SIG_LEN], blob[SIG_LEN:], LIST_CONTEXT)
    except InvalidSignature:
        raise ValueError("the file list isn't signed by this vault's signing key") from None
    file_list = parse_json(blob[SIG_LEN:])
    if not (isinstance(file_list, dict) and type(file_list.get("counter")) is int
            and isinstance(file_list.get("files"), dict)):
        raise ValueError("files.list is malformed")
    for file_id, entry in file_list["files"].items():
        if not (ID_OK.fullmatch(file_id) and isinstance(entry, dict)
                and set(entry) == {"copies", "name"} and isinstance(entry["name"], str)
                and isinstance(entry["copies"], list) and len(entry["copies"]) == len(SLOTS)
                and all(isinstance(h, str) for h in entry["copies"])):
            raise ValueError("files.list is malformed")
    return file_list, hashlib.sha256(blob[SIG_LEN:]).hexdigest()


def check_last(fingerprint, last_list):
    """Refuse a file list that isn't the one this computer saw last, if it remembers one."""
    if last_list is not None and fingerprint != last_list:
        raise ValueError("files.list isn't the one this computer saw last: someone may have put "
                         "back an older copy of the vault")


def write_list(vault_dir, signing_key, file_list):
    """Sign and save the file list. Returns its fingerprint, to keep next to the signing key."""
    data = json.dumps(file_list, sort_keys=True).encode()
    write_file(vault_dir, "files.list", data=signing_key.sign(data, LIST_CONTEXT) + data)
    return hashlib.sha256(data).hexdigest()


def check_name(name):
    if not isinstance(name, str) or not NAME_OK.fullmatch(name):
        raise ValueError(f"bad file name: {name!r} (use letters, digits, . _ - and up to 100 characters)")
    return name


def sub_key(name_key, purpose):
    """Two keys from one: one makes file ids, the other locks names."""
    return hmac.new(name_key, b"vault-v7 " + purpose, hashlib.sha256).digest()


def file_id(name_key, name):
    """The id a file goes by on disk and in the file list. Without the name key it says nothing."""
    return hmac.new(sub_key(name_key, b"id"), check_name(name).encode(), hashlib.sha256).hexdigest()[:32]


def lock_name(name_key, name):
    nonce = os.urandom(12)
    padded = check_name(name).encode().ljust(NAME_MAX, b"\0")
    return b64(nonce + AESGCM(sub_key(name_key, b"name")).encrypt(nonce, padded, file_id(name_key, name).encode()))


def unlock_name(name_key, fid, locked):
    """The name behind a file id. A locked name moved to another id fails."""
    blob = unb64(locked)
    name = AESGCM(sub_key(name_key, b"name")).decrypt(blob[:12], blob[12:], fid.encode())
    name = name.rstrip(b"\0").decode()
    if file_id(name_key, name) != fid:
        raise ValueError("a locked name doesn't match its file id")
    return name


def init(vault_dir, password, decoy_password=None, settings=DEFAULT_ARGON2):
    """Make a vault. Returns (real slot number, 3 recovery shares).

    The signing key and the name key are locked inside both slots, next to their other keys.
    With no decoy password, the second slot is locked with a random key that is thrown away.
    Its locked keys are the same size as any other, so the vault looks the same either way.
    """
    if password == decoy_password:
        raise ValueError("the real and decoy passwords must be different")
    vault_dir = Path(os.path.abspath(vault_dir))
    if vault_dir.is_symlink():
        raise ValueError(f"{vault_dir} is a symlink, not a vault folder")
    vault_dir.mkdir(parents=True, exist_ok=True)
    top = open_folder(vault_dir, follow_top=False)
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
    seed = signing_key.private_bytes_raw() + os.urandom(32)  # signing seed, then the name key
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
        secrets_by_slot.append(mlkem_key.private_bytes_raw() + x_key.private_bytes_raw() + seed)
    real = secrets.randbelow(2)
    recovery_keys = [os.urandom(32), os.urandom(32)]  # the decoy's is thrown away
    for n in SLOTS:
        pw = password if n == real else decoy_password
        slot = header["slots"][n]
        key = os.urandom(32) if pw is None else password_key(pw, header["argon2"])
        slot["locked_keys"] = lock_keys(key, secrets_by_slot[n], header, n)
        slot["recovery_locked_keys"] = lock_keys(recovery_keys[n], secrets_by_slot[n], header, n)
    header["keys_signature"] = b64(signing_key.sign(keys_message(header), KEYS_CONTEXT))
    save_header(vault_dir, header)
    write_list(vault_dir, signing_key, {"counter": 0, "files": {}})
    shares = shamir_mnemonic.generate_mnemonics(1, [(2, 3)], recovery_keys[real])[0]
    return real, shares


def public_key(header, n):
    slot = header["slots"][n]
    return hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(unb64(slot["mlkem_public"])),
        x25519.X25519PublicKey.from_public_bytes(unb64(slot["x25519_public"])))


def private_key(secret):
    return hpke.MLKEM768X25519PrivateKey(
        mlkem.MLKEM768PrivateKey.from_seed_bytes(secret[:64]),
        x25519.X25519PrivateKey.from_private_bytes(secret[64:96]))


def signing_private_key(secret):
    return mldsa.MLDSA65PrivateKey.from_seed_bytes(secret[96:128])


def unlock(header, password):
    """Return (slot number, private key, signing key, name key) for the slot this password opens."""
    n, secret = find_slot(password_key(password, header["argon2"]), "locked_keys", header)
    if len(secret) != SECRET_LEN:
        raise ValueError("unknown vault format")
    return n, private_key(secret), signing_private_key(secret), secret[128:]


def file_label(name):
    return b"vault-v7|file|" + check_name(name).encode()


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


def add(vault_dir, data, name, password, decoy_data=None, last_list=None):
    """Lock `data` into the slot `password` opens and `decoy_data` into the other slot.

    Use the real password: the password you give decides which slot gets `data`. Returns the
    file list's new fingerprint.
    """
    header = load_header(vault_dir)
    check_keys(header)
    slot, _, signer, name_key = unlock(header, password)
    return add_unlocked(vault_dir, slot, signer, name_key, data, name, decoy_data, last_list)


def add_unlocked(vault_dir, slot, signer, name_key, data, name, decoy_data=None, last_list=None):
    """Lock `data` into `slot` and `decoy_data` into the other slot, signing with `signer`.

    `slot`, `signer` and `name_key` come from unlock(). The decoy has to be a believable file of
    your own: random bytes would give it away the moment someone opens it. With no decoy (a
    one-password vault) the other slot gets an empty file padded to the same size. Both go
    under the same file id with the same padded size, are written in random order, and both
    are recorded in the signed file list.

    `last_list` is the fingerprint this computer saw last (the command line keeps it in
    ~/.vault-state). If given, an older file list put back into the vault is refused instead
    of being signed again. Returns the new fingerprint.
    """
    name = check_name(name)
    if slot not in SLOTS:
        raise ValueError("slot must be 0 or 1")
    if decoy_data is None:
        decoy_data = b""
    elif padded_size(len(data)) != padded_size(len(decoy_data)):
        raise ValueError("the real and decoy files are too different in size: they must pad to "
                         f"the same size ({padded_size(len(data))} vs {padded_size(len(decoy_data))} bytes)")
    if len(data) > MAX_FILE:
        raise ValueError("files over 1 GiB aren't supported")
    header = load_header(vault_dir)
    public = check_keys(header)
    if signer.public_key().public_bytes_raw() != public.public_bytes_raw():
        raise ValueError("this signing key doesn't belong to this vault")
    file_list, fingerprint = read_list(vault_dir, public)
    check_last(fingerprint, last_list)
    fid = file_id(name_key, name)
    size = padded_size(len(data))
    contents = {slot: data, 1 - slot: decoy_data}
    order = list(SLOTS)
    secrets.SystemRandom().shuffle(order)
    locked = {n: SUITE.encrypt(pad(contents[n], size), public_key(header, n), info=file_label(name))
              for n in order}
    write_files(vault_dir, [(("files", str(n), f"{fid}.locked"), locked[n]) for n in order], follow_top=False)
    file_list["files"][fid] = {"copies": [hashlib.sha256(locked[n]).hexdigest() for n in SLOTS],
                               "name": lock_name(name_key, name)}
    file_list["counter"] += 1
    return write_list(vault_dir, signer, file_list)


def read_listed(vault_dir, public, fid, last_list=None):
    """Read both slots' copies of a file by its id: each must be the exact version in the signed list.

    Both slots are read and checked every time, whichever password was used, so access times
    and a tampered copy in one slot don't show which slot is real.
    """
    file_list, fingerprint = read_list(vault_dir, public)
    check_last(fingerprint, last_list)
    listed = file_list["files"].get(fid)
    copies = [read_file(vault_dir, "files", str(m), f"{fid}.locked", limit=MAX_LOCKED,
                              follow_top=False)
              if listed is not None else b"" for m in SLOTS]
    if listed is None or any(hashlib.sha256(copies[m]).hexdigest() != listed["copies"][m] for m in SLOTS):
        raise ValueError("that file isn't the version in the vault's signed file list")
    return copies


def open_locked(vault_dir, header, public, n, key, name_key, name, last_list=None):
    """Open one file from slot `n`. Both slots' copies are checked, only this one is decrypted."""
    copies = read_listed(vault_dir, public, file_id(name_key, name), last_list)
    return unpad(SUITE.decrypt(copies[n], key, info=file_label(name)))


def open_file(vault_dir, name, password, header=None, last_list=None):
    """The real password returns the real file, the decoy password the decoy file."""
    name = check_name(name)
    header = header if header is not None else load_header(vault_dir)
    public = check_keys(header)
    n, key, _, name_key = unlock(header, password)
    return open_locked(vault_dir, header, public, n, key, name_key, name, last_list)


def current_list(vault_dir, password):
    """Return (file list, its fingerprint, name key) once either password has unlocked the vault.

    Unlocking proves vault.json's signing key is the vault's own, so a swapped-in key and
    file list can't fake the listing.
    """
    header = load_header(vault_dir)
    public = check_keys(header)
    name_key = unlock(header, password)[3]
    return (*read_list(vault_dir, public), name_key)


def list_files(vault_dir, password, last_list=None):
    """Names from the signed file list, so a deleted file still shows up (and then won't open)."""
    file_list, fingerprint, name_key = current_list(vault_dir, password)
    check_last(fingerprint, last_list)
    return sorted(unlock_name(name_key, fid, entry["name"]) for fid, entry in file_list["files"].items())


def recover(vault_dir, shares, new_password, decoy_password=None):
    """Use 2 of the 3 shares to set a new real password.

    Asks for the decoy password too, because both slots' locked keys are rewritten: changing
    only the real one would show which slot is real to anyone with copies from before and after.
    If the decoy password isn't supplied, the other slot is locked again with a new random key
    that is thrown away. For a one-password vault that is the only option; for a two-password
    vault it means the old decoy password stops working. Fewer than 2 shares raise MnemonicError.
    Shares from another vault raise ValueError.
    """
    if new_password == decoy_password:
        raise ValueError("the new password can't be the decoy password")
    header = load_header(vault_dir)
    check_keys(header)
    n, secret = find_slot(shamir_mnemonic.combine_mnemonics(shares),
                          "recovery_locked_keys", header)
    if decoy_password is None:
        decoy_key, decoy_secret = os.urandom(32), os.urandom(SECRET_LEN)
    else:
        decoy_key = password_key(decoy_password, header["argon2"])
        try:
            decoy_secret = unlock_keys(decoy_key, header["slots"][1 - n]["locked_keys"], header, 1 - n)
        except Exception:
            raise ValueError("that isn't the decoy password") from None
    header["slots"][n]["locked_keys"] = lock_keys(password_key(new_password, header["argon2"]),
                                                  secret, header, n)
    header["slots"][1 - n]["locked_keys"] = lock_keys(decoy_key, decoy_secret, header, 1 - n)
    # The locked keys are signed too, so sign the header again with the signing key this
    # recovery just unlocked. Both slots hold the same signing seed.
    header["keys_signature"] = b64(signing_private_key(secret).sign(keys_message(header), KEYS_CONTEXT))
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
    password, decoy = make_password(), make_password()
    data = os.urandom(size)
    with tempfile.TemporaryDirectory() as tmp:
        real, shares = init(tmp, password, decoy)
        header = load_header(tmp)
        sign_public = check_keys(header)
        _, priv, signer, name_key = unlock(header, password)
        add_unlocked(tmp, real, signer, name_key, data, "x", os.urandom(size))
        locked = (Path(tmp) / "files" / str(real) / f"{file_id(name_key, 'x')}.locked").read_bytes()
        real_ms, decoy_ms = alternate_ms(lambda: unlock(header, password),
                                         lambda: unlock(header, decoy), runs)
        rows = [
            ("Unlock the vault (Argon2id 256 MiB, 3 passes)", real_ms),
            ("Unlock with the decoy password (timed taking turns with the real one)", decoy_ms),
            (f"Add one {size // 1000} KB file (both slots, encrypted and signed; password not included)",
             median_ms(lambda: add_unlocked(tmp, real, signer, name_key, data, "x", os.urandom(size)), runs)),
            (f"Open one {size // 1000} KB file (check signed list, decrypt; password not included)",
             median_ms(lambda: open_locked(tmp, header, sign_public, real, priv, name_key, "x"), runs)),
            ("Recover with 2 of 3 shares and set a new password (both slots rewritten)",
             median_ms(lambda: recover(tmp, shares[:2], password, decoy), runs)),
        ]
    print(f"| Step | Median of {runs} |\n|---|---|")
    for label, ms in rows:
        print(f"| {label} | {ms:.2f} ms |")
    print(f"\nLocked file size for a {size // 1000} KB file: {len(locked):,} bytes (padded to "
          f"{padded_size(size):,} + 8-byte length + X-Wing ciphertext "
          f"{hpke.KEM.MLKEM768_X25519.enc_length()} + 16-byte GCM tag), stored once per slot.")


def state_file(header):
    """Where this computer keeps a vault's file list fingerprint. Named after the vault's signing key."""
    folder = Path(os.environ.get("VAULT_STATE_DIR") or Path.home() / ".vault-state")
    return folder / (hashlib.sha256(header["sign_public"].encode()).hexdigest()[:32] + ".list")


def last_seen(header):
    """The fingerprint remembered for this vault, or None if this computer has never seen it."""
    path = state_file(header)
    try:
        os.lstat(path)
    except FileNotFoundError:
        # No state file yet is normal, unless the state folder itself is a broken link.
        if os.path.lexists(path.parent) and not path.parent.exists():
            raise ValueError("the state folder is a broken link") from None
        return None
    except OSError as e:
        raise ValueError(f"can't read the state file: {e}") from None
    return read_file(path.parent, path.name, limit=128, follow_top=True).decode().strip()


def remember(header, fingerprint):
    path = state_file(header)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_files(path.parent, [((path.name,), (fingerprint + "\n").encode())], follow_top=True)


def ask_password(prompt="Vault password: "):
    return getpass.getpass(prompt)


CLEAR_NOTE = "When you've saved them, clear this window (Cmd+K in Terminal) so they don't stay on screen."


def main():
    parser = argparse.ArgumentParser(description="Vault: Argon2id + X-Wing + one key per file.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init")
    p.add_argument("vault")
    p.add_argument("--one-password", action="store_true",
                   help="no decoy password; the vault still looks like one that has one")
    p = sub.add_parser("add")
    p.add_argument("vault")
    p.add_argument("file")
    p.add_argument("--decoy",
                   help="a believable file of yours for the decoy slot, close in size. Leave it "
                        "out only if this vault has no decoy password")
    p.add_argument("--name")
    p = sub.add_parser("open")
    p.add_argument("vault")
    p.add_argument("name")
    p.add_argument("out", help="where to save the file, or - to print it without saving")
    sub.add_parser("list").add_argument("vault")
    sub.add_parser("recover").add_argument("vault")
    sub.add_parser("trust").add_argument("vault")
    sub.add_parser("bench")
    args = parser.parse_args()
    try:
        run(args)
    except (ValueError, OSError, shamir_mnemonic.MnemonicError) as e:
        sys.exit(f"Stopped: {e}")


def run(args):
    if args.cmd == "bench":
        return bench()
    if args.cmd == "init":
        password = make_password()
        decoy = None if args.one_password else make_password()
        _, shares = init(args.vault, password, decoy)
        header = load_header(args.vault)
        remember(header, read_list(args.vault, check_keys(header))[1])
        print(f"Vault made in {args.vault}\n")
        print(f"Real password:  {password}")
        if decoy is None:
            print("\nThis vault has no decoy password. Its second compartment is locked with a key")
            print("nobody has. On disk it looks the same as a vault with a decoy password.\n")
            print("The vault made the password for you, because a made-up one is the easiest way in.")
            print("Save it in a password manager or on paper now. It is shown only this once.\n")
        else:
            print(f"Decoy password: {decoy}\n")
            print("The vault made these for you, because a made-up password is the easiest way in.")
            print("Save both in a password manager or on paper now. They are shown only this once.\n")
        print("Recovery shares. Write each one down and keep them in 3 different places.")
        print("Any 2 can reset your real password and can open your real files, so guard them")
        print("like your password. They are shown only this once.\n")
        for i, share in enumerate(shares, 1):
            print(f"Share {i}:\n{share}\n")
        print(CLEAR_NOTE)
        return
    header = load_header(args.vault)
    check_keys(header)
    last = last_seen(header)
    if args.cmd == "add":
        name = args.name or Path(args.file).name
        decoy = Path(args.decoy).read_bytes() if args.decoy else None
        new = add(args.vault, Path(args.file).read_bytes(), name, ask_password("Real password: "),
                  decoy, last)
        remember(header, new)
        print(f"Locked {name}")
        if args.decoy:
            print(f"{args.file} and {args.decoy} are still on this computer, unlocked. Delete them "
                  f"yourself once you've checked that the vault opens {name}.")
        else:
            print("No --decoy given, so the decoy compartment got an empty file. If this vault has a "
                  f"decoy password, {name} opens empty with it, which gives the decoy away.")
            print(f"{args.file} is still on this computer, unlocked. Delete it yourself once you've "
                  f"checked that the vault opens {name}.")
    elif args.cmd == "open":
        try:
            data = open_file(args.vault, args.name, ask_password(), header, last)
        except Exception:
            sys.exit("Couldn't open it: wrong password, a changed or older copy of the file or the "
                     "vault. If you restored or synced this vault on purpose, run: "
                     f"python vault.py trust {args.vault}")
        if args.out == "-":
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()
        else:
            out = Path(args.out)
            try:
                write_files(out.parent, [((out.name,), data)], follow_top=True)
            except (OSError, ValueError) as e:
                sys.exit(f"Couldn't write {out}: {e}")
            print(f"Opened {args.name} to {args.out}. That copy is unlocked: delete it when you're done.")
    elif args.cmd == "list":
        try:
            print("\n".join(list_files(args.vault, ask_password(), last)))
        except Exception:
            sys.exit("Couldn't list it: wrong password, or a changed or older copy of the vault. If "
                     "you restored or synced this vault on purpose, run: "
                     f"python vault.py trust {args.vault}")
    elif args.cmd == "recover":
        shares = [input(f"Paste share {i}: ").strip() for i in (1, 2)]
        password = make_password()
        decoy = ask_password("Decoy password (press Enter if this vault has none): ")
        if not decoy:
            decoy = None
            if input("No decoy password. If this vault has one, it will stop working for good. "
                     "Type yes to go on: ").strip() != "yes":
                sys.exit("Stopped: nothing was changed.")
        recover(args.vault, shares, password, decoy)
        print(f"\nNew real password: {password}\n")
        print("Save it now. It is shown only this once. Your shares still work"
              + (", and so does your decoy password." if decoy else "."))
        print(CLEAR_NOTE)
    elif args.cmd == "trust":
        file_list, fingerprint, _ = current_list(args.vault, ask_password())
        remember(header, fingerprint)
        print(f"This computer now trusts this copy of the vault (files: {len(file_list['files'])}, "
              f"adds so far: {file_list['counter']}).")


if __name__ == "__main__":
    main()
