"""Generate the challenge files and the private Level 2 answers file.

Usage: python make_challenge.py OUT_DIR ANSWERS_FILE

ANSWERS_FILE must be outside OUT_DIR.
"""
import fcntl
import hashlib
import os
import random
import secrets
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vault"))
import vault  # noqa: E402

LEVEL2_VAULTS = 20
LEVEL3_BALANCE = b"balance=1000"


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


def fd_path(fd):
    """The current path of an open file descriptor, if the OS can provide it."""
    if hasattr(fcntl, "F_GETPATH"):
        try:
            raw = fcntl.fcntl(fd, fcntl.F_GETPATH, b"\0" * 1024)
            return Path(os.fsdecode(raw.split(b"\0", 1)[0]))
        except OSError:
            pass
    for base in ("/proc/self/fd", "/dev/fd"):
        try:
            target = os.readlink(f"{base}/{fd}")
        except OSError:
            continue
        if target.startswith("/"):
            return Path(target)
    return None


def check_answers_parent(fd, out):
    """Refuse an open answers directory that is, or is inside, the public folder."""
    actual = fd_path(fd)
    if actual is None:
        raise ValueError("can't verify the answers folder")
    if path_in_directory(actual, out):
        raise ValueError("the answers file must be outside the challenge folder")


def open_answers_parent(answers_file, out):
    """Open and validate the answers directory, returning its directory descriptor."""
    try:
        fd = os.open(answers_file.parent, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as e:
        raise ValueError(f"can't open the answers folder: {e}") from None
    try:
        check_answers_parent(fd, out)
        if not os.path.samestat(os.fstat(fd), os.stat(answers_file.parent)):
            raise ValueError("the answers folder changed while it was being opened")
    except BaseException:
        os.close(fd)
        raise
    return fd


def level1(out, settings):
    """Returns the flag's fingerprint. The flag itself and the passwords are not kept."""
    flag = "FLAG{" + secrets.token_hex(16) + "}"
    decoy_flag = "FLAG{" + secrets.token_hex(16) + "}"
    password = vault.make_password()
    vault.init(out, password, vault.make_password(), settings)
    vault.add(out, flag.encode(), "flag.txt", password, decoy_flag.encode())
    return sha256(flag)


def level2(out, settings):
    """Returns the answers text: one line per vault, its name and the real slot."""
    lines = []
    for i in range(1, LEVEL2_VAULTS + 1):
        name = f"vault-{i:02d}"
        work = Path(out) / "work" / name
        password = vault.make_password()
        real, _ = vault.init(work, password, vault.make_password(), settings)
        _, _, signer, name_key = vault.unlock(vault.load_header(work), password)
        for j in range(3):
            size = random.randint(200, 5000)
            vault.add_unlocked(work, real, signer, name_key, os.urandom(size), f"old-{j}.csv", os.urandom(size))
        shutil.copytree(work, Path(out) / "before" / name)
        for j in range(5):
            size = random.randint(200, 5000)
            vault.add_unlocked(work, real, signer, name_key, os.urandom(size), f"pnl-{j}.csv", os.urandom(size))
        shutil.copytree(work, Path(out) / "after" / name)
        lines.append(f"{name} {real}")
    shutil.rmtree(Path(out) / "work")
    return "\n".join(lines) + "\n"


def level3(out, settings):
    """Returns the vault.json and file list fingerprints. The passwords are not kept."""
    password = vault.make_password()
    vault.init(out, password, vault.make_password(), settings)
    decoy = b"balance=" + str(1000 + secrets.randbelow(9000)).encode()
    list_hash = vault.add(out, LEVEL3_BALANCE, "balance.txt", password, decoy)
    return hashlib.sha256((Path(out) / "vault.json").read_bytes()).hexdigest(), list_hash


def path_in_directory(path, directory):
    """Whether `path` is `directory` or inside it, following links and case aliases."""
    directory = Path(directory)
    dir_stat = os.stat(directory)
    for candidate in (Path(path), Path(path).resolve()):
        current = candidate
        while True:
            try:
                info = os.stat(current)
            except FileNotFoundError:
                pass
            except OSError:
                return True
            else:
                if (info.st_dev, info.st_ino) == (dir_stat.st_dev, dir_stat.st_ino):
                    return True
            if current.parent == current:
                break
            current = current.parent
    return False


def make(out_dir, answers_file, settings=vault.DEFAULT_ARGON2):
    out = Path(out_dir)
    answers_arg = os.fsdecode(os.fspath(answers_file))
    if answers_arg.endswith(("/", os.sep)):
        raise ValueError("the answers file must be a file")
    answers_file = Path(answers_arg)
    if not answers_file.name:
        raise ValueError("the answers file must have a name")
    if answers_file.is_symlink() or (answers_file.exists() and not answers_file.is_file()):
        raise ValueError("the answers file must be a regular file")
    if out.exists():
        raise FileExistsError(f"{out} already exists")
    out.mkdir(parents=True)
    try:
        if path_in_directory(answers_file, out):
            raise ValueError("the answers file must be outside the challenge folder")
        parent_fd = open_answers_parent(answers_file, out)
    except BaseException:
        try:
            out.rmdir()
        except OSError:
            pass
        raise
    try:
        flag_hash = level1(out / "level1", settings)
        answers = level2(out / "level2", settings)
        vault_hash, list_hash = level3(out / "level3", settings)
        salt = secrets.token_hex(16)
        check_answers_parent(parent_fd, out)
        fd = os.open(answers_file.name, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                     0o600, dir_fd=parent_fd)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", newline="\n") as f:
                fd = -1
                f.write(f"salt {salt}\n" + answers)
        finally:
            if fd >= 0:
                os.close(fd)
    finally:
        os.close(parent_fd)
    return flag_hash, sha256(salt + answers), vault_hash, list_hash


def balance_constants(level3_dir):
    """The balance file id and copy hashes to pin in check.py after a regeneration."""
    header = vault.load_header(level3_dir)
    file_list = vault.read_list(level3_dir, vault.check_keys(header))[0]
    (fid, entry), = file_list["files"].items()
    return fid, tuple(entry["copies"])


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    flag_hash, answers_hash, vault_hash, list_hash = make(sys.argv[1], sys.argv[2])
    balance_id, balance_copies = balance_constants(Path(sys.argv[1]) / "level3")
    print(f"Challenge files written to {sys.argv[1]}")
    print(f"Level 1 flag SHA-256:    {flag_hash}")
    print(f"Level 2 answers SHA-256: {answers_hash}")
    print(f"Level 3 vault.json SHA-256: {vault_hash}")
    print(f"Level 3 file list SHA-256:  {list_hash}")
    print(f"Level 3 balance file id:    {balance_id}")
    print(f"Level 3 balance copies:     {balance_copies[0]} {balance_copies[1]}")
    print(f"Keep {sys.argv[2]} private. It holds the level 2 answers.")


if __name__ == "__main__":
    main()
