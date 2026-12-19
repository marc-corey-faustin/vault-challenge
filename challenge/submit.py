"""Record one Level 2 attempt per challenger and print only leak / not a leak.

Usage:
  python challenge/submit.py CHALLENGER_ID GUESSES_FILE ANSWERS_FILE [LEDGER_FILE]

The organizer runs this with the private answers file. It refuses a second attempt
from the same challenger ID and never prints the score, so repeat attempts cannot
be used as a right-count oracle. Challenger identity is self-asserted; the
organizer must verify it out of band.
"""
import fcntl
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check  # noqa: E402

DEFAULT_LEDGER = Path(__file__).resolve().parent / ".submissions.json"


def submit(challenger_id, guesses_text, answers_text, ledger_path):
    """Record one attempt. Returns True for a leak, False for no leak.

    Raises ValueError for an empty ID, an unofficial answers file, or a repeat
    attempt. The ledger is written with mode 0600 and never stores the score.
    """
    challenger_id = challenger_id.strip().lower()
    if not challenger_id:
        raise ValueError("challenger ID is required")
    expected = {f"vault-{i:02d}" for i in range(1, 21)}
    seen = set()
    for line in guesses_text.splitlines():
        if not line.strip():
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in expected or parts[1] not in ("0", "1"):
            raise ValueError("guesses must have one line per vault, each with 0 or 1")
        if parts[0] in seen:
            raise ValueError(f"duplicate line for {parts[0]}")
        seen.add(parts[0])
    if seen != expected:
        raise ValueError("guesses must include every vault exactly once")
    right, total, _, fingerprint = check.check_guesses(answers_text, guesses_text)
    if fingerprint != check.PUBLISHED_ANSWERS:
        raise ValueError("answers file isn't the published one")
    leak = check.counts_as_leak(right, total)
    record = {
        "guesses_sha256": hashlib.sha256(guesses_text.encode()).hexdigest(),
        "result": "leak" if leak else "not a leak",
        "time": datetime.now(timezone.utc).isoformat(),
    }
    ledger_path = Path(ledger_path)
    ledger_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(ledger_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "r+") as ledger_file:
        os.fchmod(ledger_file.fileno(), 0o600)
        fcntl.flock(ledger_file, fcntl.LOCK_EX)
        try:
            text = ledger_file.read()
            data = json.loads(text) if text.strip() else {"submissions": {}}
            if not isinstance(data, dict) or not isinstance(data.get("submissions"), dict):
                raise ValueError("submission ledger is malformed")
            if challenger_id in data["submissions"]:
                raise ValueError(f"{challenger_id!r} has already submitted")
            data["submissions"][challenger_id] = record
            ledger_file.seek(0)
            ledger_file.truncate()
            json.dump(data, ledger_file, indent=2, sort_keys=True)
            ledger_file.write("\n")
            ledger_file.flush()
            os.fsync(ledger_file.fileno())
        finally:
            fcntl.flock(ledger_file, fcntl.LOCK_UN)
    return leak


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) not in (3, 4):
        print("Usage: python challenge/submit.py CHALLENGER_ID GUESSES_FILE "
              "ANSWERS_FILE [LEDGER_FILE]", file=sys.stderr)
        return 2
    ledger = Path(argv[3]) if len(argv) == 4 else DEFAULT_LEDGER
    try:
        leak = submit(argv[0], Path(argv[1]).read_text(), Path(argv[2]).read_text(), ledger)
    except (OSError, ValueError, IndexError) as e:
        print(f"Submission refused: {e}", file=sys.stderr)
        return 2
    print("Result: LEAK" if leak else "Result: NOT A LEAK")
    return 0 if leak else 1


if __name__ == "__main__":
    sys.exit(main())
