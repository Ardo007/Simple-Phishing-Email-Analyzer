"""Measure how much phishing analyze.py catches and how often it raises a false alarm.

python evaluate.py <data folder>          score the tuning emails
python evaluate.py <data folder> --final  score the locked emails (run this once)
"""

import argparse
import hashlib
import mailbox
import sys
import tarfile
from collections import Counter
from email import policy
from email.parser import BytesParser
from pathlib import Path

from analyze import CHECKS, analyze

TUNING_YEARS = range(2015, 2025)
FINAL_YEARS = [2025]
HAM_ARCHIVES = ["easy_ham", "easy_ham_2", "hard_ham"]
LOCKED_HAM_PERCENT = 30

# Your own genuine emails. Real is ignored by git, so they stay private
OWN_FOLDER = Path(__file__).resolve().parent / "Real" / "Genuine"


def read_phishing(data, years):
    for year in years:
        path = data / f"phishing-{year}.mbox"
        if not path.is_file():
            sys.exit(f"Missing file: {path}")
        box = mailbox.mbox(path, create=False)
        for key in box.keys():
            yield box.get_bytes(key)
        box.close()


def read_archive(path):
    if not path.is_file():
        sys.exit(f"Missing file: {path}")
    # Read straight from the archive, so nothing is extracted to disk
    with tarfile.open(path) as archive:
        for member in archive:
            if member.isfile():
                yield archive.extractfile(member).read()


def read_folder(folder):
    for path in sorted(folder.glob("*.eml")):
        yield path.read_bytes()


def is_locked(raw):
    """Pick the same genuine emails for the final test on every run."""
    number = int.from_bytes(hashlib.sha256(raw).digest()[:4], "big")
    return number % 100 < LOCKED_HAM_PERCENT


def parse(raw):
    """Return the email, or None if this entry is not really an email."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    # Mail programs store a dummy message with this subject in mbox files
    if not msg["From"] or "FOLDER INTERNAL DATA" in str(msg["Subject"]):
        return None
    return msg


def score_emails(raw_emails):
    """Count the risk levels, the checks that fired and any problems."""
    levels, fired, problems = Counter(), Counter(), Counter()
    for raw in raw_emails:
        try:
            msg = parse(raw)
            if msg is None:
                problems["skipped"] += 1
                continue
            level, _, _ = analyze(msg)
            names = [check.__name__ for check in CHECKS if check(msg)]
        except Exception as error:
            # An email that crashes the analyzer still counts, as not flagged
            level, names = "Crashed", []
            problems[f"crashed with {type(error).__name__}"] += 1
        levels[level] += 1
        fired.update(names)
    return levels, fired, problems


def report(title, result):
    levels, fired, problems = result
    total = sum(levels.values())
    print(f"\n{title}")
    if not total:
        print("  No emails found")
        return
    flagged = levels["Medium"] + levels["High"]
    print(f"  Flagged {flagged} of {total} ({flagged / total:.1%})"
          f"   High {levels['High']}, Medium {levels['Medium']}, Low {levels['Low']}")
    for check in CHECKS:
        count = fired[check.__name__]
        print(f"    {check.__name__:<18} {count:>5} ({count / total:.1%})")
    for problem, count in problems.items():
        print(f"  Note: {count} {problem}")


def main():
    parser = argparse.ArgumentParser(description="Measure analyze.py on labelled emails.")
    parser.add_argument("data", type=Path, help="folder holding the downloaded datasets")
    parser.add_argument("--final", action="store_true",
                        help="score the locked emails instead; run this once, at the end")
    args = parser.parse_args()

    def genuine(raw_emails):
        return (raw for raw in raw_emails if is_locked(raw) == args.final)

    years = FINAL_YEARS if args.final else TUNING_YEARS
    print("FINAL TEST" if args.final else "Tuning emails", "- Medium or High counts as flagged")

    period = "2025" if args.final else "2015-2024"
    report(f"PHISHING {period} (flagged = caught)",
           score_emails(read_phishing(args.data, years)))
    for name in HAM_ARCHIVES:
        report(f"GENUINE {name} (flagged = false alarm)",
               score_emails(genuine(read_archive(args.data / f"{name}.tar.bz2"))))
    report("GENUINE my own emails (flagged = false alarm)",
           score_emails(genuine(read_folder(OWN_FOLDER))))


if __name__ == "__main__":
    main()
