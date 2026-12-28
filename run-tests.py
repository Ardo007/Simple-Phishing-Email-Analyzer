"""Run analyze.py on every .eml file in the Sample folder."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    emails = sorted((ROOT / "Sample").glob("*.eml"))
    if not emails:
        sys.exit("No .eml files found in the Sample folder")

    for email in emails:
        # flush keeps the name above the output that analyze.py prints
        print(f"\n=== {email.name} ===", flush=True)
        subprocess.run([sys.executable, str(ROOT / "analyze.py"), str(email)])

    print(f"\nAnalyzed {len(emails)} emails")


if __name__ == "__main__":
    main()
