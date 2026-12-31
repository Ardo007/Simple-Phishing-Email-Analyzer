"""Run analyze.py on every .eml file in the Sample and Real folders."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

# Real is ignored by git, so private emails are safe to keep there
FOLDERS = ["Sample", "Real"]


def main():
    emails = [email for folder in FOLDERS
              for email in sorted((ROOT / folder).glob("*.eml"))]
    if not emails:
        sys.exit("No .eml files found in the Sample or Real folders")

    for email in emails:
        # flush keeps the name above the output that analyze.py prints
        print(f"\n=== {email.parent.name}/{email.name} ===", flush=True)
        subprocess.run([sys.executable, str(ROOT / "analyze.py"), str(email)])

    print(f"\nAnalyzed {len(emails)} emails")


if __name__ == "__main__":
    main()
