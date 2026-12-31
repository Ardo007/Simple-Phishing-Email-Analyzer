import re
import sys
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import PurePath
from urllib.parse import urlsplit

# Programs and scripts that run as soon as they are opened
PROGRAM_EXTENSIONS = {
    ".exe", ".scr", ".com", ".bat", ".cmd", ".ps1", ".msi", ".lnk", ".hta",
    ".js", ".jse", ".vbs", ".vbe", ".wsf", ".jar",
}

# Files that can hide something harmful but are not programs themselves
RISKY_EXTENSIONS = {
    ".html", ".htm", ".svg", ".docm", ".xlsm", ".pptm", ".iso", ".img",
}

URGENT_PATTERNS = [
    r"\burgent\b",
    r"\bact now\b",
    r"\bverify (?:now|immediately|your (?:account|identity|password))\b",
    # "account suspended", "account will be suspended", "account has been locked"
    r"\baccount (?:\w+ ){0,3}(?:suspended|locked|disabled|closed|terminated)\b",
    r"\bpassword (?:\w+ ){0,3}(?:expires?|expired)\b",
    # A deadline only counts with a demand or a threat, because shops often say
    # things like "points are added within 48 hours"
    r"\b(?:must|please|need to|failure to)\b[^.!?]{0,60}\bwithin \d+ hours\b",
    r"\bwithin \d+ hours,? (?:or (?:your|you|we|the)|otherwise|to avoid)\b",
    r"\bfinal (?:warning|notice)\b",
]

# Offers of easy money or a vague partnership from a stranger
SCAM_PATTERNS = [
    r"\b(?:earn|make|making|earning) (?:some )?(?:extra|additional|easy|passive) (?:income|money|cash)\b",
    r"\bsplit (?:the |our )?(?:earnings|profits?|income|money)\b",
    r"\bbenefit financially\b",
    r"\bfinancial(?:ly)? (?:freedom|free|rewarding)\b",
    r"\b(?:new |great |exciting )?business (?:opportunity|opportunities|proposal)\b",
    r"\b(?:work|working) together\b",
    r"\bguaranteed (?:income|profits?|returns?)\b",
    r"\bwork from home\b",
]

# Link text such as "report.pdf" looks like a domain but is a file name.
FILE_NAME = re.compile(r"\.(?:pdf|docx?|xlsx?|pptx?|txt|csv|png|jpe?g|html?|js)$", re.I)


def load_email(path):
    with open(path, "rb") as f:
        return BytesParser(policy=policy.default).parse(f)


def get_domain(header):
    address = parseaddr(str(header or ""))[1]
    return address.rpartition("@")[2].lower()


def check_reply_to(msg):
    sender = get_domain(msg["From"])
    headers = [str(h) for h in msg.get_all("Reply-To", [])]
    # Reply-To can list several addresses, so check them all
    replies = [get_domain(address) for _, address in getaddresses(headers)]
    different = [reply for reply in replies if reply and not same_site(reply, sender)]
    if different:
        domains = ", ".join(dict.fromkeys(different))
        return 25, f"Reply-To domain ({domains}) differs from From ({sender})"
    return None


def check_auth(msg):
    headers = " ".join(str(h) for h in msg.get_all("Authentication-Results", []))
    results = re.findall(r"\b(spf|dkim|dmarc)\s*=\s*(\w+)", headers.lower())
    if not results:
        # Unknown rather than failed, so it only earns a few points.
        return 10, "No SPF, DKIM or DMARC results, so the sender is unverified"

    failed = [f"{name}={result}" for name, result in results
              if result in ("fail", "softfail")]
    if failed:
        # dict.fromkeys removes duplicates but keeps the order
        return 30, f"Authentication failed: {', '.join(dict.fromkeys(failed))}"
    return None


class HTMLReader(HTMLParser):
    """Collects the visible text and every link as (href, link text)."""

    def __init__(self):
        super().__init__()
        self.text = []
        self.links = []
        self.href = None
        self.link_text = []
        self.hidden = False

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.end_link()
            self.href = dict(attrs).get("href")
        elif tag in ("script", "style"):
            self.hidden = True

    def handle_endtag(self, tag):
        if tag == "a":
            self.end_link()
        elif tag in ("script", "style"):
            self.hidden = False

    def handle_data(self, data):
        if self.hidden:
            return
        self.text.append(data)
        if self.href:
            self.link_text.append(data)

    def end_link(self):
        if self.href:
            self.links.append((self.href, "".join(self.link_text).strip()))
        self.href = None
        self.link_text = []


def read_body(msg):
    """Return (visible text, links) from the text parts of the email."""
    text, links = [], []
    for part in msg.walk():
        if part.is_attachment():
            continue
        if part.get_content_type() not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except LookupError:  # the email names a charset Python doesn't know
            content = part.get_payload(decode=True).decode("utf-8", "replace")

        if part.get_content_type() == "text/html":
            reader = HTMLReader()
            reader.feed(content)
            reader.close()
            reader.end_link()  # in case the last <a> was never closed
            text.extend(reader.text)
            links.extend(reader.links)
        else:
            text.append(content)
    return " ".join(text), links


def url_domain(url):
    try:
        host = urlsplit(url.strip()).hostname or ""
    except ValueError:  # malformed URL
        return ""
    return host.lower().removeprefix("www.")


def shown_domain(text):
    """Return the domain that link text claims to go to, or ""."""
    url = re.search(r"https?://\S+", text, re.I)
    if url:
        return url_domain(url.group())
    # Otherwise the whole text must look like a domain, e.g. "bank.example/login"
    bare = re.fullmatch(r"((?:[a-z0-9-]+\.)+[a-z]{2,})(?:/\S*)?", text, re.I)
    if bare and not FILE_NAME.search(text):
        return bare.group(1).lower().removeprefix("www.")
    return ""


def same_site(a, b):
    """True if the domains match or one is a subdomain of the other."""
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def check_links(msg):
    _, links = read_body(msg)
    mismatches = []
    for href, text in links:
        shown, actual = shown_domain(text), url_domain(href)
        if shown and actual and not same_site(shown, actual):
            mismatches.append(f"shows {shown} but goes to {actual}")
    if mismatches:
        return 30, f"Misleading link: {'; '.join(dict.fromkeys(mismatches))}"
    return None


def check_attachments(msg):
    programs, risky = [], []
    for part in msg.walk():
        name = part.get_filename() or ""
        extension = PurePath(name.strip(" .")).suffix.lower()
        if extension in PROGRAM_EXTENSIONS:
            programs.append(name)
        elif extension in RISKY_EXTENSIONS:
            risky.append(name)

    if programs:
        # Enough to reach High without any other warning sign
        return 50, f"Program attached: {', '.join(programs + risky)}"
    if risky:
        return 30, f"Risky attachment: {', '.join(risky)}"
    return None


def find_phrases(msg, patterns):
    """Return the first match for each pattern in the subject or body."""
    body, _ = read_body(msg)
    # Collapse line breaks and repeated spaces so phrases still match
    text = " ".join(f"{msg['Subject'] or ''} . {body}".lower().split())
    return [match.group() for pattern in patterns
            if (match := re.search(pattern, text))]


def check_urgency(msg):
    found = find_phrases(msg, URGENT_PATTERNS)
    if found:
        phrases = ", ".join(f'"{phrase}"' for phrase in found)
        return 15, f"Urgent wording: {phrases}"
    return None


def check_scam_wording(msg):
    found = find_phrases(msg, SCAM_PATTERNS)
    # One phrase alone is common in genuine email, so look for at least two
    if len(found) >= 2:
        phrases = ", ".join(f'"{phrase}"' for phrase in found)
        return 20, f"Money or partnership offer: {phrases}"
    return None


def check_junk_verdict(msg):
    """Use the verdict the mail provider's spam filter left in the headers."""
    # Outlook: a spam confidence level of 5 or more means spam
    level = re.match(r"\s*(\d+)", str(msg["X-MS-Exchange-Organization-SCL"] or ""))
    delivery = str(msg["X-Microsoft-Antispam-Mailbox-Delivery"] or "")
    # SpamAssassin, used by many other mail servers
    flag = str(msg["X-Spam-Flag"] or "").strip().lower()
    status = str(msg["X-Spam-Status"] or "").strip().lower()

    if (level and int(level.group(1)) >= 5 or "RF:JunkEmail" in delivery
            or flag == "yes" or status.startswith("yes")):
        # Only a few points, because genuine adverts are often marked as spam too
        return 15, "Your mail provider marked this as spam"
    return None


CHECKS = [
    check_auth,
    check_reply_to,
    check_links,
    check_attachments,
    check_urgency,
    check_scam_wording,
    check_junk_verdict,
]


def main():
    if len(sys.argv) != 2:
        sys.exit("Usage: python analyze.py <file.eml>")

    path = sys.argv[1]
    try:
        msg = load_email(path)
    except OSError as error:
        sys.exit(f"Could not read {path}: {error.strerror}")
    if not msg["From"]:
        sys.exit(f"{path} does not look like an email (no From header)")

    findings = [result for check in CHECKS if (result := check(msg))]
    score = sum(points for points, _ in findings)
    level = "High" if score >= 50 else "Medium" if score >= 20 else "Low"

    print(f"Risk: {level} ({score} points)")
    for points, reason in findings:
        print(f"  +{points}  {reason}")


if __name__ == "__main__":
    main()
