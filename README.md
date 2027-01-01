# Phishing Email Analyzer

A small command-line tool that reads an `.eml` file, checks it for common signs of phishing, and prints a risk level with the reasons behind it.

**A high score is a prompt to investigate, not proof of phishing. A low score does not mean an email is safe.**

## Usage

You need Python 3.9 or later. There is nothing else to install.

```
python analyze.py Sample/sample.eml
```

```
Risk: High (105 points)
  +30  Authentication failed: spf=fail, dmarc=fail
  +25  Reply-To domain (account-check.example) differs from From (university.example)
  +30  Misleading link: shows university.example but goes to login.account-check.example
  +20  Account demand: "account will be suspended", "urgent", "verify now"
```

<!-- Save your screenshot as screenshot.png in this folder, then replace this comment with:
![The analyzer rating a sample email as High risk](screenshot.png)
-->

The tool only reads the file. It does not open links, run attachments or send anything over the network.

## How the scoring works

Each check adds points at most once, however many problems it finds. If a check has two scores, only the higher one that applies is used.

| Check | Points | What triggers it |
|---|---|---|
| Authentication | 30 | SPF, DKIM or DMARC is `fail` or `softfail` in the `Authentication-Results` header |
| Authentication | 10 | There are no SPF, DKIM or DMARC results, so the sender is unverified |
| Reply-To | 25 | A Reply-To address uses a different domain from the From address. Skipped for mailing lists |
| Sender name | 30 | The sender's name mentions a brand in `brands.json`, or your own domain, but the address is from somewhere else |
| Links | 30 | The link text shows one domain but the link goes to another |
| Attachments | 50 | A program or script is attached, such as `.exe`, `.js` or `.bat`. This is High on its own |
| Attachments | 30 | Another risky file type is attached, such as `.html` or `.docm` |
| Wording | 20 | Demands about an account or mailbox, such as "verify your account" or "pending messages" |
| Wording | 15 | Other urgent phrases, such as "act now" or "verify now" |

The points are added up:

| Total | Risk level |
|---|---|
| 0–19 | Low |
| 20–49 | Medium |
| 50 or more | High |

I chose the points and thresholds by judgement. They have not been tuned on real phishing data.

## Sample emails

Every email in `Sample` is made up. They use reserved `.example` domains, and the attachments contain only a line of harmless text.

| File | Result | What it shows |
|---|---|---|
| `sample.eml` | High (105) | Four warning signs together |
| `macro_invoice.eml` | High (60) | SPF softfail and a macro-enabled document |
| `password_expiry.eml` | High (60) | No authentication results, a misleading link and a demand about a password |
| `double_extension.eml` | High (50) | A program named to look like a PDF |
| `html_attachment.eml` | Medium (45) | An HTML attachment and urgent wording |
| `brand_display_name.eml` | Medium (30) | A sender named "PayPal Security" on an unrelated domain |
| `disguised_link.eml` | Medium (30) | A real-looking domain placed before an `@` in the link |
| `reply_to_second_address.eml` | Medium (25) | An outside address hidden second in Reply-To |
| `false_alarm_newsletter.eml` | Medium (30) | **Wrong result:** a normal newsletter with a tracking link |
| `missed_click_here.eml` | Low (0) | **Wrong result:** a phishing email that avoids every check |
| `clean.eml` | Low (0) | A normal email with a link to a subdomain |
| `clean_pdf.eml` | Low (0) | A normal email with a PDF |
| `clean_subdomain_reply.eml` | Low (0) | A normal email with replies going to a subdomain |
| `clean_mailing_list.eml` | Low (0) | A mailing list email with replies going to the list |

## Analyze every sample at once

```
python run-tests.py
```

This runs `analyze.py` on every `.eml` file in the `Sample` and `Real` folders. To check more emails, add them to a folder and run it again. Put real emails in `Real`, which you may need to create.

## Run the unit tests

```
python -m unittest
```

## Measure the accuracy

```
python evaluate.py <data folder>
```

This scores labelled phishing and genuine emails, then shows how many were flagged and which checks fired. The data folder needs the Nazario files saved as `phishing-2015.mbox` and so on, and the SpamAssassin archives `easy_ham`, `easy_ham_2` and `hard_ham` as `.tar.bz2`. Your own genuine emails go in `Real/Genuine`.

The 2025 phishing and about 30% of the genuine emails are kept back for one final test with `--final`. See [RESULTS.md](RESULTS.md) for the scores so far.

## Limits

- **Passing authentication does not make an email safe.** Attackers can set up SPF, DKIM and DMARC for domains they own.
- **The authentication header can be forged.** Only results added by your own mail server can be trusted, and the tool cannot tell who added them.
- **Missing results are not proof of anything.** Some genuine emails have none, for example messages exported from a Sent folder.
- **Only the brands in `brands.json` are recognised.** The list has 20 brands and may not include every domain they really use. Misspelled names, such as "PayPaI" with a capital i, are missed.
- **Some brand names are also ordinary names.** A person called Chase would be flagged.
- **Mailing list headers can be forged.** An attacker can add one to skip the Reply-To check. I accepted this because mailing lists caused most of the false alarms.
- **Tracking links cause false alarms.** So do links between subdomains of one company, such as `mail.` and `accounts.`.
- **Links with ordinary text are not checked.** "Click here" does not claim a destination, so there is nothing to compare.
- **Attachments are judged by name only.** Their contents are not scanned, and archives such as `.zip` are not opened or flagged.
- **Only phishing is in scope.** Spam and scams that only offer money or start a conversation are not checked for, so they will often score Low.
- **Genuine account emails can use the same wording.** A real "your mailbox is full" notice is rated Medium.
- **Wording is matched against a short English list.** Other phrases, other languages and text inside images are missed.
- **Files without a From header are rejected** rather than scored.

## Privacy

Real emails contain personal data. Keep them in the `Real` folder, which git ignores, and never in `Sample`. Don't attach them to issues.

## Possible next steps

- Unit tests for the remaining checks
- VirusTotal lookups for links and attachments
- A simple web page
