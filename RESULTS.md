# Results

Medium or High counts as flagged. These are tuning emails, so the numbers will look better than the final test.

## Before adding any checks

| Emails | Flagged | Rate |
|---|---|---|
| Phishing, Nazario 2015–2024 | 1079 of 2974 | 36.3% caught |
| Genuine, SpamAssassin `easy_ham` | 351 of 1767 | 19.9% false alarms |
| Genuine, SpamAssassin `easy_ham_2` | 191 of 977 | 19.5% false alarms |
| Genuine, SpamAssassin `hard_ham` | 31 of 161 | 19.3% false alarms |

The SpamAssassin emails date from around 2002 and have no authentication results, so every one gets 10 points for that.

## Change 1: skip the Reply-To check for mailing lists

Of the 546 genuine emails this check flagged, 536 had mailing list headers, compared with 10 of the 227 phishing emails it flagged.

| Emails | Before | After |
|---|---|---|
| Phishing caught | 1079 of 2974 (36.3%) | 1072 of 2974 (36.0%) |
| False alarms, all SpamAssassin | 573 of 2905 (19.7%) | 47 of 2905 (1.6%) |
| False alarms, `hard_ham` only | 31 of 161 (19.3%) | 27 of 161 (16.8%) |
| False alarms, my own recent emails | 2 of 36 (5.6%) | 2 of 36 (5.6%) |

## Change 2: ignore a Reply-To that has no address

Genuine PayPal receipts put only a name in Reply-To, and the tool treated that name as a domain. I found this by adding receipts to my own emails, so there are now 43 of them instead of 36.

| Emails | Before | After |
|---|---|---|
| Phishing caught | 1072 of 2974 (36.0%) | 1067 of 2974 (35.9%) |
| False alarms, all SpamAssassin | 47 of 2905 (1.6%) | 47 of 2905 (1.6%) |
| False alarms, my own recent emails | 5 of 43 (11.6%) | 3 of 43 (7.0%) |

## Change 3: check the sender name

Flags a sender name that mentions a well-known brand, or the recipient's own domain, when the address is from somewhere else.

| Emails | Before | After |
|---|---|---|
| Phishing caught | 1067 of 2974 (35.9%) | 1777 of 2974 (59.8%) |
| False alarms, all SpamAssassin | 47 of 2905 (1.6%) | 48 of 2905 (1.7%) |
| False alarms, `hard_ham` only | 27 of 161 (16.8%) | 28 of 161 (17.4%) |
| False alarms, my own recent emails | 3 of 43 (7.0%) | 3 of 43 (7.0%) |

The brands were chosen from these same phishing emails, and one brand (USAA) accounts for many of the matches, so expect a lower catch rate in the final test.

## Change 4: look for demands about an account

The wording check now gives 20 points, enough for Medium, to phrases such as "verify your account" or "pending messages". Other urgent wording still gets 15.

| Emails | Before | After |
|---|---|---|
| Phishing caught | 1777 of 2974 (59.8%) | 2201 of 2974 (74.0%) |
| False alarms, all SpamAssassin | 48 of 2905 (1.7%) | 54 of 2905 (1.9%) |
| False alarms, `hard_ham` only | 28 of 161 (17.4%) | 28 of 161 (17.4%) |
| False alarms, my own recent emails | 3 of 43 (7.0%) | 3 of 43 (7.0%) |

I tried two more groups of phrases and left them out:

- "Update your profile" and similar appeared in 2 of my 43 genuine emails.
- "Unusual sign-in" and similar caught only 21 more phishing emails, and genuine security alerts use the same words.

My own emails include few account alerts, so the real false alarm rate may be higher.

Datasets: [Nazario phishing corpus](https://monkey.org/~jose/phishing/) by Jose Nazario (CC-BY-4.0) and the [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/).
