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

Datasets: [Nazario phishing corpus](https://monkey.org/~jose/phishing/) by Jose Nazario (CC-BY-4.0) and the [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/).
