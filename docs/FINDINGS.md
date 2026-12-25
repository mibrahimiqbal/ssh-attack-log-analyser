# What two weeks of real SSH attacks look like

I analysed 14 days of logs from one decoy SSH server, from 13 to 26 May 2019.
In that time, 698 IP addresses made 100,547 login attempts.

**The main finding:** 171 IP addresses planted the same SSH key, which points to
one coordinated attack. Rules that count failed logins per IP address flagged
none of them.

The logs come from the [CyberLab honeynet dataset](https://doi.org/10.5281/zenodo.3687527).
I didn't collect them. [Where the data comes from](#where-the-data-comes-from)
explains what they can and can't show.

## 1. One attack hid behind hundreds of addresses

447 addresses used the same SSH program, `libssh2_1.8.2`. Each looked harmless:

- Half of those that tried to log in made two attempts or fewer in two weeks.
  The most any of them made was 13.
- They rarely repeated each other. Their 1,438 attempts used 1,201 different
  username and password pairs, as if they were sharing one long list.

After getting in, 171 of them planted **the same SSH key**. That key would let
its owner come back even after the password was changed. They also turned off
the command history to hide what they did.

| Rule | How many of the 171 it flagged |
|---|---|
| Password guessing: 20 failures in 5 minutes | 0 |
| Password spraying: 10 usernames, 3 passwords or fewer | 0 |
| **Same SSH key from 3 or more addresses** (added after seeing this) | **171** |

An attacker can change address for every login. It is harder to hide what they
do once they are in. I don't know who was behind this, and the logs don't say.

## 2. Most accepted logins were followed by nothing

The server accepted 73,761 logins. This is what was recorded next:

| What the attacker did | Sessions |
|---|---|
| Nothing recorded | 71,526 (97%) |
| Asked the server to pass on traffic | 1,228 (2%) |
| Ran commands or downloaded files | 1,007 (1%) |

Just 41 addresses made 98% of the accepted logins, all with the username `root`
and the password `admin`. They may have been checking that the login still
worked, but the logs can't prove why.

## 3. A hacked server is useful for sending email

45 addresses asked the server to connect to other computers for them, 117,623
times. This hides the attacker, because the traffic seems to come from the
hacked server. MITRE ATT&CK calls it [Proxy (T1090)](https://attack.mitre.org/techniques/T1090/).

63% of the requests were for ports used to send email (25, 465 and 587). Spam is
a likely reason, but I can't confirm it, because the content isn't in the data.

An alert that only watches for strange commands would miss almost all of this.

## 4. Attacks are automatic and fast

When commands followed a login, the first came after about 1.5 seconds (median).
For traffic requests, it was 1.1 seconds. A person can't respond to an alert that
quickly, so blocking the login matters more than reacting to it.

## Testing my own rules

I tried the password guessing rule with different limits:

| Failures in 5 minutes | Addresses flagged | Flagged, with 5 or more passwords |
|---|---|---|
| 5 | 45 | 41 |
| 10 | 19 | 15 |
| **20 (my rule)** | 15 | **11** |
| 22 | 2 | 2 |

- **It had false positives.** Four of the 15 addresses repeated one password 21
  times, which isn't guessing. The rule now needs at least 5 different passwords.
- **It is fragile.** Nine of the 11 addresses failed exactly 21 times. A limit of
  22 would miss them all.
- **The time window hardly matters.** With 20 failures, a window of 1 minute flags
  10 addresses. 5 minutes and 60 minutes both flag 11.
- **It can't see accepted logins.** This decoy accepts `root` with `admin`, so the
  busiest addresses never "failed" and weren't flagged.
- **Spraying found nothing.** In this data, addresses that tried many usernames
  also tried many passwords.

I changed these rules after looking at this data, so they need testing on
different data before anyone relies on them.

## What a defender should do

1. **Turn off password logins and use SSH keys.** Every login attempt recorded
   here used a password, so none of them would have worked.
2. **Stop SSH servers from relaying traffic** if nobody needs it
   (`AllowTcpForwarding no`).
3. **Watch for changes to `authorized_keys`.** That was the clearest sign of the
   coordinated attack.
4. **Don't rely only on blocking addresses that fail often.** It stops noisy
   attackers, but not one that spreads out.

## Where the data comes from

- **Source:** Sedlar, U., Kren, M., Štefanič Južnič, L. and Volk, M. (2020).
  *CyberLab honeynet dataset*. Zenodo. <https://doi.org/10.5281/zenodo.3687527>.
  Licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). I converted
  the format and shortened the codes that replace IP addresses.
- **It is one server from 2019.** The full dataset covers about 50, but these 14
  files hold only one. Attacks today may look different.
- **It is a decoy.** It accepts some weak passwords on purpose, so the number of
  accepted logins says nothing about how often real servers are broken into.
- **Commands are incomplete.** The logs name each command Cowrie processed, not
  the full line the attacker typed.
- **Some dates were impossible.** I left out 80 events dated well outside the day
  of their file.
- **An address isn't a person.** Many probably belong to hacked computers.

To check the numbers, follow the README, then run `python tools/findings.py`.
