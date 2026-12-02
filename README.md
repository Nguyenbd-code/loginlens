# LoginLens

Find brute-force and password-spraying attacks in Linux SSH login logs.

Every Linux server that's reachable from the internet gets SSH login attempts from strangers all day. Most of it is harmless background noise, but some of it is a real attack: someone guessing one account's password over and over, or trying a few common passwords across every account they can think of. LoginLens reads the server's login log (`/var/log/auth.log`), turns each line into a structured event, and pulls out the activity worth looking at.

**Live demo:** [the report for the included sample log](https://nguyenbd-code.github.io/loginlens/)

![LoginLens report showing a timeline of failed logins with three attacks highlighted](docs/report-screenshot.png)

## Quick start

Requires Python 3.10 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/Nguyenbd-code/loginlens.git
cd loginlens
pip install -e ".[dev]"

loginlens detect sample/auth.log --year 2026
loginlens report sample/auth.log --year 2026 --out report.html   # open report.html in a browser
```

Output on the included sample log:

```
4 alert(s)

[CRITICAL] success_after_failures   203.0.113.135    2026-10-12 21:59:50
           'leilani' logged in after 36 failed attempts from this IP  (accounts: leilani)
           MITRE ATT&CK: T1110.001 Brute Force: Password Guessing, T1078.003 Valid Accounts: Local Accounts
[HIGH    ] password_spray           198.51.100.79    2026-10-12 15:52:31
           23 different accounts tried in 24 min  (accounts: alice, demo, dev +20 more)
           MITRE ATT&CK: T1110.003 Brute Force: Password Spraying
[MEDIUM  ] brute_force              203.0.113.45     2026-10-12 01:03:35
           60 failed passwords for 'root' in 3 min  (accounts: root)
           MITRE ATT&CK: T1110.001 Brute Force: Password Guessing
[MEDIUM  ] brute_force              203.0.113.135    2026-10-12 21:59:50
           36 failed passwords for 'leilani' in 2 min  (accounts: leilani)
           MITRE ATT&CK: T1110.001 Brute Force: Password Guessing
```

The break-in shows up twice on purpose: it was a brute force that worked, so it trips both rules, and the critical alert goes to the top. Each alert is tagged with its MITRE ATT&CK technique. Add `--json` for machine-readable output.

For plain counts instead of alerts, use `summary`:

```bash
loginlens summary sample/auth.log --year 2026
```

Example summary output:

```
Login attempts:   161
Time range:       2026-10-12 00:05:05 to 2026-10-12 23:54:50
Successful:       26
Failed:           135
Unknown users:    32
Source IPs:       20

Top 5 IPs by failed attempts:
  203.0.113.45   60
  203.0.113.135  36
  198.51.100.79  23
  192.0.2.79     2
  192.0.2.177    2

Top 5 targeted usernames:
  root           64
  leilani        37
  test           6
  admin          4
  ubuntu         4
```

The top three IPs are the attacks planted in the sample. The rest is ordinary scanner noise.

## How it works

**1. Parsing** ([`loginlens/parser.py`](loginlens/parser.py))

The SSH server writes lines like this:

```
Oct 12 01:03:35 web01 sshd[4491]: Failed password for root from 203.0.113.45 port 55620 ssh2
Oct 12 01:03:38 web01 sshd[4491]: message repeated 2 times: [ Failed password for root from 203.0.113.45 port 55620 ssh2]
Oct 12 09:14:02 web01 sshd[4620]: Accepted publickey for brandon from 10.0.0.11 port 40112 ssh2: ED25519 SHA256:...
```

The parser turns each login attempt into an `AuthEvent` with a timestamp, username, source IP, outcome (`success`, `failure` or `invalid_user`) and the original line kept as evidence. It handles both the classic syslog timestamp and the newer ISO 8601 format, expands `message repeated N times` lines into N events, validates IP addresses (IPv4 and IPv6), and skips lines that aren't login attempts.

**2. Sample data** ([`loginlens/generate.py`](loginlens/generate.py))

Real server logs contain real usernames and IP addresses, so they don't belong in a public repo. LoginLens includes a generator that writes a realistic day on a small server: staff logging in (sometimes after a typo), a deploy bot, a nightly backup, and internet scanners that try once or twice and leave. Then it hides three known attacks in that traffic:

| Attack | What it looks like in the log |
| --- | --- |
| Brute force | One IP, one account, dozens of wrong passwords in a few minutes |
| Password spraying | One IP, a couple dozen different accounts, one guess each, spread out slowly to avoid lockouts |
| Success after failures | Many failed guesses on one account, then a login that worked. The attacker got in. |

Because the attacks are planted, the generator also writes the right answer to [`sample/truth.json`](sample/truth.json), which the detection rules are graded against. The output is seeded, so the same seed always produces the same log.

```bash
loginlens generate --out my.log --truth my-truth.json --seed 7 --days 3
```

Attacker IPs use the ranges reserved for documentation (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`), so none of them belong to anyone real.

**3. Detection** ([`loginlens/detect.py`](loginlens/detect.py))

Each rule looks at activity from one source IP inside a sliding time window:

| Rule | Fires when | Default threshold | Severity |
| --- | --- | --- | --- |
| Brute force | Many failed passwords on **one** account | 10 failures in 10 min | Medium |
| Password spraying | Failures across **many** accounts | 10 accounts in 1 hour | High |
| Success after failures | A login that worked right after a run of failures from the same IP | 5 failures in the 30 min before | Critical |

A long attack produces one alert, not one per window, and a staff member who mistypes once and then logs in doesn't trigger anything. Thresholds live in `DetectionConfig` and can be tuned.

**4. Evaluation** ([`loginlens/evaluate.py`](loginlens/evaluate.py))

`evaluate` runs detection and compares the alerts against the ground truth: every planted attack should be caught by the right rule, and no alert should land on an innocent IP.

```
$ loginlens evaluate sample/auth.log sample/truth.json --year 2026
Detected 3/3 planted attacks, 0 false positive(s)

  [found]  brute_force              203.0.113.45     60 failed passwords for 'root' in 3 min
  [found]  password_spray           198.51.100.79    23 different accounts tried in 24 min
  [found]  success_after_failures   203.0.113.135    'leilani' logged in after 36 failed attempts from this IP
```

It exits with code 2 if anything is missed or falsely flagged, so it can run in CI.

**5. Report** ([`loginlens/report.py`](loginlens/report.py))

`report` writes one self-contained HTML page: summary counts, a timeline of failed logins in 15-minute slots with each attack drawn as a band over it, the alerts table, and the top IPs by failed attempts. There's no JavaScript and nothing loaded from outside, so it opens anywhere and can be hosted as a static page. See [`sample/report.html`](sample/report.html).

Usernames in an SSH log are whatever the attacker typed, so they can contain HTML. Every value from the log is escaped before it goes into the page, and a test feeds in a `<script>` username to make sure it comes out as plain text.

**6. MITRE ATT&CK** ([`loginlens/mitre.py`](loginlens/mitre.py))

[MITRE ATT&CK](https://attack.mitre.org/) is the standard catalog of attacker techniques. Every alert is tagged with the techniques it matches, so it lines up with how other security tools and reports describe the same activity:

| Rule | Technique | Tactic |
| --- | --- | --- |
| Brute force | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) | Credential Access |
| Password spraying | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) | Credential Access |
| Success after failures | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) + [T1078.003 Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/) | Credential Access, Initial Access |

The IDs appear in `detect` output, in the `mitre` field of `--json`, and as links in the report.

## Running the tests

```bash
pytest
```

The tests cover each log format the parser understands and the lines it should ignore, each detection rule's thresholds and edge cases (typos, slow attacks, timezones), an end-to-end check that detection finds every planted attack with no false alarms across 25 different generated logs, and the report (including escaping of hostile usernames).

## What's done

- [x] Parse SSH login lines from `auth.log`
- [x] Generate sample logs with planted attacks and ground truth
- [x] `summary` command
- [x] Detection rules: brute force, password spraying, success after failures
- [x] `evaluate` command to grade detection against ground truth
- [x] HTML report with a timeline of attacks
- [x] Map findings to MITRE ATT&CK techniques
- [x] Live demo on GitHub Pages
