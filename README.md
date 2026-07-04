# SOC Log Tools

> Command-line Python tools that turn noisy security logs into ranked, actionable indicators.

A small toolkit of defender-focused Python scripts for triaging security data under volume.
Built to make the manual parts of log analysis faster: instead of eyeballing thousands of log
lines or combing a threat report by hand, these tools surface the indicators that matter and
rank them so you know what to investigate first.

## Why

**`count_failures.py`** makes the task of filtering for attacks easier: it shows which IP
addresses are hitting the network and how many times, so you can quickly determine which
sources deserve investigation — in a timely way, when an auth log has thousands of lines.

**`ioc_extract.py`** saves manually combing reports for indicators: it pulls every IP, hash,
URL, and email out of a threat advisory (or any text) in a single pass, so you don't have to
hunt through prose by hand and risk missing one.

## Tools

### `count_failures.py` — failed-login triage
Parses an auth log, counts `authentication failure` events per source, and ranks the worst
offenders. Splits remote vs. local attempts and reports unique sources. Optional CSV export.

### `ioc_extract.py` — IOC extraction
Scans any text file for indicators of compromise — IPv4, IPv6, URLs, MD5/SHA1/SHA256 hashes,
and emails — grouped by type and counted. IP matches are validated with the standard-library
`ipaddress` module, so malformed addresses and timestamps are filtered out automatically.

## Usage

Both tools take a file path and run on the command line. Sample data (`sample_auth.log`) is a
real 2005 SSH brute-force log from the [loghub](https://github.com/logpai/loghub) dataset.

### count_failures.py

```
python3 count_failures.py sample_auth.log --top 5
```

```
Host Address: 150.183.249.110, Number of hits:   80
Host Address: n219076184117.netvigator.com, Number of hits:   23
Host Address: 207.243.167.114, Number of hits:   23
Host Address: 60.30.224.116, Number of hits:   20
Host Address: 195.129.24.210, Number of hits:   15
Login Attempts:  490 Remote Login Attempts:  489 Local Login Attempts:  1 Unique Sources:  47
```

Options:
- `--top N` — show only the top N sources (default 10)
- `--csv FILE` — write the full ranked results to a CSV file

### ioc_extract.py

```
python3 ioc_extract.py sample_iocs.txt
```

```
== ipv4 (3 unique) ==
 3 x 185.220.101.47
 1 x 45.137.21.9
 1 x 192.168.1.50

== ipv6 (1 unique) ==
 1 x 2001:db8:85a3::8a2e:370:7334

== url (3 unique) ==
 1 x http://evil-c2-server.net/gate.php
 1 x https://cdn.malware-host.ru/payload.bin
 1 x https://185.220.101.47/stage2

== md5 (2 unique) ==
 1 x 5d41402abc4b2a76b9719d911017c592
 1 x d41d8cd98f00b204e9800998ecf8427e
```
*(sha1, sha256, and email output trimmed for brevity)*

## What I learned

- **Match loose, validate strict.** I didn't hand-build a full IPv6 regex — the extra
  complexity wasn't worth the hassle when `is_valid_ip()` (backed by `ipaddress`) could
  validate matches cleanly and catch the edge cases for me.
- **Lean on the standard library.** No utility in writing my own version of `ipaddress` or
  `argparse` when a well-known, heavily-used standard already exists and is more reliable than
  anything I'd roll myself.
- **Don't drop data silently.** I added a check so the parsing can't quietly discard lines it
  doesn't understand — if the numbers don't reconcile, I want to know.
- **Extraction ≠ triage.** The tool finds indicators of compromise, but it can still return
  false positives — it takes an analyst to determine what the results actually *mean*.

## Data

`sample_auth.log` is from the [loghub](https://github.com/logpai/loghub) collection of system
log datasets (Linux 2k log). `sample_iocs.txt` is a synthetic threat advisory created for testing.

## Requirements

Python 3 — standard library only, no external dependencies.
