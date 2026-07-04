import re, argparse, ipaddress

parser = argparse.ArgumentParser(description="Extract IOCs from a text file")
parser.add_argument("target", help="file to scan for indicators")
args = parser.parse_args()


def is_valid_ip(s):
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False



Patterns = {

    "ipv4":   r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b",   # 1–3 digits, 4 groups, \b = on word boundaries
    "ipv6": r"(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}", #loose 2-7 groups of hex and colons; Validate in code
      "url":    r"https?://\S+",                              # http OR https (s? = optional s), then non-space run
      "md5":    r"\b[a-fA-F0-9]{32}\b",                       # exactly 32 hex chars
      "sha1":   r"\b[a-fA-F0-9]{40}\b",                       # exactly 40 hex chars
      "sha256": r"\b[a-fA-F0-9]{64}\b",                       # exactly 64 hex chars
      "email":  r"\b[\w.-]+@[\w.-]+\.\w+\b",                  # text@text.tld


    }

from collections import Counter
results = {name: Counter() for name in Patterns}

for line in open(args.target):
    for name, pattern in Patterns.items():
        for match in re.findall(pattern, line):
            if name in ("ipv4", "ipv6") and not is_valid_ip(match):
                continue
            results[name][match] += 1

for name, counter in results.items():
    print(f"\n== {name} ({len(counter)} unique) ==")
    for value, hits in counter.most_common():
        print(f" {hits} x {value}")

