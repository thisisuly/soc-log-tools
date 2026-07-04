import re, argparse, csv

parser = argparse.ArgumentParser(description="Count failed-login sources in an auth log")
parser.add_argument("logfile", help="path to the log file to scan")
parser.add_argument("--top", type=int, default=10, help="show only the top N sources")
parser.add_argument("--csv", help="write the ranked results to this CSV file")
args = parser.parse_args()

file = open(args.logfile)

counts = {}
hostcount = 0
localcount = 0


for line in file:
    if "authentication failure" in line:
        match = re.search(r"rhost=(\S+)", line)
        if match:
                hostcount += 1
                host = match.group(1)
                counts[host] = counts.get(host, 0) + 1
        else:
            localcount += 1

count = hostcount + localcount

ranked = sorted(counts.items(), key=lambda pair: pair[1], reverse=True)

if args.csv:
    with open(args.csv, "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["host", "hits"])
        for host, hits in ranked:
            writer.writerow([host, hits])
    print(f"Wrote {len(ranked)} rows to {args.csv}")

for host, hits in ranked[:args.top]:
    print(f"Host Address: {host}, Number of hits: {hits:4}")
print("Login Attempts: ", count, "Remote Login Attempts: ", hostcount, "Local Login Attempts: ", localcount, "Unique Sources: ", len(counts))


