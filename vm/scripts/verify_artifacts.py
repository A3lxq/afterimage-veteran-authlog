#!/usr/bin/env python3
"""
Shared forensic-extraction core for afterimage-veteran-authlog.

Independently re-reads the three plain-text files (auth.log,
.bash_history, crontab.txt) with plain string/regex scanning -- never
imports or calls anything from generate_artifacts.py / the generator.
This is the real "grep a Linux host's own log/history/cron files"
technique.

Usage: python3 verify_artifacts.py <path-to-extracted-triage-dir>
  (the directory must contain auth.log, .bash_history, crontab.txt)
Prints a JSON object {"1": "<flag>", ..., "10": "<flag>"} to stdout.
"""
import json
import os
import re
import sys

FLAG_RE = re.compile(r"(" + re.escape(os.environ.get("FLAG_PREFIX", "HLC")) + r"\{[0-9a-f]{10}\})")


def all_flags_in_order(text):
    return FLAG_RE.findall(text)


def main():
    triage_dir = sys.argv[1]
    with open(os.path.join(triage_dir, "auth.log")) as f:
        auth_log = f.read()
    with open(os.path.join(triage_dir, ".bash_history")) as f:
        bash_history = f.read()
    with open(os.path.join(triage_dir, "crontab.txt")) as f:
        crontab = f.read()

    results = {}

    # Flags 1-4, 9: in chronological order of appearance in auth.log.
    auth_flags = all_flags_in_order(auth_log)
    mapping_auth = {0: "1", 1: "2", 2: "3", 3: "4", 4: "9"}
    for i, flag in enumerate(auth_flags):
        if i in mapping_auth:
            results[mapping_auth[i]] = flag

    # Flag 5: embedded in the curl download URL (hex chars only, no
    # braces -- reconstruct the full flag form).
    m = re.search(r"http://\S+/payload/([0-9a-f]{10})\.sh", bash_history)
    if m:
        results["5"] = f"{os.environ.get('FLAG_PREFIX', 'HLC')}{{{m.group(1)}}}"

    # Flags 6, 10: remaining flags in .bash_history, in order.
    history_flags = all_flags_in_order(bash_history)
    mapping_hist = {0: "6", 1: "10"}
    for i, flag in enumerate(history_flags):
        if i in mapping_hist:
            results[mapping_hist[i]] = flag

    # Flags 7, 8: in crontab.txt, in order.
    cron_flags = all_flags_in_order(crontab)
    mapping_cron = {0: "7", 1: "8"}
    for i, flag in enumerate(cron_flags):
        if i in mapping_cron:
            results[mapping_cron[i]] = flag

    print(json.dumps(results))


if __name__ == "__main__":
    main()
