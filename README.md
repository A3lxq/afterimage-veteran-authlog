# Afterimage -- Root Cause

![banner](banner.jpeg)

**Difficulty: Veteran tier.** The fourth of eight tiers in
**Afterimage**, a digital-forensics-and-incident-response game --
following Latchkey Forensics' consultants through one case file per
tier. Each box hands you artifacts to analyse, never a service to
break into.

**This box is forensics only -- there is no live target.** Download
`linux_triage.zip`, containing three real, plain-text Linux forensic
files (`auth.log`, `.bash_history`, `crontab.txt`), and recover all 10
flags purely by reading them: a brute-force attack, the account it
compromised, a downloaded payload, and the persistence mechanisms
(cron jobs, an added SSH key) planted to survive a reboot.

> See [`STORY.md`](STORY.md) for the case file.

## The flag chain

All 10 flags are genuinely recoverable from the one shipped artifact
-- no decoys, nothing shaped like a flag is fake. A few lines carry a
bracketed `[case:...]` tag or a shell comment holding the flag -- both
are things a real log line / real shell history genuinely can
contain (sshd logs arbitrary trailing text already; bash_history and
crontab comments are standard), just repurposed here to mark specific
points in the incident.

1-2. **Brute-force burst.** The first failed login, and a
   threshold-exceeded note once the attempts pile up.
3. **The compromised account.** The successful login that ends the
   burst.
4. **Privilege escalation.** The `sudo` line right after.
5. **Payload download.** A `curl` command in `.bash_history` --  the
   flag is in the URL path.
6. **Made executable.** The `chmod +x` line's own comment.
7-8. **Persistence.** Two `crontab.txt` entries' comments -- one
   recurring, one `@reboot`.
9. **Second persistence path.** A new SSH key added to
   `authorized_keys`.
10. **Cover-up attempt.** The very last command in `.bash_history`.

## Running it

This box is built and provisioned per-team by
[ctf-orchestrator](https://github.com/A3lxq/CTF-orchestrator) (Docker
or Kubernetes backend) -- this repo holds the box's own source, which
the orchestrator pulls in as a git submodule under its own
`boxes-src/afterimage-veteran-authlog/`.

To build and run it standalone for testing:
```bash
cd docker
docker build -t ctf-boxes/afterimage-veteran-authlog:latest -f Dockerfile ..
docker run -d -e CTF_SECRET=<any-string> -p 5000:5000 \
    ctf-boxes/afterimage-veteran-authlog:latest
```

Then just download and analyse:
```bash
curl -O http://<host>:5000/artifacts/linux_triage.zip
unzip linux_triage.zip
grep -n . auth.log .bash_history crontab.txt
```

## Flag format

`HLC{xxxxxxxxxx}` -- submit exactly as found.

## Rules

- No decoy flags: everything matching the flag format is real and counts.
- There is no live target in this box. Nothing here needs to be scanned,
  logged into, or attacked -- analyse `linux_triage.zip`.

## More

- [`STORY.md`](STORY.md) -- the in-universe case file
- [`vm/README.md`](vm/README.md) -- native VM/OVA build details
