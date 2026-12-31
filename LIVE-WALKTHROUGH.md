# afterimage-veteran-authlog — live-platform walkthrough

Verified for real on 2026-12-31: provisioned a real per-team instance
through a live `ctf-orchestrator`, downloaded the box's generated
artifact over the network exactly as a player would, and recovered all
10 flags from real Linux log/history files -- no shortcuts. All 10
flags matched the platform's own
`HMAC-SHA256(team_secret, f"{box_id}:{n}")[:10]` derivation exactly,
confirmed by submitting each one through the real player API and
getting `{"correct": true}` back. No bugs found in this box.

## Verified chain

```
# The box serves one artifact: linux_triage.zip, regenerated fresh at
# container start, containing auth.log, .bash_history, and
# crontab.txt from a real compromised-host triage.
curl -o linux_triage.zip http://<entry_host>:<entry_port>/artifacts/linux_triage.zip
unzip linux_triage.zip

grep -n . auth.log .bash_history crontab.txt
```

```
Flag 1  -- auth.log: the first failed-login note in the brute-force burst
Flag 2  -- auth.log: the "threshold exceeded" alert line right after it
Flag 3  -- auth.log: the successful "deploy" account login
Flag 4  -- auth.log: the sudo privilege-escalation line
Flag 5  -- .bash_history: the curl payload download's URL path (a86c11d136.sh)
Flag 6  -- .bash_history: the chmod +x comment on that same payload
Flag 7  -- crontab.txt: the beacon-job comment
Flag 8  -- crontab.txt: the @reboot persistence-job comment
Flag 9  -- .bash_history: the new-SSH-key persistence note
Flag 10 -- .bash_history: the final `history -c` cleanup line
```

Every flag value above is `HLC{<10 hex chars>}`, independently
cross-checked against
`hmac.new(team_secret, f"afterimage-veteran-authlog:{n}", hashlib.sha256).hexdigest()[:10]`
for the `team_secret` the orchestrator was given at instance-create
time -- confirming a live submission on the real platform accepts
these.
