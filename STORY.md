# Case File 4: Root Cause

The client is a small web hosting shop, and the question this time
isn't "did something happen" -- their own monitoring already told
them that. The question is "how far did it get, and is it still
there."

That second half is the part people get wrong. A server reboots for
routine maintenance, the strange process is gone, and everyone treats
that as the end of the story. Latchkey's analyst has seen this
exact mistake enough times to know better: a reboot only ends
whatever wasn't designed to survive one. Anything an attacker
actually wanted to keep, they wrote down somewhere the system
checks on its own -- a cron job, an entry in a file that gets read
back in at login, a key appended to a list nobody audits.

The account logs, the shell history, and the crontab don't lie about
any of this, because none of them were built with hiding anything in
mind. They're just bookkeeping. The attacker's mistake wasn't getting
in. It was assuming nobody would ever read the bookkeeping.
