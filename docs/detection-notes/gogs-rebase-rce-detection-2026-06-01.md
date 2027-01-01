# Detecting the Gogs Rebase RCE (CVE-2026-52806)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_gogs_rebase_rce_t1059_004](../../resources/examples/execution/observed_gogs_rebase_rce_t1059_004.yml) | `c1c6a4a7-9795-5282-80c7-11da044740ae` | high | T1059.004, T1190 |
<!-- /NOTE-RULES -->

Upgrade Gogs to 0.14.3 or later. Until then, and to look for earlier attacks, one process event shows the exploit: the Gogs server starts `git rebase` with an `--exec` flag. The flaw was published in May 2026 without a fix, and The Hacker News, citing Wiz, later reported that a cryptojacking campaign used it in June 2026.

## What the flaw does

Gogs offers a "Rebase before merging" option on pull requests. It runs `git rebase <base_branch> <head_branch>` in a temporary directory and passes the base branch name without a `--` separator. Git therefore reads a branch name that starts with a dash as a flag.

`git rebase` has an `--exec` flag that runs a shell command after each replayed commit. An attacker who can open a pull request can name a branch `--exec=<command>`, and git runs that command as the Gogs server user. Any account is enough, so on a server with open registration anybody can do it.

The attacker can then read every repository on the server and the credentials stored there. Rapid7 scored the flaw 9.4 (CVSS 4.0). A Metasploit module, `multi/http/gogs_rebase_rce`, is public.

## What the rule looks for

The rule reads `process_creation` events on Linux. All three must be true:

- the process image ends with `/git`;
- the command line contains `rebase` and either `--exec` or ` -x `;
- the parent process image ends with `/gogs`.

The third condition matters most. Developers and CI systems also run `git rebase --exec "make test"`, but from a shell, an editor or a runner. Their parent is not Gogs, so they do not match.

## What it misses

- **A shell in between.** If your installation starts git as `gogs -> sh -c "git rebase --exec=<cmd>"`, the parent of git is `sh` and the rule stays quiet. Look for a `sh -c` command line with `git rebase` and `--exec` whose parent is Gogs.
- **Gogs on Windows.** The rule reads Linux events only.
- **A renamed Gogs binary.**

The number of false alerts is not measured: the clean recordings this project uses hold no Linux process events (see [rule-evidence.json](../rule-evidence.json)).

## A second signal in the web log

Look for pull requests whose base or head branch name starts with `--`. This shows the malicious branch when it is used in a pull request, also when a shell sits between Gogs and git. This project has no rule for it.

## What to do

1. Upgrade to 0.14.3 or later.
2. If you cannot upgrade yet, close open registration and turn off the rebase option.
3. Deploy the rule and search your stored process events back to May 2026.
4. After a hit, replace the tokens and credentials that were stored on the server.

---

*Detection content from WinstonRedGuard (WRG-11). References: [GHSA-qf6p-p7ww-cwr9](https://github.com/advisories/GHSA-qf6p-p7ww-cwr9), [Rapid7 disclosure](https://www.rapid7.com/blog/post/ve-authenticated-rce-via-argument-injection-gogs-unfixed/), [The Hacker News coverage](https://thehackernews.com/2026/05/critical-gogs-rce-vulnerability-lets.html).*
