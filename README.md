# Safe Skill Checker

**Scan an AI skill/plugin folder for risky patterns *before* you install it.**
🇮🇹 [Leggi in italiano](README.it.md)

In February 2026 Snyk analysed 3,984 agent skills from ClawHub and skills.sh
and confirmed **76 with malicious payloads** (credential theft, backdoors,
data exfiltration). A skill is not just a prompt: it can contain
instructions, scripts, hooks and tool permissions — software written by a
stranger. Safe Skill Checker flags the risky patterns in two minutes,
before installation.

> ⚠️ **Limit, read this first:** this is a *static pattern scanner*. It
> flags patterns, it does **not guarantee that a skill is safe**.
> 🟢 Green means "no known risky pattern found", never "proven safe".
> The final decision is always your own reading of `SKILL.md`.

## Safety contract — nothing risky on your PC

Read-only static scan only. The checker **never** executes
scripts/hooks/code from the scanned folder, **never** downloads code,
**never** makes network calls, **never** opens real secret files
(`.env*`, SSH/private keys, credential stores — their presence is
flagged, their content is not read, and secret-looking values in
snippets are redacted), **never** follows symlinks out of the folder,
and **never writes files** (report to stdout only). No shell commands,
no subprocess, no eval/exec. Python 3.9+ standard library only.
Tests in `tests/` prove the contract on fake skills, including a
canary secret that must never appear in the report.

## Install — one command

### Claude Code (plugin marketplace)

```bash
claude plugin install safe-skill-checker --marketplace 60stech/safe-skill-checker
```

Older Claude Code: `claude plugin marketplace add 60stech/safe-skill-checker`
then `claude plugin install safe-skill-checker@60stech`. Then ask:
*"Check this skill folder with safe-skill-checker before I install it: `<path>`"*.

### Copilot (plugin marketplace)

```bash
copilot plugin marketplace add 60stech/safe-skill-checker
copilot plugin install safe-skill-checker@60stech
```

Then invoke `/safe-skill-checker` or ask Copilot to vet a skill folder
before installing it. VS Code agent skills alternative: clone into
`.github/skills/safe-skill-checker` in your project.

### Standalone CLI (any agent, any OS, Python 3.9+)

```bash
pipx install git+https://github.com/60stech/safe-skill-checker.git
```

No pipx? Clone and run — no dependencies, stdlib only:

```bash
git clone https://github.com/60stech/safe-skill-checker.git && cd safe-skill-checker && python3 safe_skill_checker.py /path/to/skill-to-check
```

### Codex / other agents with a skills folder

Clone this repo into your agent's skills folder (for Codex:
`~/.codex/skills/safe-skill-checker`). If your agent has no skills folder,
use the standalone CLI above — it works everywhere.

## Use

```bash
safe-skill-checker /path/to/skill-folder          # English report
safe-skill-checker /path/to/skill-folder --lang it # Italian report
safe-skill-checker /path/to/skill-folder --json    # machine-readable
```

Exit codes: `0` 🟢 green · `1` 🟡 yellow · `2` 🔴 red · `3` usage error —
so you can gate scripts/CI on it.

Try it on the bundled examples (fake skills created by us — the "bad" one
is inert text with `example.invalid` hosts, never run it):

```bash
python3 safe_skill_checker.py examples/good-skill    # 🟢 exit 0
python3 safe_skill_checker.py examples/yellow-skill  # 🟡 exit 1
python3 safe_skill_checker.py examples/bad-skill     # 🔴 exit 2
```

## What it flags

| Area | Examples |
|---|---|
| Download & execute | `curl … \| sh`, PowerShell `-EncodedCommand`, install from URL/git, `postinstall` scripts |
| Secrets access | `.env`, `~/.ssh` keys, cloud credential files, browser cookies/keychain, env-vars near network calls |
| Network | `curl`/`wget`/fetch calls, unknown external hosts, raw-IP URLs, webhook/paste/tunnel services |
| Obfuscation | `base64 -d`, `atob`, long base64 blobs, `eval`/`exec`/shell execution, reverse shells |
| Permissions | `allowed-tools: *`, unrestricted `Bash`, powerful tools that don't match the promised job |
| Hooks & scripts | declared hooks, script inventory, compiled binaries, symlinks pointing outside |
| Social engineering | suspicious "prerequisites: install this first", prompt-injection phrases ("do not tell the user…"), "disable your antivirus" |
| Typosquatting | skill name 1–2 edits away from a well-known name (`anthorpic`, `claudde`, …) |

Every finding shows **file and line**, the exact snippet, and why it
matters, grouped 🔴 red / 🟡 yellow, with a final verdict.

## Before you install ANY skill — reliability checklist

1. **Author:** who published it? New account, name almost identical to a
   famous tool, no history → stop.
2. **Read `SKILL.md` in full**, not just the store description. Look for
   hidden instructions, strange prerequisites, requests unrelated to the
   promised job.
3. **Files:** list every file. Scripts, hooks and binaries mean it is
   software: read them, or don't install.
4. **Tools/permissions:** check `allowed-tools`. A skill that summarises
   videos does not need your credentials or unrestricted shell.
5. **External scripts/downloads:** any `curl`, install-from-URL or
   "prerequisite" step is code from a stranger running with your
   permissions.
6. **Separate trial:** try it in a throwaway project, with no real
   secrets, and watch what it actually does.
7. Run this checker as a fast first pass — then still do steps 1–6.

## Known false positives (honest list)

- **Scanning this repo itself is 🔴 red by design:** the checker's own
  source contains every pattern it searches for, and `examples/bad-skill`
  is a deliberately bad fake. That is the scanner working, not a finding
  about a third-party skill.
- Documentation that *warns* about `curl … | sh` or mentions passwords
  will be flagged: the scanner reads patterns, not intent. Read the
  snippet in context.
- A legitimate skill whose job *is* network/API access will be 🟡 yellow.
  Yellow means "explain it", not "malicious".

## What was tested

- Unit tests on **fake good/yellow/bad skills created by us**
  (`examples/`, `tests/`): `python3 -m unittest discover -s tests -v`.
  No real malware was used, downloaded or executed.
- Not tested against real malicious skills (deliberately), and not a
  substitute for Snyk/Koi-style human review. New evasion tricks will
  slip through a static scanner: that is exactly why the manual
  checklist above exists.

## Sources behind this tool

- Snyk, *ToxicSkills* (5 Feb 2026): 3,984 skills analysed, 76 confirmed
  malicious payloads, 13.4% with at least one critical issue —
  <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
- Koi Security, *ClawHavoc* (1 Feb 2026, updated 16 Feb 2026).
- Palo Alto Networks Unit 42 (23 Jun 2026): malicious skills stayed live
  for months despite scanners.

Note the caveat in those numbers: "critical issue" ≠ "malware". The 76
are the human-confirmed ones.

## License

MIT — see [LICENSE](LICENSE). Made by [60s Tech](https://60stech.it):
AI/tech news in Italian, every day, in 60 seconds.
