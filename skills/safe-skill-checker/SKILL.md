---
name: safe-skill-checker
description: Statically scan an AI skill or plugin folder for risky patterns (scripts, hooks, external downloads, encoded payloads, secret-file references, over-broad tool permissions, suspicious prerequisites, typosquatting names) before installing it. Use when the user wants to check, audit or vet a skill/plugin they are about to install.
allowed-tools: Read, Bash(python3 *safe_skill_checker.py*)
---

# Safe Skill Checker

Run the bundled static scanner on the folder the user wants to check.
The scanner script is `safe_skill_checker.py` at the plugin/repository
root (in Claude Code: `${CLAUDE_PLUGIN_ROOT}/safe_skill_checker.py`):

```bash
python3 <plugin-root>/safe_skill_checker.py <path-to-skill-folder> --lang it
```

(use `--lang en` for an English report, `--json` for machine-readable output).

Safety contract: the scanner is read-only static analysis. It never
executes scripts/hooks from the scanned folder, never downloads code,
never makes network calls, never opens real secret files (.env, SSH or
private keys: presence is flagged, content is not read), never follows
symlinks, and writes nothing — the report goes to stdout only.

Then explain the report to the user:

1. 🔴 RED items first: quote file and line, and say plainly whether each
   one is explained by what the skill promises to do.
2. 🟡 YELLOW items: same, briefly.
3. Always repeat the limit: this is a static pattern scan. It flags
   patterns, it does **not** guarantee that a skill is safe. Green means
   "no known risky pattern found", never "proven safe".
4. Recommend the manual steps: read SKILL.md in full, check the author,
   check `allowed-tools`, and try the skill in a separate project
   without real secrets before using it for real.

Never execute code from the folder being scanned.
