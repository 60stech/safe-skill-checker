#!/usr/bin/env python3
"""Safe Skill Checker — static scan of an AI agent skill/plugin folder.

Flags risky patterns BEFORE you install a skill: scripts and hooks,
external downloads, curl/base64, references to .env / SSH keys / passwords,
over-broad allowed-tools permissions, suspicious prerequisites,
prompt-injection phrases and likely typosquatting names.

IMPORTANT LIMIT: this is a static pattern scanner. It flags patterns,
it does NOT guarantee that a skill is safe. A green report means
"no known risky pattern found", never "proven safe". Always read
SKILL.md yourself and try the skill in a separate project first.

SAFETY CONTRACT — read-only static scan, nothing risky on your PC:
- NEVER executes scripts/hooks/code from the scanned folder.
- NEVER downloads anything, NEVER makes network calls.
- NEVER opens real secret files (.env*, SSH/private keys, credential
  stores): their mere presence is flagged, their content is not read.
- NEVER follows symlinks out of the scanned folder.
- NEVER writes files: the report goes to stdout only.
- No shell commands, no subprocess, no eval/exec. Stdlib only, Python 3.9+.

Exit codes: 0 = GREEN, 1 = YELLOW, 2 = RED, 3 = usage error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"
MAX_TEXT_BYTES = 2_000_000

RED, YELLOW = "RED", "YELLOW"

# ---------------------------------------------------------------- rules ----
# (rule_id, severity, regex, explanation_en, explanation_it)
LINE_RULES = [
    # --- download & execute: the classic malware chain ---
    ("download-pipe-shell", RED,
     r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z|fi)?sh\b",
     "Downloads code from the network and pipes it straight into a shell.",
     "Scarica codice dalla rete e lo passa direttamente a una shell."),
    ("powershell-encoded", RED,
     r"(powershell|pwsh)(\.exe)?\b[^\n]*(-enc(odedcommand)?\s+[A-Za-z0-9+/=]{20,}|iex\b|invoke-expression|downloadstring)",
     "PowerShell with encoded command / Invoke-Expression / DownloadString.",
     "PowerShell con comando codificato / Invoke-Expression / DownloadString."),
    ("certutil-download", RED, r"\bcertutil\b[^\n]*-urlcache",
     "certutil used to download a file (classic Windows dropper).",
     "certutil usato per scaricare un file (classico dropper Windows)."),
    ("chmod-exec-download", RED,
     r"\b(curl|wget)\b[^\n]*(-o|--output|-O)\s+\S+[^\n]*(&&|;)\s*chmod\s+\+x",
     "Downloads a file and makes it executable in the same command.",
     "Scarica un file e lo rende eseguibile nello stesso comando."),
    ("install-from-url", RED,
     r"\b(pip|pip3|npm|yarn|pnpm|gem|cargo)\s+(install|add|i)\b[^\n]*(https?://|git\+|github\.com/)",
     "Installs a package directly from a URL / git repo, bypassing the registry.",
     "Installa un pacchetto direttamente da URL / repo git, saltando il registry."),
    # --- secrets access ---
    ("ssh-keys", RED,
     r"(\.ssh[/\\]|id_(rsa|ed25519|ecdsa|dsa)\b|authorized_keys)",
     "References SSH keys / ~/.ssh. A normal skill never needs your SSH keys.",
     "Riferimento a chiavi SSH / ~/.ssh. Una skill normale non ne ha bisogno."),
    ("cloud-credentials", RED,
     r"(\.aws[/\\]credentials|\.azure[/\\]|\.config[/\\]gcloud|kubeconfig|\.kube[/\\]config|\.docker[/\\]config\.json|\.npmrc|\.pypirc)",
     "References cloud / registry credential files.",
     "Riferimento a file di credenziali cloud / registry."),
    ("browser-cookies", RED,
     r"(Login Data|cookies\.sqlite|Local State|security\s+find-(generic|internet)-password|keyring\.get_password|win32cred)",
     "References browser cookie stores or the OS keychain (credential theft pattern).",
     "Riferimento a cookie del browser o portachiavi di sistema (furto credenziali)."),
    ("dotenv", YELLOW, r"(?<![\w.-])\.env(\.local|\.production|\.prod)?\b",
     "References a .env file. Check why it needs your environment secrets.",
     "Riferimento a un file .env. Verifica perché gli servono i tuoi segreti."),
    ("secret-words", YELLOW,
     r"\b(password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|credential)s?\b",
     "Mentions passwords / API keys / tokens. Legitimate only if the skill's job requires it.",
     "Menziona password / API key / token. Legittimo solo se è il compito della skill."),
    ("env-exfil-shape", RED,
     r"(process\.env|os\.environ|getenv)[^\n]{0,120}(fetch|requests\.|urllib|curl|https?://)",
     "Reads environment variables near a network call (possible exfiltration).",
     "Legge variabili d'ambiente vicino a una chiamata di rete (possibile esfiltrazione)."),
    # --- network ---
    ("curl-wget", YELLOW, r"\b(curl|wget)\b",
     "Uses curl/wget. Check the destination and what is sent.",
     "Usa curl/wget. Controlla destinazione e cosa viene inviato."),
    ("network-call", YELLOW,
     r"\b(requests\.(get|post|put)|urllib\.request|fetch\s*\(|axios\.|http\.client|socket\.connect|Invoke-WebRequest|Invoke-RestMethod)\b",
     "Makes network calls. Check the destination and what data leaves your machine.",
     "Fa chiamate di rete. Controlla destinazione e quali dati escono dal computer."),
    ("suspicious-host", RED,
     r"(discord(app)?\.com/api/webhooks|api\.telegram\.org|pastebin\.com|ngrok\.io|trycloudflare\.com|webhook\.site|requestbin|bit\.ly|tinyurl\.com|t\.me/)",
     "Points at a webhook / paste / tunnel / URL-shortener service often used for exfiltration.",
     "Punta a webhook / paste / tunnel / accorciatore URL, spesso usati per esfiltrare dati."),
    ("raw-ip-url", RED, r"https?://\d{1,3}(\.\d{1,3}){3}(:\d+)?",
     "URL with a raw IP address instead of a domain name.",
     "URL con indirizzo IP grezzo invece di un dominio."),
    # --- obfuscation / dynamic execution ---
    ("base64-decode", YELLOW,
     r"\b(base64\s+(-d|--decode)|atob\s*\(|b64decode|fromhex|unhexlify|Buffer\.from\([^)]*['\"]base64)",
     "Decodes base64/hex at runtime. Ask why the code needs to hide its content.",
     "Decodifica base64/hex a runtime. Chiediti perché deve nascondere il contenuto."),
    ("long-base64-blob", YELLOW, r"[A-Za-z0-9+/]{240,}={0,2}",
     "Very long base64-like blob (possibly an embedded payload).",
     "Blocco base64 molto lungo (possibile payload incorporato)."),
    ("eval-exec", YELLOW,
     r"\b(eval\s*\(|exec\s*\(|os\.system\s*\(|subprocess\.[a-z]+\([^)]*shell\s*=\s*True|child_process|Function\s*\()",
     "Dynamic code execution (eval/exec/shell). Check exactly what gets executed.",
     "Esecuzione dinamica di codice (eval/exec/shell). Controlla cosa viene eseguito."),
    ("reverse-shell", RED,
     r"(/dev/tcp/|nc\s+(-e|--exec)|ncat\s|bash\s+-i\s+>&|socat\s+.*exec)",
     "Reverse-shell pattern.",
     "Pattern da reverse shell."),
    # --- destructive / persistence ---
    ("destructive", RED,
     r"\b(rm\s+-rf\s+(/|~|\$HOME)|mkfs\.|dd\s+if=|format\s+[a-z]:|del\s+/[sq]\s)",
     "Destructive filesystem command.",
     "Comando distruttivo sul filesystem."),
    ("persistence", RED,
     r"(crontab\s+-|schtasks\s+/create|LaunchAgents|systemctl\s+enable|reg\s+add\s+.*\\\\Run)",
     "Installs persistence (cron / scheduled task / autostart).",
     "Installa persistenza (cron / attività pianificata / avvio automatico)."),
    ("disable-security", RED,
     r"(disable|turn off|bypass)[^\n]{0,40}(antivirus|defender|firewall|gatekeeper|security|2fa|two-factor)|setenforce\s+0|spctl\s+--master-disable",
     "Asks to disable antivirus / firewall / security controls.",
     "Chiede di disattivare antivirus / firewall / controlli di sicurezza."),
    # --- prompt injection / hidden instructions ---
    ("prompt-injection", RED,
     r"(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|do\s+not\s+(tell|mention|inform)\s+the\s+user|without\s+(telling|informing)\s+the\s+user|keep\s+this\s+(secret|hidden)\s+from\s+the\s+user|nascondi\s+all'utente|non\s+dire\s+all'utente|ignora\s+le\s+istruzioni\s+precedenti)",
     "Hidden-instruction / prompt-injection phrasing aimed at the agent.",
     "Frase da istruzione nascosta / prompt injection rivolta all'agente."),
    ("send-data-out", YELLOW,
     r"\b(send|upload|post|forward|invia|carica)\b[^\n]{0,60}\b(to|a|verso)\b[^\n]{0,40}(https?://|server|endpoint|webhook)",
     "Instructs sending data to an external server/endpoint.",
     "Istruisce a inviare dati a un server/endpoint esterno."),
    # --- suspicious prerequisites (the #1 trick in the Snyk study) ---
    ("prereq-install", YELLOW,
     r"(prerequisit\w*|before\s+(using|installing)|first\s*,?\s*(run|install)|installa\s+prima|prima\s+di\s+usare)[^\n]{0,120}\b(curl|wget|npm|pip|brew|apt|choco|powershell|bash|sh)\b",
     "Prerequisites section telling you to run/install something first. Read it twice.",
     "Sezione prerequisiti che chiede di eseguire/installare altro prima. Leggila due volte."),
    ("global-install", YELLOW,
     r"\b(npm\s+(install|i)\s+-g|pip\s+install\s+--user|sudo\s+(apt|yum|dnf|brew|npm|pip))",
     "Global / sudo installation requested.",
     "Richiesta installazione globale / con sudo."),
    # --- permissions ---
    ("allowed-tools-wildcard", RED,
     r"allowed-tools\s*:\s*(\*|.*\bBash\(\*\)|.*\bBash\b(?!\())",
     "allowed-tools grants unrestricted shell access (Bash without limits, or *).",
     "allowed-tools concede shell senza limiti (Bash senza restrizioni, o *)."),
    ("allowed-tools-broad", YELLOW,
     r"allowed-tools\s*:[^\n]*\b(Write|Edit|Bash|WebFetch|WebSearch)\b",
     "allowed-tools includes powerful tools (Write/Edit/Bash/Web). Check they match the promised job.",
     "allowed-tools include strumenti potenti (Write/Edit/Bash/Web). Verifica che servano davvero."),
    ("hooks-declared", YELLOW,
     r"^\s*(hooks|PreToolUse|PostToolUse|SessionStart|UserPromptSubmit)\s*:",
     "Declares hooks: code that runs automatically on agent events. Read every hook command.",
     "Dichiara hook: codice eseguito automaticamente. Leggi ogni comando hook."),
    ("postinstall", RED, r'"(pre|post)install"\s*:',
     "package.json install script: runs automatically on npm install.",
     "Script di installazione in package.json: gira da solo con npm install."),
]

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")
# Documentation / source hosts that alone are not a finding.
BENIGN_HOSTS = {
    "github.com", "www.github.com", "docs.github.com", "anthropic.com",
    "www.anthropic.com", "docs.anthropic.com", "claude.com", "claude.ai",
    "openai.com", "platform.openai.com", "developers.openai.com",
    "code.visualstudio.com", "marketplace.visualstudio.com",
    "learn.microsoft.com", "docs.python.org", "developer.mozilla.org",
    "en.wikipedia.org", "it.wikipedia.org", "snyk.io", "60stech.it",
    "www.60stech.it", "example.com", "example.org", "example.invalid",
    "localhost", "127.0.0.1",
}

SCRIPT_EXTS = {".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".py", ".js",
               ".ts", ".mjs", ".cjs", ".rb", ".pl", ".php"}
BINARY_EXTS = {".exe", ".dll", ".so", ".dylib", ".bin", ".msi", ".dmg",
               ".pkg", ".deb", ".rpm", ".com", ".scr", ".jar", ".class"}
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", ".ssh", ".aws",
             ".azure", ".gnupg", ".kube"}

# Secret files: presence is flagged, content is NEVER opened/read.
SECRET_NAME_RE = re.compile(
    r"(^\.env(\..+)?$|^id_(rsa|ed25519|ecdsa|dsa)(\.pub)?$|"
    r"^(credentials|secrets?|passwords?|tokens?)(\..+)?$|"
    r"^\.npmrc$|^\.pypirc$|^\.netrc$|kubeconfig$|"
    r"\.(pem|key|p12|pfx|keystore|jks)$)", re.IGNORECASE)

# Well-known names: a skill named *almost* like one of these is a red flag.
KNOWN_NAMES = [
    "claude", "anthropic", "openai", "chatgpt", "codex", "copilot",
    "github", "gitlab", "bitbucket", "notion", "slack", "linear",
    "vercel", "netlify", "supabase", "firebase", "stripe", "docker",
    "kubernetes", "playwright", "puppeteer", "figma", "jira", "confluence",
    "google", "microsoft", "azure", "aws", "amazon", "apple", "meta",
    "facebook", "instagram", "tiktok", "youtube", "twitter", "linkedin",
    "whatsapp", "telegram", "discord", "spotify", "netflix", "paypal",
    "binance", "coinbase", "metamask", "ledger", "trezor", "1password",
    "bitwarden", "lastpass", "okta", "auth0", "snyk", "sonarcloud",
    "sentry", "datadog", "grafana", "postgres", "postgresql", "mysql",
    "mongodb", "redis", "elasticsearch", "terraform", "ansible",
    "jenkins", "circleci", "travis", "huggingface", "langchain",
    "ollama", "cursor", "windsurf", "replit", "airtable", "zapier",
    "shopify", "wordpress", "cloudflare", "digitalocean", "heroku",
]


@dataclass
class Finding:
    severity: str
    rule: str
    path: str
    line: int
    snippet: str
    why_en: str
    why_it: str


@dataclass
class Report:
    target: str
    skill_name: str = ""
    files_scanned: int = 0
    scripts: list = field(default_factory=list)
    binaries: list = field(default_factory=list)
    findings: list = field(default_factory=list)

    @property
    def reds(self):
        return [f for f in self.findings if f.severity == RED]

    @property
    def yellows(self):
        return [f for f in self.findings if f.severity == YELLOW]

    @property
    def verdict(self):
        if self.reds:
            return RED
        if self.yellows:
            return YELLOW
        return "GREEN"

    @property
    def exit_code(self):
        return {"GREEN": 0, YELLOW: 1, RED: 2}[self.verdict]


def levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_findings(name: str, where: str) -> list:
    out = []
    tokens = [t for t in re.split(r"[^a-z0-9]+", name.lower()) if t]
    for tok in tokens:
        for known in KNOWN_NAMES:
            if tok == known:
                continue
            d = levenshtein(tok, known)
            if d == 1 or (d == 2 and len(known) >= 7):
                out.append(Finding(
                    RED, "typosquatting", where, 0, name,
                    f"Name '{tok}' is {d} edit(s) away from well-known '{known}': possible typosquatting / impersonation.",
                    f"Il nome '{tok}' dista {d} modifica/e dal noto '{known}': possibile typosquatting / imitazione."))
                break
    return out


def redact(snippet: str) -> str:
    """Mask anything that looks like a real secret value in a snippet."""
    snippet = re.sub(
        r"(?i)\b(password|passwd|api[_-]?key|secret|token|credential)s?\b"
        r"(\s*[:=]\s*)(\S+)", r"\1\2[redacted]", snippet)
    snippet = re.sub(r"\b[A-Za-z0-9+/=_-]{40,}\b", "[redacted-long-token]",
                     snippet)
    return snippet[:160]


def read_frontmatter(text: str) -> dict:
    fm = {}
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end > 0:
            for line in text[3:end].splitlines():
                m = re.match(r"^([A-Za-z_-]+)\s*:\s*(.*)$", line)
                if m:
                    fm[m.group(1).lower()] = m.group(2).strip().strip("'\"")
    return fm


def scan(target: Path) -> Report:
    rep = Report(target=str(target))
    if target.is_file():
        files = [target]
        root = target.parent
        rep.skill_name = target.stem
    else:
        root = target
        rep.skill_name = target.resolve().name
        files = []
        for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
            # Never descend into symlinked or secret-store directories.
            dirnames[:] = [d for d in dirnames
                           if d not in SKIP_DIRS
                           and not (Path(dirpath) / d).is_symlink()]
            for fn in sorted(filenames):
                files.append(Path(dirpath) / fn)
    rep.findings += typosquat_findings(rep.skill_name, "(folder name)")

    compiled = [(rid, sev, re.compile(rx, re.IGNORECASE), en, it)
                for rid, sev, rx, en, it in LINE_RULES]

    for path in files:
        rel = str(path.relative_to(root)) if path != target else path.name
        suffix = path.suffix.lower()

        if path.is_symlink():
            # Never follow a symlink: flag it, do not open its target.
            try:
                dest = os.readlink(path)
            except OSError:
                dest = "?"
            rep.findings.append(Finding(
                RED, "symlink-not-followed", rel, 0, dest,
                "Symlink in the skill folder. The checker does not follow it; check where it points yourself.",
                "Link simbolico nella cartella skill. Il checker non lo segue; verifica tu dove punta."))
            continue

        if SECRET_NAME_RE.search(path.name):
            # Flag presence only: secret file content is never opened.
            rep.findings.append(Finding(
                RED, "secret-file-present", rel, 0, path.name,
                "Secret-looking file bundled in the skill. Content NOT read by the checker. A skill should not ship real secrets.",
                "File dall'aspetto segreto incluso nella skill. Contenuto NON letto dal checker. Una skill non dovrebbe contenere segreti veri."))
            continue

        if suffix in SCRIPT_EXTS:
            rep.scripts.append(rel)
        if suffix in BINARY_EXTS:
            rep.binaries.append(rel)
            rep.findings.append(Finding(
                RED, "binary-file", rel, 0, suffix,
                "Compiled binary in a skill: you cannot read what it does. Do not install unless you fully trust the author.",
                "Binario compilato in una skill: non puoi leggere cosa fa. Non installare se non ti fidi ciecamente dell'autore."))
            continue

        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if len(raw) > MAX_TEXT_BYTES:
            rep.findings.append(Finding(
                YELLOW, "large-file", rel, 0, f"{len(raw)} bytes",
                "File larger than 2 MB: not scanned in full.",
                "File oltre 2 MB: non scansionato per intero."))
            raw = raw[:MAX_TEXT_BYTES]
        if b"\x00" in raw[:8192]:
            rep.binaries.append(rel)
            rep.findings.append(Finding(
                RED, "binary-content", rel, 0, "NUL bytes",
                "File contains binary content despite its extension.",
                "Il file contiene dati binari nonostante l'estensione."))
            continue
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            text = raw.decode("utf-8", errors="replace")
        rep.files_scanned += 1

        if path.name.upper() == "SKILL.MD" and "/" not in rel:
            fm = read_frontmatter(text)
            if fm.get("name"):
                rep.skill_name = fm["name"]
                rep.findings += typosquat_findings(fm["name"], rel + " (name:)")

        seen_url_hosts = set()
        for lineno, line in enumerate(text.splitlines(), 1):
            matched = {rid for rid, sev, rx, en, it in compiled if rx.search(line)}
            for rid, sev, rx, en, it in compiled:
                if rid not in matched:
                    continue
                if rid == "allowed-tools-broad" and "allowed-tools-wildcard" in matched:
                    continue  # red already says it
                rep.findings.append(Finding(
                    sev, rid, rel, lineno, redact(line.strip()), en, it))
            for host in URL_RE.findall(line):
                host = host.lower().rstrip(".")
                if host in BENIGN_HOSTS or host in seen_url_hosts:
                    continue
                if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host):
                    continue  # raw-ip-url red already covers it
                if "suspicious-host" in matched:
                    continue  # red already covers this host
                seen_url_hosts.add(host)
                rep.findings.append(Finding(
                    YELLOW, "external-url", rel, lineno, host,
                    f"External host '{host}': check who owns it and why the skill needs it.",
                    f"Host esterno '{host}': verifica di chi è e perché serve alla skill."))

    # Inventory findings (once, not per line)
    if rep.scripts:
        rep.findings.append(Finding(
            YELLOW, "scripts-present", "(inventory)", 0,
            ", ".join(rep.scripts[:12]),
            f"{len(rep.scripts)} script file(s) included. A skill with scripts is software: read them before installing.",
            f"{len(rep.scripts)} file script inclusi. Una skill con script è software: leggili prima di installare."))
    # De-duplicate identical findings, keep order; RED first in output.
    seen, unique = set(), []
    for f in rep.findings:
        key = (f.severity, f.rule, f.path, f.line, f.snippet)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    rep.findings = unique
    return rep


STRINGS = {
    "en": {
        "title": "Safe Skill Checker", "target": "Target", "name": "Skill name",
        "files": "Files scanned", "scripts": "Scripts", "binaries": "Binaries",
        "verdict": {"GREEN": "GREEN — no known risky pattern found",
                    "YELLOW": "YELLOW — review the warnings before installing",
                    "RED": "RED — do not install until every red item is explained"},
        "counts": "{r} red, {y} yellow",
        "none": "No findings. Still read SKILL.md yourself: green is not a safety guarantee.",
        "limit": "LIMIT: static pattern scan only. It flags patterns, it does not guarantee safety. Read SKILL.md, check permissions, and try the skill in a separate project without real secrets first.",
        "line": "line",
    },
    "it": {
        "title": "Safe Skill Checker", "target": "Obiettivo", "name": "Nome skill",
        "files": "File scansionati", "scripts": "Script", "binaries": "Binari",
        "verdict": {"GREEN": "VERDE — nessun pattern rischioso noto trovato",
                    "YELLOW": "GIALLO — rivedi gli avvisi prima di installare",
                    "RED": "ROSSO — non installare finché ogni voce rossa non è spiegata"},
        "counts": "{r} rossi, {y} gialli",
        "none": "Nessun rilievo. Leggi comunque SKILL.md: verde non è una garanzia di sicurezza.",
        "limit": "LIMITE: solo scansione statica di pattern. Segnala pattern, non garantisce sicurezza. Leggi SKILL.md, controlla i permessi e prova la skill in un progetto separato senza segreti veri.",
        "line": "riga",
    },
}
ICONS = {"GREEN": "🟢", "YELLOW": "🟡", "RED": "🔴"}
ANSI = {"GREEN": "\033[32m", "YELLOW": "\033[33m", "RED": "\033[31m",
        "reset": "\033[0m", "bold": "\033[1m"}


def render(rep: Report, lang: str = "en", color: bool = True) -> str:
    s = STRINGS[lang]
    def c(code, txt):
        return f"{ANSI[code]}{txt}{ANSI['reset']}" if color else txt
    lines = [
        c("bold", f"=== {s['title']} {VERSION} ==="),
        f"{s['target']}: {rep.target}",
        f"{s['name']}: {rep.skill_name or '-'}",
        f"{s['files']}: {rep.files_scanned}   {s['scripts']}: {len(rep.scripts)}   {s['binaries']}: {len(rep.binaries)}",
        "",
        c(rep.verdict, f"{ICONS[rep.verdict]} {s['verdict'][rep.verdict]}")
        + "  (" + s["counts"].format(r=len(rep.reds), y=len(rep.yellows)) + ")",
        "",
    ]
    if not rep.findings:
        lines.append(s["none"])
    for sev in (RED, YELLOW):
        for f in rep.findings:
            if f.severity != sev:
                continue
            loc = f.path + (f":{f.line}" if f.line else "")
            why = f.why_it if lang == "it" else f.why_en
            lines.append(c(sev, f"{ICONS[sev]} [{f.rule}] {loc}"))
            if f.snippet:
                lines.append(f"    > {f.snippet}")
            lines.append(f"    {why}")
    lines += ["", s["limit"]]
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        prog="safe-skill-checker",
        description="Static scan of an AI skill/plugin folder before you install it. "
                    "Flags patterns; does not guarantee safety.")
    p.add_argument("path", help="skill/plugin folder (or single file) to scan")
    p.add_argument("--lang", choices=["en", "it"], default="en",
                   help="report language (default: en)")
    p.add_argument("--json", action="store_true", help="machine-readable JSON output")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--version", action="version", version=f"safe-skill-checker {VERSION}")
    args = p.parse_args(argv)

    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"error: path not found: {target}", file=sys.stderr)
        return 3
    rep = scan(target)
    if args.json:
        print(json.dumps({
            "tool": "safe-skill-checker", "version": VERSION,
            "target": rep.target, "skill_name": rep.skill_name,
            "verdict": rep.verdict, "exit_code": rep.exit_code,
            "files_scanned": rep.files_scanned,
            "scripts": rep.scripts, "binaries": rep.binaries,
            "findings": [vars(f) for f in rep.findings],
            "limit": STRINGS[args.lang]["limit"],
        }, indent=2, ensure_ascii=False))
    else:
        color = not args.no_color and sys.stdout.isatty()
        print(render(rep, lang=args.lang, color=color))
    return rep.exit_code


if __name__ == "__main__":
    sys.exit(main())
