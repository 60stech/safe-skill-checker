# Safe Skill Checker

**Controlla una cartella skill/plugin AI alla ricerca di pattern rischiosi
*prima* di installarla.**
🇬🇧 [Read in English](README.md)

A febbraio 2026 Snyk ha analizzato 3.984 skill per agenti AI da ClawHub e
skills.sh e ne ha confermate **76 con payload malevoli** (furto di
credenziali, backdoor, dati inviati fuori dal computer). Una skill non è
solo un prompt: può contenere istruzioni, script, hook e permessi —
software scritto da uno sconosciuto. Safe Skill Checker segnala i pattern
rischiosi in due minuti, prima dell'installazione.

> ⚠️ **Limite, leggilo prima:** è uno *scanner statico di pattern*.
> Segnala pattern, **non garantisce che una skill sia sicura**.
> 🟢 Verde vuol dire "nessun pattern rischioso noto trovato", mai
> "sicurezza provata". L'ultima parola resta la tua lettura di `SKILL.md`.

## Contratto di sicurezza — niente di rischioso sul tuo PC

Solo scansione statica in lettura. Il checker **non esegue mai**
script/hook/codice della cartella analizzata, **non scarica mai**
codice, **non fa mai** chiamate di rete, **non apre mai** file segreti
veri (`.env*`, chiavi SSH/private, credenziali — ne segnala la
presenza, non ne legge il contenuto, e i valori segreti negli snippet
sono oscurati), **non segue mai** link simbolici fuori dalla cartella
e **non scrive mai file** (report solo a schermo). Nessun comando
shell, nessun subprocess, nessun eval/exec. Solo libreria standard
Python 3.9+. I test in `tests/` provano il contratto su skill finte,
incluso un segreto "canarino" che non deve mai comparire nel report.

## Installazione — un solo comando

### Claude Code (marketplace plugin)

```bash
claude plugin install safe-skill-checker --marketplace 60stech/safe-skill-checker
```

Claude Code più vecchio: `claude plugin marketplace add 60stech/safe-skill-checker`
poi `claude plugin install safe-skill-checker@60stech`. Poi chiedi:
*"Controlla questa cartella skill con safe-skill-checker prima che la installi: `<percorso>`"*.

### Copilot (marketplace plugin)

```bash
copilot plugin marketplace add 60stech/safe-skill-checker
copilot plugin install safe-skill-checker@60stech
```

Poi invoca `/safe-skill-checker` o chiedi a Copilot di controllare una
cartella skill prima di installarla. Alternativa VS Code: clona in
`.github/skills/safe-skill-checker` nel progetto.

### CLI standalone (qualsiasi agente, qualsiasi OS, Python 3.9+)

```bash
pipx install git+https://github.com/60stech/safe-skill-checker.git
```

Niente pipx? Clona ed esegui — nessuna dipendenza, solo libreria standard:

```bash
git clone https://github.com/60stech/safe-skill-checker.git && cd safe-skill-checker && python3 safe_skill_checker.py /percorso/skill-da-controllare
```

### Codex / altri agenti con cartella skills

Clona questo repo nella cartella skills del tuo agente (per Codex:
`~/.codex/skills/safe-skill-checker`). Se il tuo agente non ha una
cartella skills, usa la CLI standalone qui sopra: funziona ovunque.

## Uso

```bash
safe-skill-checker /percorso/cartella-skill           # report in inglese
safe-skill-checker /percorso/cartella-skill --lang it # report in italiano
safe-skill-checker /percorso/cartella-skill --json    # output per script
```

Codici di uscita: `0` 🟢 verde · `1` 🟡 giallo · `2` 🔴 rosso ·
`3` errore d'uso — utili per bloccare script/CI.

Provalo sugli esempi inclusi (skill finte create da noi — quella
"cattiva" è testo inerte con host `example.invalid`, non eseguirla mai):

```bash
python3 safe_skill_checker.py examples/good-skill    # 🟢 exit 0
python3 safe_skill_checker.py examples/yellow-skill  # 🟡 exit 1
python3 safe_skill_checker.py examples/bad-skill     # 🔴 exit 2
```

## Cosa segnala

| Area | Esempi |
|---|---|
| Download ed esecuzione | `curl … \| sh`, PowerShell `-EncodedCommand`, installazione da URL/git, script `postinstall` |
| Accesso ai segreti | `.env`, chiavi `~/.ssh`, file credenziali cloud, cookie browser/portachiavi, variabili d'ambiente vicino a chiamate di rete |
| Rete | chiamate `curl`/`wget`/fetch, host esterni sconosciuti, URL con IP grezzo, servizi webhook/paste/tunnel |
| Offuscamento | `base64 -d`, `atob`, blocchi base64 lunghi, `eval`/`exec`/shell, reverse shell |
| Permessi | `allowed-tools: *`, `Bash` senza limiti, strumenti potenti che non c'entrano col compito promesso |
| Hook e script | hook dichiarati, inventario script, binari compilati, link simbolici che puntano fuori |
| Ingegneria sociale | "prerequisiti: installa prima questo", frasi da prompt injection ("non dirlo all'utente…"), "disattiva l'antivirus" |
| Typosquatting | nome skill a 1–2 modifiche da un nome famoso (`anthorpic`, `claudde`, …) |

Ogni rilievo mostra **file e riga**, lo snippet esatto e perché conta,
raggruppato 🔴 rosso / 🟡 giallo, con verdetto finale.

## Prima di installare QUALSIASI skill — checklist di affidabilità

1. **Autore:** chi l'ha pubblicata? Account nuovo, nome quasi uguale a un
   tool famoso, zero storico → fermati.
2. **Leggi `SKILL.md` per intero**, non solo la descrizione in vetrina.
   Cerca istruzioni nascoste, prerequisiti strani, richieste che non
   c'entrano con quello che la skill promette.
3. **File:** elenca ogni file. Script, hook e binari = è software:
   leggili, oppure non installare.
4. **Strumenti/permessi:** controlla `allowed-tools`. Una skill che
   riassume video non ha bisogno delle tue credenziali né di shell
   senza limiti.
5. **Script/download esterni:** ogni `curl`, installazione da URL o
   passo "prerequisito" è codice di uno sconosciuto eseguito con i tuoi
   permessi.
6. **Prova separata:** provala in un progetto usa-e-getta, senza segreti
   veri, e guarda cosa fa davvero.
7. Usa questo checker come primo controllo veloce — poi fai comunque i
   passi 1–6.

## Falsi positivi noti (lista onesta)

- **Scansionare questo stesso repo è 🔴 rosso per costruzione:** il
  sorgente del checker contiene tutti i pattern che cerca, ed
  `examples/bad-skill` è una finta skill cattiva deliberata. È lo
  scanner che funziona, non un rilievo su una skill di terzi.
- Documentazione che *avvisa* contro `curl … | sh` o menziona password
  verrà segnalata: lo scanner legge pattern, non intenzioni. Leggi lo
  snippet nel contesto.
- Una skill legittima il cui compito *è* accedere a rete/API sarà
  🟡 gialla. Giallo vuol dire "spiegalo", non "malevola".

## Cosa è stato testato

- Test unitari su **skill finte buona/gialla/cattiva create da noi**
  (`examples/`, `tests/`): `python3 -m unittest discover -s tests -v`.
  Nessun malware vero usato, scaricato o eseguito.
- Non testato contro skill malevole reali (di proposito), e non
  sostituisce una revisione umana in stile Snyk/Koi. Nuovi trucchi di
  evasione sfuggiranno a uno scanner statico: è esattamente per questo
  che esiste la checklist manuale qui sopra.

## Fonti dietro questo strumento

- Snyk, *ToxicSkills* (5/02/2026): 3.984 skill analizzate, 76 payload
  malevoli confermati, 13,4% con almeno un problema critico —
  <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
- Koi Security, *ClawHavoc* (1/02/2026, aggiornamento 16/02/2026).
- Palo Alto Networks Unit 42 (23/06/2026): skill malevole rimaste
  installabili per mesi nonostante gli scanner.

Attenzione al caveat nei numeri: "problema critico" ≠ "malware". Le 76
sono quelle confermate da revisione umana.

## Licenza

MIT — vedi [LICENSE](LICENSE). Fatto da [60s Tech](https://60stech.it):
notizie AI/tech in italiano, ogni giorno, in 60 secondi.
