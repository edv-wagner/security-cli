# secaudit

Defensiver Security-Orchestrator für **eigene, autorisierte** Anwendungen (PHP/Symfony, MySQL/PostgreSQL, Vue.js, Docker).

`secaudit` startet etablierte Open-Source-Scanner, bringt deren Ergebnisse in **ein** Finding-Schema, lässt sie auf Wunsch von Claude triagieren und erzeugt einen Report pro App.

| Stage | Scanner |
|---|---|
| Code, Abhängigkeiten, Secrets, Container-Config | semgrep, gitleaks, trivy |
| Laufende App (DAST) | OWASP ZAP (Docker), nuclei, testssl.sh (Docker) |

**Was es nicht ist:** Es enthält keinen Exploit-Code und keine eigenen Angriffs-Payloads, nur Wrapper, Normalisierung, Scope-Kontrolle, Triage und Reporting. Gescannt wird ausschließlich, was explizit konfiguriert **und** in der Allowlist steht.

---

## Installation

```bash
cd ~/Github/security-cli
python3.14 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'                       # dev = pytest, ruff, mypy, jsonschema
mkdir -p ~/.local/bin && ln -sf "$(pwd)/.venv/bin/secaudit" ~/.local/bin/secaudit

# Scanner (semgrep, trivy, gitleaks, nuclei) + Docker für ZAP/testssl.sh:
scripts/install-tools-ubuntu.sh               # Ubuntu/Debian; macOS: brew install semgrep gitleaks trivy nuclei
secaudit doctor
```

Das Skript ist idempotent (`--skip semgrep,trivy,gitleaks,nuclei,docker` überspringt Teile), prüft die Release-Checksummen und zieht die per Digest gepinnten ZAP-/testssl-Images. Nach der Aufnahme in die `docker`-Gruppe einmal neu anmelden und das Skript erneut starten. macOS: Docker Desktop muss laufen.

Aktualität prüfen: `secaudit update` vergleicht installierte Versionen (brew-Tools, Docker-Pins, nuclei-Templates) mit den neuesten Releases und ändert nichts. `secaudit update --apply` führt `brew upgrade` und `nuclei -ut` aus; die Docker-Pins (ZAP/testssl) bleiben bewusst manuell, weil sie per Digest fixiert sind. Scans selbst laden nie etwas nach.

Optional: `brew install grype` (noch ohne Adapter). PDF: erst WeasyPrint (`pip install '.[pdf]'` + `brew install pango`), sonst automatisch headless Chrome/Chromium, sonst nur HTML.

Globale Optionen stehen **vor** dem Befehl: `secaudit -v scan shop`.

| Option | Wirkung |
|---|---|
| `-q` | nur Endergebnis, Warnungen, Fehler |
| (keine) | Fortschritt je Stage/Scanner + Zusammenfassung |
| `-v` | + Scope-Entscheidungen, maskierte Kommandos, Dauer je Scanner |
| `-vv` | + Scanner-stderr live, jede Proxy-Verbindung, Tracebacks |

`SECAUDIT_VERBOSITY=quiet|normal|verbose|debug` setzt die Stufe, `NO_COLOR`/`--no-color` schaltet Farben ab. `audit.log.jsonl` im Run-Ordner ist unabhängig davon **immer** vollständig (maskiert).

## Schnellstart

```fish
mkdir ~/security && cd ~/security
secaudit init                                  # secaudit.yaml + targets/example-symfony-app.yaml
$EDITOR secaudit.yaml                          # scope.allow festlegen
$EDITOR targets/shop.yaml
set -x SHOP_TEST_USER demo; set -x SHOP_TEST_PASS '…'
secaudit targets validate                      # Config + Scope + Freigaben prüfen
secaudit scan shop --dry-run                   # Plan, nichts wird ausgeführt
secaudit scan shop --stages sast               # nur statisch
secaudit scan shop                             # SAST + DAST (passiv)
secaudit scan shop --triage                    # + LLM-Triage (opt-in)
secaudit report generate latest --app shop --formats md,html,pdf,sarif
```

## Konfiguration

**`secaudit.yaml`** (Suche: `--config` > `$SECAUDIT_CONFIG` > `./secaudit.yaml` > `~/.config/secaudit/secaudit.yaml`). Vollständiges Beispiel: `secaudit.example.yaml`.

```yaml
version: 1
workspace: ./.secaudit
targets_dir: ./targets
fail_on: high                  # none|info|low|medium|high|critical
gate_uses: raw                 # raw|triaged (Severity nach LLM-Triage)
max_run_minutes: 120           # Gesamtbudget pro Scan
scope:                         # der EINZIGE Ort für den Scope
  allow: [{host: localhost}, {host: "*.staging.example.com", ports: [443]}, {cidr: 10.20.0.0/24}]
  deny:  [{host: shop.example.com}]       # Denylist gewinnt immer
report: {language: de, formats: [md, html, json, sarif]}   # + pdf
tools: {prefer: native, zap: {spider_minutes: 2}, nuclei: {include_tags: [exposure, misconfig]}}
triage: {model: claude-opus-5-5, effort: medium, max_cost_usd: 5.0}
```

**`targets/<app>.yaml`** (Schema strikt; ein `scope`-Schlüssel hier ist ein Fehler):

```yaml
id: shop
name: "Shop (Symfony + Vue)"
environment: staging           # local|staging|production
exposure: internet             # Triage-Kontext
data_classes: [personal_data, payment]
authorization: {statement: "Eigene Anwendung", valid_until: 2027-03-31}   # Pflicht, danach Abbruch
allow_active: false            # Gate 1 für aktive Scans
repo: {path: ~/code/shop, history: true}
images: [shop-php:latest]
web:
  base_url: https://shop.staging.example.com
  spa: true
  openapi: /api/docs.json
  rate_limit_rps: 10
  exclude_paths: ["^/logout"]
  auth:
    type: form_login           # none|bearer_static|cookie_static|json_login|form_login
    login_url: /login
    username: ${SHOP_TEST_USER}      # Credentials nur per ${ENV}
    password: ${SHOP_TEST_PASS}
    csrf_field: _csrf_token
    verify_path: /account
    logged_in_indicator: /logout
tls: {endpoints: ["shop.staging.example.com:443", "db.staging.example.com:5432/postgres"]}
context_notes: "Admin nur per VPN."
```

## Sicherheitsmodell

| Kontrolle | Wirkung |
|---|---|
| Pflicht-Allowlist | leer = Abbruch; Scope nur in der globalen Config |
| Ein Fehler lehnt das Target ab | **eine** Adresse außerhalb (base_url, openapi, login_url, TLS-Endpoint) → nichts wird gescannt |
| Normalisierung | Case, Trailing Dot, IDN, IPv4-in-IPv6, Dezimal-/Hex-/Oktal-IP, `user@host`-Tricks, Wildcard = nur Subdomains |
| Gesperrt | `169.254.0.0/16` (Cloud-Metadata), `fe80::/10`, `0.0.0.0/8`, Multicast, Broadcast; DNS-Rebinding wird pro Verbindung neu geprüft |
| Autorisierung | `valid_until` Pflicht; Produktion nur passiv und nur mit `allow_production_passive` |
| Aktive Scans | `--profile active` + `allow_active: true` + Eingabe der Target-ID (`--yes` nur für CI); nie gegen Produktion |
| Egress-Proxy | aller DAST-Verkehr (auch aus Docker) läuft über einen Proxy auf 127.0.0.1, der **jede** Verbindung gegen den Scope prüft und alles andere mit 403 blockiert; Statistik im Report |
| Secrets | nur per `${ENV}`; überall maskiert; gitleaks-Rohdaten werden sofort gelöscht; Zugangsdaten für Scanner nur in 0600-Dateien, danach gelöscht (Reste nach einem harten Abbruch räumt der nächste Lauf auf) |
| Dateien | Workspace/Runs 0700, Dateien 0600 |
| Kill-Switch | Ctrl-C beendet Prozessgruppen und alle mit `secaudit.run` gelabelten Container |

**Grenzen:** Der Proxy ist *kooperativ* (die Scanner werden so konfiguriert, dass sie ihn nutzen); als zweite Schicht greifen die Scanner-eigenen Beschränkungen (ZAP-Context mit verankerter Regex, nuclei ohne Redirects/OAST/Update-Check). Eine erzwungene Netzisolation ist nicht Teil von v1.

## Pipeline

```
Preflight (Scope, Freigaben, Tools) → SAST/SCA/Secrets (parallel) → DAST (nacheinander, über Proxy) →
Normalisieren/Dedupe/Suppressions → [Triage] → Store (Diff) → Report → Gate (Exit-Code)
```

Ein ausgefallener oder fehlender Scanner bricht den Lauf nicht ab; der Report weist ihn als **Abdeckungslücke** aus. Fehlt der Login, läuft DAST unauthentifiziert (Warnung); `--require-auth` bricht stattdessen ab.

Exit-Codes: `0` ok · `1` Findings ≥ `fail_on` · `2` Config-/Scope-/Gate-Fehler (nichts gescannt) · `130` abgebrochen.

## Findings

Ein Schema für alle Tools (`schemas/`-kompatibel, `findings.json`): Kategorie (`sast|secret|dependency|container|iac|dast|tls`), normalisierte Severity, CWE/CVE, Fundort (Code/Dependency/Image/HTTP/TLS), redigierte Evidenz, Fingerprint `v1:…`. Fingerprints enthalten **keine Zeilennummern**, Secrets gehen nur als HMAC mit einem Workspace-Schlüssel ein. Der Store vergleicht Läufe (neu/behoben/unverändert); „behoben“ zählt nur für Kategorien, die im Lauf tatsächlich gescannt wurden.

**Suppressions** (`secaudit.ignore.yaml` neben der Config oder `targets/<app>.ignore.yaml`): `reason` und `expires` (max. 365 Tage) sind Pflicht, abgelaufene Einträge gelten nicht mehr. Matcher: `fingerprint` | `rule_id`+`path_glob` | `vuln_id`+`package`. Beispiel: `examples/self-scan/secaudit.ignore.yaml`.

## LLM-Triage (opt-in)

`--triage` (oder `secaudit triage run <run-id>`) schickt Findings an die Claude API. Ohne diesen Schalter verlässt nichts den Rechner.

- **Gesendet:** App-Kontext (Umgebung, Exposure, Stack-Versionen, Auszüge aus `security.yaml`/`framework.yaml`), pro Finding Metadaten + Code-Ausschnitt (±25 Zeilen) bzw. HTTP-Evidenz. **Nie:** Secret-Werte (nur Regel/Datei/Zeile), Cookies, Tokens, Auth-Header. Ein Outbound-Filter maskiert zusätzlich Muster und hochentropische Strings.
- `--triage-dry-run` schreibt die exakten Payloads nach `<run>/triage/payloads/`, ohne etwas zu senden.
- Schalter: `triage.send_code_snippets`, `triage.send_http_evidence`.
- **Ergebnis** (Structured Output): Urteil, Konfidenz, angepasste Severity mit Begründung, Risiko, Erreichbarkeit, Ursache, Fix (Schritte, optional kleiner Patch). Die Triage ist eine **Empfehlung**: nichts wird automatisch unterdrückt; Gate nur mit `gate_uses: triaged`.
- **Kosten:** Vorab-Schätzung gegen `triage.max_cost_usd` (darüber Rückfrage bzw. Abbruch), Ergebnis-Cache (nur neue/geänderte Findings kosten), Prompt-Caching, `--triage-mode batch` (Message Batches, ~50 % günstiger, Abholung mit `secaudit triage collect <run-id>`). Ausgewiesen im Report-Anhang.
- **Prompt-Injection:** Scanner-/Code-Daten stehen in markierten Blöcken, `<` wird escaped, der Prompt behandelt sie als Daten; verdächtige Fälle bekommen `injection_suspected`.
- Fehlen Credentials (`ANTHROPIC_API_KEY` bzw. `ant auth login`), Refusal, Fehler oder unvollständige Antworten → die Findings bekommen `needs_review`; der Scan bleibt unberührt.
- **Menschliche Entscheidung:** `secaudit triage accept <fingerprint> --reason … [--days N]` (Suppression) und `secaudit triage override <fingerprint> --severity … --verdict … --reason …` (schlägt das LLM, gilt in allen Läufen).
- Qualität messen: `evals/triage/run_eval.py` (21 gelabelte Fälle; **echte API-Aufrufe**, kostet Geld).

## Reports

Pro Run unter `.secaudit/runs/<app>/<run-id>/`: `report/report.md|html|pdf`, `report/findings.sarif` (SARIF 2.1.0), `findings.json`, `audit.log.jsonl`, `raw/` (Rohausgaben), `triage/`. Aufbau: Executive Summary (LLM nach Triage, sonst Template), Kennzahlen, Diff, **Abdeckung inkl. Lücken**, Findings nach Severity, wahrscheinliche False Positives (separat, nicht ausgeblendet), Unterdrückte, Anhang (Scope, Autorisierung, Proxy-Statistik, Triage-Kosten). Evidenz ist redigiert; im HTML wird alles escaped, im Markdown können Evidenz-Fences nicht ausbrechen.

```fish
secaudit runs list [--app shop]
secaudit runs diff <run-a> <run-b>
secaudit report generate latest --app shop --formats md,html,pdf
secaudit report index                  # Portfolio-Übersicht über alle Apps
secaudit runs prune --raw-older-than 30 [--keep 10] [--dry-run]
```

## CI

`secaudit -q scan app --stages sast --baseline latest --yes --sarif-out secaudit.sarif` scheitert nur an **neuen** Findings ≥ `fail_on` (der erste Lauf ohne Historie zählt alles). Beispiele: `examples/ci/github-actions.yml`, `examples/ci/gitlab-ci.yml`, `examples/ci/secaudit.yaml`. `secaudit scan --all` scannt alle Targets nacheinander.

## Web-UI

`secaudit web` startet eine Browser-Oberfläche für **alles, was das CLI kann** (Scans starten und live verfolgen, Findings analysieren, vergleichen, triagieren, Targets/Scope/Suppressions/Config pflegen, Wartung). Sie nutzt dieselbe Config, denselben Workspace und dieselben Sicherheitskontrollen wie das CLI.

```fish
pip install -e '.[web]'
secaudit web                                   # http://127.0.0.1:8765
secaudit web --host 10.20.0.5 --allow-cidr 10.20.0.0/24 --allowed-host secaudit.intern
secaudit web --read-only                       # Ansehen, Scannen, Triagieren – aber keine Änderungen an Config/Targets
```

Es gibt **keine Benutzeranmeldung** (interne Infrastruktur). Stattdessen gilt:

| Kontrolle | Wirkung |
|---|---|
| Bind-Adresse | Standard `127.0.0.1`; ein Netzwerk-Bind erzeugt beim Start eine Warnung |
| `webui.allow_cidrs` | nur diese Client-Netze (Standard: loopback); alle anderen bekommen 403 |
| Host-Header-Prüfung | schützt vor DNS-Rebinding (`webui.allowed_hosts`) |
| CSRF | jeder schreibende Request braucht `X-Secaudit-CSRF: 1` + JSON; fremde `Origin` → 403; kein CORS |
| Browser-Härtung | strenge CSP, `X-Frame-Options`, HTML-Reports nur in Sandbox-iframe |
| Secrets | Zugangsdaten nur als `${ENV}`-Referenz (Klartext wird abgelehnt). Die Werte stehen in der Server-Umgebung oder im verschlüsselten Vault (siehe unten); der Browser kann sie setzen, aber nie lesen |
| Nachvollziehbarkeit | jede Änderung → `<workspace>/web-audit.log.jsonl` (Zeit, Client, Diff) + Versionen unter `config-history/` |
| Aktive Scans | wie im CLI: `allow_active` + Eintippen der Target-ID (im Browser); nie gegen Produktion |
| Scope-Änderungen | eigener Bestätigungsdialog mit hinzugefügten/entfernten Einträgen |

Die `${VAR}`-Zugangsdaten der Targets und `ANTHROPIC_API_KEY` stehen entweder in der **Umgebung des Server-Prozesses** (systemd `EnvironmentFile`, siehe `examples/systemd/secaudit-web.service`) oder im **Vault**, den die Seite „Zugangsdaten“ befüllt (siehe nächster Abschnitt). Die Umgebung hat immer Vorrang. Der Server läuft als derselbe OS-User wie das CLI (Dateirechte 0600/0700). Jobs laufen im Hintergrund (`webui.max_jobs`, Standard 1; pro Target nie zwei gleichzeitig); ein Neustart markiert unterbrochene Jobs/Runs als `aborted` und räumt Container und Credential-Dateien auf.

### Zugangsdaten im Vault

Die Seite **Zugangsdaten** (und der Dialog „Wert setzen“ im Target-Editor) legt die Werte hinter den `${VAR}`-Referenzen ab, ohne dass man auf dem Server eine Umgebung pflegen muss.

- **Speicherung:** `<workspace>/secrets.enc` (AES-256-GCM, 0600). Der Master-Key liegt getrennt in `~/.config/secaudit/master.key` (0600, wird beim ersten Speichern angelegt; Pfad per `SECAUDIT_MASTER_KEY_FILE`, z. B. für systemd). Eine Kopie des Workspace (Backup, Support-Bundle, versehentliches `git add`) enthält damit keine nutzbaren Zugangsdaten. **Nicht geschützt** ist man vor Code, der unter demselben Benutzer läuft: er kann Schlüssel und Datei lesen, so wie er vorher die Umgebung lesen konnte.
- **Write-only:** Kein Endpunkt liefert einen Wert zurück, auch nicht im Fehlerfall. Das Audit-Log (`web-audit.log.jsonl`) enthält Aktion, Name und Client, nie den Wert.
- **Rangfolge:** Die Prozess-Umgebung gewinnt vor dem Vault (die Oberfläche zeigt „überschreibt Vault“). CLI und Web-UI lesen denselben Vault.
- **Gesperrte Namen:** Host- und Cloud-Variablen (`AWS_*`, `GITHUB_*`, `PATH`, `SECAUDIT_*` …) lassen sich nicht speichern und werden nie aus dem Vault in ein `${VAR}` expandiert. `ANTHROPIC_API_KEY` ist die einzige Ausnahme: Er wird ausschließlich von der Triage gelesen, nie über ein Target. `webui.env_allowlist` gilt auch hier.
- **Wer schreiben darf:** nur Clients auf dem Server-Rechner (Loopback). `webui.secrets_remote_write: true` erlaubt auch Clients aus `allow_cidrs`; `--read-only` sperrt das Schreiben ganz. Die Einstellung ist über die Oberfläche nicht änderbar.
- **Fehlerfälle:** Fehlt der Master-Key neben einer vorhandenen `secrets.enc`, bricht secaudit ab, statt einen neuen Schlüssel anzulegen und die Daten zu verwaisen. Ist die Key-Datei für Gruppe/Andere lesbar, wird sie abgelehnt (`chmod 600`). `secaudit doctor` und die Seite „Zugangsdaten“ zeigen beides an.

Das gebaute Frontend liegt im Paket (`src/secaudit/web/static`), zur Laufzeit wird **kein Node** gebraucht. Bauen (einmalig, Node ≥ 22): `scripts/build-webui.sh`. Entwickeln: `cd webui && pnpm dev` (proxy auf `127.0.0.1:8765`).

Abweichungen zum CLI: `--yes` gibt es nicht (ersetzt durch Bestätigungen in der Oberfläche); `--sarif-out PATH` heißt „SARIF exportieren“ und legt die Datei unter `<workspace>/exports/` ab; `-q/-v/-vv` sind der Detailgrad-Filter der Live-Konsole. Die Paritäts-Tabelle CLI ↔ API steht in `tests/web/test_parity.py`.

## Lab, Tests, Selbst-Scan

```fish
./lab/up.sh                              # kleine absichtlich schwache PHP-App auf 127.0.0.1:8088 (http) / :8443 (https)
pytest -m "not integration"              # schnelle Tests (kein Netz, kein Docker), inkl. Web-API
(cd webui && pnpm test && pnpm e2e)      # Frontend: Vitest + Playwright (echter Browser, Fake-Scanner)
pytest -m integration                    # echte Tools/Docker/Lab (mehrere Minuten)
ruff check . ; mypy src                  # Lint, Typen (strict)
cd examples/self-scan && secaudit scan secaudit --stages sast     # secaudit scannt sich selbst (Pfad im Target anpassen)
```

Die Test-Fixtures enthalten absichtlich synthetische, schlüsselförmige Strings (z. B. Stripes öffentlichen Doku-Beispielschlüssel in `tests/fixtures/`), um das Redigieren zu belegen. Beim Push zu GitHub kann *push protection* darauf anschlagen; in dem Fall die Muster dort freigeben.

## Bekannte Eigenheiten

- **semgrep überspringt standardmäßig Verzeichnisse namens `tests/`** (eigene Default-Ignore-Liste). Testcode wird also nicht gescannt.
- Erste Läufe brauchen Netz (semgrep-Registry, trivy-DB, nuclei-Templates: `nuclei -update-templates`).
- Ein nuclei-Lauf wird nach 45 s ohne Proxy-Verkehr beendet (Schutz gegen ein bekanntes Hängen am Ende); das steht dann in der Abdeckung.
- ZAP und testssl.sh brauchen laufendes Docker; ohne Docker erscheinen sie als Lücke.
- Pfade in Excludes (`vendor/`, `var/` …) werden relativ zum Repo-Root angewandt (kein Treffer auf absolute Pfade wie `/var/www/…`).
- Aktive ZAP-Scans können Daten verändern: nur gegen Wegwerf-Umgebungen mit dedizierten Testkonten.
- Nicht in v1: DB-interne Rechte-Audits, Multi-Rollen-Authz-Tests (IDOR), Repos per Git-URL klonen, erzwungene Netzisolation, grype-Adapter.
