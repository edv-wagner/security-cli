# PROGRESS

Plan: `PLAN.md` (v1.1, freigegeben 2026-10-08). Pro Milestone wird auf das OK des Users gewartet.

## M0 – Fundament  ✅ (OK vom User, Docker läuft jetzt)

| Task | Status | Ergebnis |
|---|---|---|
| T01 Projektgerüst | ✅ | `pyproject.toml` (hatchling, src-Layout, Extras `pdf`/`dev`), ruff/mypy(strict)/pytest, `.gitignore`, venv, `git init` (keine Commits). Globale Optionen `-q`/`-v`/`-vv`, `--no-color`, `--config`, `--version` |
| T02 Logging | ✅ | `logging.py`: Verbosity-Stufen (+ `SECAUDIT_VERBOSITY`), `audit.log.jsonl` immer voll (0600), `masking.py` auf allen Ausgaben; `-q` + `-v` → Exit 2 |
| T03 Config | ✅ | `config/models.py` (`extra=forbid`, leere Allowlist/fehlendes `valid_until`/aktiv+production abgelehnt), `loader.py` (Discovery, `${ENV}`, Feldpfad-Fehler, Klartext-Credential-Warnung); `secaudit init` |
| T04 Process-Runner | ✅ | `runner/process.py`: Timeout + Prozessgruppen-Kill, Output-Limit, Env-Scrubbing (Allowlist, kein `ANTHROPIC_API_KEY`), maskierte Kommandos |
| T05 Docker/Registry | ✅ | `runner/tooling.py` (native-vs-docker, Versionserkennung), `runner/docker.py` (gelabelt, `--cap-drop ALL`, `no-new-privileges`, Read-only-Mounts, Cleanup) |
| T06 `secaudit doctor` | ✅ | Tool-Tabelle, Docker, Anthropic-Credentials, WeasyPrint; Exit 2 bei fehlenden Pflicht-Tools |

**Checks:** 26 Tests grün · ruff clean · mypy strict clean.

### Befunde / Hinweise
- Docker Desktop lief beim Test nicht (`doctor`: „docker: not available“). Für ZAP/testssl (M3) muss es laufen.
- Fehlt lokal: ZAP, testssl.sh (→ Docker), grype (optional). Docker-Images sind noch nicht per Digest gepinnt (Hinweis im `-v`-Output; Pinning vor M3).
- Noch nicht implementiert (bewusst, M1+): Scope-Prüfung der Target-URLs, Gates, `targets`, `scan`.
- Der doctor-Befehl beendet mit Exit 2, solange semgrep/gitleaks/trivy/nuclei/testssl/zap nicht alle verfügbar sind (testssl/zap aktuell fehlend → Exit 2 ohne Docker).

## M1 – Scope & Sicherheitskontrollen  ✅ (OK vom User)

| Task | Status | Ergebnis |
|---|---|---|
| T07 ScopeGuard | ✅ | `scope/guard.py`: Host/Wildcard (nur Subdomains)/CIDR/Port, Deny gewinnt, eingebaute Sperrnetze (169.254/16 usw.), Normalisierung (Case, Trailing Dot, IDN, IPv4-mapped IPv6, Dezimal/Oktal/Hex-IP, Userinfo-Trick), DNS-Prüfung gegen aufgelöste IPs |
| T08 Gates | ✅ | `scope/gates.py`: Autorisierungsablauf, Produktion nur passiv + `allow_production_passive`, Aktiv-Doppel-Gate (`allow_active` + Eingabe der Target-ID); **eine** Out-of-Scope-Adresse lehnt das ganze Target ab (base_url, openapi, login_url, tls-Endpoints) |
| T09 `targets` | ✅ | `targets list \| validate \| show` (Credentials maskiert), Exit 2 bei abgelehnten Targets |
| T10 Egress-Proxy | ✅ | `scope/proxy.py`: nur 127.0.0.1, Token pro Lauf (407 ohne), CONNECT + absolute-form, Re-Resolve pro Verbindung und Verbindung zur geprüften IP (kein Rebinding-Fenster), Audit, Zähler, Circuit-Breaker. **Spike bestätigt:** Docker-Container erreicht den Proxy über `host.docker.internal`; In-Scope → 200, Out-of-Scope → 403 |
| T11 `scan --dry-run` | ✅ | `pipeline/plan.py` + `cli/commands/scan.py`: Gates, Tool-Check, Plan-Tabelle, maskierte Kommandos mit `-v`; ohne `--dry-run` bewusst Exit 2 bis M2 |

**Checks:** 74 Tests grün (u. a. 36 Scope-Umgehungsfälle, 3 Proxy-Tests, 8 CLI-Tests) · ruff clean · mypy strict clean.

### Befunde
- **Bug gefunden und behoben:** Das Masking erkannte `"token": "…"` im JSON-Format nicht (`targets show` hätte Tokens ausgegeben). Muster korrigiert, Regressionstest ergänzt.
- Globale Optionen stehen vor dem Befehl: `secaudit -v scan shop --dry-run`.
- Proxy ist kooperativ (Scanner müssen ihn nutzen); die Scanner-eigenen Begrenzungen (ZAP-Context, nuclei ohne Redirects) kommen in M3.
- `doctor` meldet noch 1 Problem, wenn im aktuellen Verzeichnis keine `secaudit.yaml` liegt (erwartet).
- Offen für M3: Images per Digest pinnen.

## M2 – SAST/SCA/Secrets + Normalisierung  ✅

| Task | Status | Ergebnis |
|---|---|---|
| T12 Finding-Modell | ✅ | `findings/models.py` (Schema v1, Location-Varianten als Discriminated Union) |
| T13 Severity/Fingerprint | ✅ | `severity.py` (Mapping-Tabellen), `fingerprint.py` (`v1:`-Hash ohne Zeilennummern, URL-/Snippet-Normalisierung) |
| T14 Redaction | ✅ | `redact.py`; Secrets nie im Klartext in Findings/Reports/auf Platte |
| T15 Scanner-Basis | ✅ | `scanners/base.py`: Protokoll, Detect-or-skip, `ScannerResult` |
| T16 semgrep | ✅ | `scanners/semgrep.py` (Parser gegen echte Rohausgabe; Code-Snippets aus der Datei, da OSS ohne Login keine liefert) |
| T17 Eigene Regeln (P2) | ✅ | `rules/semgrep/`: Doctrine-SQL-Konkatenation, CSRF deaktiviert, Vue `v-html`, Twig `\|raw`; `semgrep --test` grün |
| T18 gitleaks | ✅ | dir + git-Historie, Raw-Report 0600 in 0700-Dir und sofort gelöscht, HMAC-Fingerprint |
| T19 trivy | ✅ | fs (vuln + misconfig) und image |
| T20 grype (P2) | ⏸ verschoben | grype ist nicht installiert; Adapter + Merge folgen bei Bedarf |
| T21 Dedupe/Suppressions | ✅ | `dedupe.py`, `suppress.py` (reason + expires Pflicht, max. 365 Tage, abgelaufen → Warnung + wieder sichtbar) |
| T22 Store | ✅ | SQLite, first/last seen, Diff new/fixed/unchanged; „fixed“ nur für tatsächlich gescannte Kategorien |
| T23 Orchestrator Stage 1 | ✅ | parallel, Fehlerisolation (Crash = sichtbare Lücke), Run-Manifest, Audit-Log, Exit-Codes; DAST-Scanner erscheinen als „skipped (M3)“ |
| T24 Basis-Report | ✅ | Markdown (de) + `findings.json` + Terminal-Zusammenfassung; echter Lauf gegen `handwerk-cloud` |

**Checks:** 99 Tests grün (inkl. End-to-End-Scan der Sample-App mit den echten Tools und `semgrep --test`) · ruff clean · mypy strict clean.

**Echter Lauf (handwerk-cloud, 2× hintereinander):** semgrep 5 Funde (3× high GitHub-Actions-Tags nicht gepinnt, 2× medium Symfony-Redirect), gitleaks 0 (Arbeitsbaum + Historie), trivy 0 (70 Composer-Pakete; per direktem trivy-Lauf gegengeprüft). Zweiter Lauf: 0 neu / 0 behoben / 5 unverändert → Fingerprints sind stabil.

### Befunde während M2 (alle behoben)
1. **gitleaks-Pfad-Bug:** Ausschluss `var/` traf den *absoluten* Pfad → Repos unter `/var/www/...` wären still komplett ungescannt geblieben. Jetzt `gitleaks dir .` mit `cwd=repo`; Regressionstest.
2. **Fingerprint-Instabilität:** Zeilennummern im Snippet flossen in den Hash. Behoben.
3. **semgrep-Severity:** Plan-Regel „impact hat Vorrang“ stufte SQL-Injection (ERROR, impact MEDIUM) auf medium herunter → jetzt der *höhere* Wert; PLAN §5.3 angepasst.
4. `-q` zeigte noch die Plan-Tabelle → behoben.

### Hinweise
- **semgrep ignoriert standardmäßig Verzeichnisse namens `tests/`** (eigene Default-Ignore-Liste) – Testcode wird also nicht gescannt. Ist im Report-Anhang/README zu dokumentieren (M6).
- Die Scanner brauchen für den ersten Lauf Netz (semgrep-Registry, trivy-DB).
- Report: nur MD + JSON; HTML/PDF/SARIF und englisches Template kommen in M5. `triage` ist noch nicht implementiert (M4, gibt Warnung).
- Noch offen aus früheren Milestones: Docker-Images per Digest pinnen (vor M3).

> Ab hier arbeitete ich auf Anweisung des Users („ohne Fragen bitte alle Phasen durchführen nacheinander“) M3–M6 ohne Zwischenfreigaben ab.

## M3 – DAST  ✅

| Task | Status | Ergebnis |
|---|---|---|
| T25 Auth-Manager | ✅ | `auth/manager.py`: none, bearer_static, cookie_static, json_login, form_login (Symfony-CSRF), Verifikation über `verify_path`/`logged_in_indicator`, alles über den Proxy, keine Redirects; Fehlschlag → unauthentifiziert + Warnung, `--require-auth` bricht ab |
| T26 testssl.sh | ✅ | Docker (gepinnt) oder nativ; HTTPS über Proxy, STARTTLS direkt (Host:Port vorab geprüft); leeres Ergebnis zählt als Fehler |
| T27 nuclei | ✅ | nur HTTP-Templates, `-ni -duc -or`, kein Redirect-Follow, Auth über 0600-Secret-File, Idle-Watchdog |
| T28/T29 ZAP | ✅ | Automation-Framework-Plan (verankerter Context, Replacer für Auth-Header, optional OpenAPI/AJAX-Spider, Active nur im Profil `active`), Docker, Upstream-Proxy, `-silent`; Alerts je Typ aggregiert |
| T30 Stage 2 | ✅ | Proxy-Start, Login, Scanner nacheinander, Proxy-Statistik im Manifest, Container-Cleanup, Doppel-Gate mit Bestätigung |
| T31 Lab | ✅ | `lab/` (PHP-App + nginx-TLS, nur 127.0.0.1) und Integrationstests inkl. Nachweis „Out-of-Scope wird auch aus einem Container blockiert“ |
| Digests gepinnt | ✅ | ZAP 2.17.0, testssl 3.2.4 |

**Echter Lauf gegen das Lab (authentifiziert, passiv):** testssl 27 Funde, nuclei 3 (`.env` offen), ZAP 5 Alerts; Proxy blockierte u. a. `news/tel/cfu.zaproxy.org` (ZAP-Phone-Home) und `login.microsoftonline.com`.

### Befunde während M3 (alle behoben)
1. **nuclei las Ziele von stdin** und wartete ewig, wenn stdin kein Terminal war → Runner setzt jetzt `stdin=DEVNULL` für alle Tools.
2. **Proxy beantwortete CONNECT unvollständig:** nuclei (rawhttp) wartete auf einen Body; dadurch hingen Läufe und **die Hälfte der nuclei-Anfragen (1906 statt 3509) ging still verloren**. Jetzt `Content-Length: 0`; Idle-Watchdog bleibt als Sicherheitsnetz.
3. testssl sendet `CONNECT … HTTP/1.0\n` ohne Leerzeile → Proxy-Header-Parser ist tolerant (bare LF, kurzer Idle-Wait).
4. Proxy schloss bei Half-Close beide Seiten → jetzt korrektes `write_eof`.
5. nuclei-Rohdatei enthielt komplette Responses (inkl. `DATABASE_URL`) → `-or`.
6. Ein hart beendeter Lauf ließ `nuclei-secrets.yaml` (Session-Daten) liegen → jeder Lauf räumt Reste auf.
7. Zwischenverzeichnisse (`runs/`, `runs/<app>`) und `index.md` waren nicht 0700/0600 → `private_mkdir`.

## M4 – LLM-Triage  ✅

| Task | Status | Ergebnis |
|---|---|---|
| T32 Schemas/Prompts | ✅ | `triage/schemas.py`, `prompts.py` (versioniert, Injection-Regeln, Kalibrierungsbeispiele) |
| T33 Kontext/Filter/Dry-Run | ✅ | `context_builder.py`, `outbound_filter.py`, `--triage-dry-run`; Secret-Werte, Cookies, Tokens nie in Payloads |
| T34 Client | ✅ | echter SDK 1.12: `beta.messages.parse` mit `output_format`, `effort`, `thinking: adaptive`, `fallbacks: "default"`, Cache-Breakpoint, Refusal-Handling, typisierte Fehlerkette |
| T35 Gruppen/Cache | ✅ | Gruppen je Regel, erste Anfrage wärmt den Cache, Vollständigkeits-Retry, SQLite-Ergebnis-Cache |
| T36 Kosten | ✅ | Vorab-Schätzung, Budget-Gate (Rückfrage/Abbruch), Ist-Kosten aus `usage` |
| T37 Batch | ✅ | `triage/batch.py`, `triage collect`; ohne `fallbacks` |
| T38 accept/override | ✅ | `triage accept` (Suppression), `triage override` (schlägt das LLM, persistent), `gate_uses: triaged` |
| T39 Eval | ✅ | `evals/triage/` (21 Fälle, 10 TP / 11 FP) + `run_eval.py`; **nicht gegen die echte API gelaufen** (kein Key) |

**Nicht getestet:** ein echter Anthropic-Aufruf (kein `ANTHROPIC_API_KEY`). Stattdessen: Tests gegen den **echten SDK** mit gemocktem HTTP-Transport (Request-Serialisierung: Beta-Header, `fallbacks`, Schema, Cache-Breakpoint, keine entfernten Parameter) und gegen einen Fake-SDK für die Pipeline.

### Befunde während M4
1. `max_tokens=32000` ohne Streaming wird vom SDK abgelehnt → 16000, `group_size ≤ 10`.
2. Fehlende Credentials lösen im SDK einen `TypeError` aus (nicht `AuthenticationError`) → sauberer Skip.
3. Prompt-Injection-Härtung: `<` wird in Finding-Blöcken als `\u003c` escaped.

## M5 – Reporting  ✅

| Task | Status | Ergebnis |
|---|---|---|
| T40 Templates | ✅ | MD + HTML (+ CSS), de/en über `report/i18n.py`; Triage-Badges, Risiko/Fix, FP-Abschnitt, Override-Hinweis, Anhang (Scope, Proxy-Statistik, Triage-Kosten) |
| T41 PDF | ✅ | WeasyPrint → headless Chrome → Hinweis; Chrome-Ausgabe wird überwacht, weil Chrome nach dem Drucken nicht endet |
| T42 SARIF | ✅ | 2.1.0, **gegen das offizielle Schema validiert** (mit echten Scanner-Ausgaben) |
| T43 Executive Summary | ✅ | Template-Version immer, LLM-Version nach Triage (gecacht in `triage/summary.txt`) |
| T44 Diff/Index/Befehle | ✅ | `report generate|index`, `runs list|diff`, Portfolio-Index |

Visuell geprüft (HTML-Screenshot); PDF wird real erzeugt.

## M6 – Härtung & Doku  ✅

| Task | Status | Ergebnis |
|---|---|---|
| T45 | ✅ | `scan --all`, `--baseline <run>|latest` (Gate nur auf **neue** Findings), `--sarif-out`, CI-Beispiele (GitHub/GitLab) lokal durchgespielt: Exit 1 → 0 → 1 bei neuem Fund |
| T46 | ✅ | `max_run_minutes`, Container-Cleanup (Ende, Abbruch, Ctrl-C), `runs prune` |
| T47 | ✅ | Selbst-Scan: 0 offene, 13 begründet unterdrückte; 3 echte Verbesserungen umgesetzt (statisches SQL, Markdown-Fence-Escape, Aufräumen), keine Angriffs-Strings in `src/`, Rechte/Logs geprüft |
| T48 | ✅ | README (fish-kompatibel) |
| (T12) | ✅ nachgeholt | `schemas/finding.v1.json` + Aktualitätstest |

**Gesamt:** siehe Abschnitt „Endstand“ unten.

## Endstand

- **Tasks:** T01–T48 erledigt; T20 (grype) bewusst nicht umgesetzt (siehe PLAN.md, Umsetzungsabweichungen).
- **Code:** ~5.300 Zeilen `src/`, ~2.050 Zeilen Tests.
- **Prüfungen:** `pytest` 170 bestanden + 2 Lab-Tests (laufen nur bei laufendem Lab) · Integrationstests (echte Tools, Docker, Lab, PDF) 6/6 bestanden · ruff clean · mypy strict clean · Selbst-Scan 0 offene Findings.
- **Nicht verifiziert:** ein echter Claude-API-Aufruf (kein `ANTHROPIC_API_KEY` in dieser Umgebung). Der Pfad ist gegen den echten SDK mit gemocktem HTTP getestet. Vor dem ersten produktiven Einsatz: `evals/triage/run_eval.py` ausführen (kostet wenige Cent bis Euro) und das Ergebnis ansehen.
- **Zuletzt gefunden:** WeasyPrint ohne pango segfaultet beim zweiten Import den ganzen Prozess → wird nur noch in einem Subprozess geprüft (Regressionstest).
- **Offen/Backlog:** DB-interne Rechte-Audits, Multi-Rollen-Authz-Tests (IDOR), Repos per Git-URL klonen, erzwungene Netzisolation statt kooperativem Proxy, grype-Adapter, englisches Executive-Summary-Prompt-Tuning.

---

# Web-UI (Plan: `PLAN-WEBUI.md`)

> Ausführung auf Anweisung des Users („mit auto-mode den Plan ausführen“) ohne Zwischenfreigaben.

## W0 – Core-Härtung und Service-Layer  ✅

| Task | Ergebnis |
|---|---|
| W01 | `src/secaudit/services/` (system, targets, scans, runs, reports, triage, suppressions, config_files, audit, context, errors). Alle CLI-Commands sind dünne Wrapper; die 172 Bestandstests liefen unverändert grün |
| W02 | `sweep_stale_secrets` lässt laufende Runs aus; Stale-Grenze = `max_run_minutes` + 30 min (global statt pro App); `run_target` mit `try/finally` (Status `aborted`, Store wird immer geschlossen); Store mit WAL + `busy_timeout` |
| W03 | Events `stage_start`, `scanner_start`, `phase` im Orchestrator; `Output` mit Sink-Schnittstelle (`add_sink`, `silent`) – Sinks sehen alle Level, auch bei `-q`; Tool-Live-Ausgabe geht an Sinks |
| W04 | Store: `delete_override`, `list_overrides`, `finding_history`, `query_runs/count_runs`, `delete_run`, `update_manifest`, Tabelle `jobs`; `load_outcome` stellt Proxy/Auth/Warnungen/Triage aus dem Manifest wieder her |
| W05 | CLI-Fehler behoben: `triage run --dry-run --mode batch` sendet nichts mehr, `--mode` wird validiert, `--baseline <run>` muss zur App gehören, `runs diff --app` mit `latest`, `init`-Templates liegen als Package-Data in `secaudit/templates/` (Test gegen die Repo-Dateien) |
| W06 | `config_files`: ruamel-Round-Trip (Kommentare bleiben), Validierung (Global inkl. CIDR/Ports, Target mit ENV-Status und Gate-Vorschau), atomares Schreiben, Historie/Restore, ETag-Konflikterkennung, Klartext-Credentials werden beim Lesen geschwärzt und beim Speichern abgelehnt, `web-audit.log.jsonl`; `triage accept` nutzt ruamel (Kommentare bleiben) |

**Checks:** 207 Tests grün · ruff clean · mypy strict clean.

## W1–W3 – Web-Backend (API, Jobs, schreibende Endpunkte)  ✅

| Bereich | Ergebnis |
|---|---|
| `secaudit web` | Neuer Befehl (`--host --port --allow-cidr --allowed-host --max-jobs --read-only`), Extra `web` (FastAPI + uvicorn), Config-Abschnitt `webui:` |
| Security (§4) | Reine ASGI-Middleware: Client-CIDR-Allowlist, Host-Header-Check (DNS-Rebinding), `X-Secaudit-CSRF: 1` + Origin-Check + JSON-Content-Type bei jedem schreibenden Request, kein CORS (Preflight → 403), CSP/X-Frame-Options/nosniff/no-referrer, `Cache-Control: no-store` für die API, Report-HTML nur mit `sandbox`-CSP; `--read-only` blockiert Config-/Target-/Suppression-/Override-/Prune-Änderungen |
| Jobs | `JobManager`: FIFO-Queue, `max_jobs`, Target-Sperren (`"*"` für Wartung läuft allein), Thread + eigener Loop pro Job, Cancel via `task.cancel()`, Not-Aus, Kosten-Rückfrage (`waiting_confirmation`, Timeout = „nein“), Persistenz in `jobs`-Tabelle + `<ws>/jobs/<id>.events.jsonl`, SSE mit `Last-Event-ID`-Replay, Proxy-Events pro Sekunde aggregiert, Recovery beim Start (Jobs/Runs → `aborted`, Container-Cleanup, Sweep) |
| Lesende API | system (info, doctor, schemas), config, targets (inkl. ENV-Status, Gate-Vorschau), runs (Liste, Detail, Diff, Findings mit Facetten/Filter/Suche/Sortierung/Pagination, Audit-Log, Artefakte mit Whitelist + Traversal-Schutz, Raw-Liste), Finding-Detail mit Historie, Portfolio |
| Schreibende API | Config (PUT/PATCH/validate/History/Restore/Scope-Tester), Targets (create/put/patch/delete/duplicate/History), Suppressions (CRUD, Übersicht), accept, override (set/delete), init; alle mit ETag-Konflikterkennung, ruamel (Kommentare bleiben) und `web-audit.log.jsonl` |
| Aktionen als Jobs | scan (ein/mehrere/alle, alle Optionen), triage (inkl. Dry-Run + Payload-Viewer), collect, report, portfolio-index, prune, update-check/-apply |

Abweichung vom Plan: `--sarif-out PATH` (beliebiger Serverpfad) wird im Web zu `sarif_export` (reiner Dateiname unter `<workspace>/exports/`), weil ein beliebiger Zielpfad ohne Login ein Datei-Schreib-Primitiv wäre.

**Gefundene und behobene Bugs (durch die Tests):** Race beim Abbruch während der Kosten-Rückfrage (Endstatus wurde überschrieben); Prune-Job nutzte die SQLite-Verbindung in einem anderen Thread; `recover()` rief `asyncio.run` im laufenden Loop auf.

**Checks:** 249 Tests grün (davon 42 Web-API-Tests) · ruff clean · mypy strict clean · Smoke-Test mit echtem uvicorn.

## W4–W5 – Frontend (React-SPA)  ✅

**Stack (tatsächlich):** Vite 8, React 19, TypeScript 6 (strict), Tailwind v4, Radix-Primitives (Dialog/Tabs/Tooltip), TanStack Router + Query, CodeMirror 6 (lazy geladen), `yaml` (Kommentare bleiben im Browser erhalten), i18next, sonner. Build nach `src/secaudit/web/static/` (im Wheel; zur Laufzeit kein Node).

| Bereich | Ergebnis |
|---|---|
| Layout | Sidebar + Topbar, Hell/Dunkel/System, DE/EN-Umschalter (Browser-Sprache als Default), Not-Aus, Schreibschutz-Badge, Job-Zähler, mobil nutzbar (Icon-Navigation) |
| Setup | Einrichtungsassistent, wenn keine Config existiert; defekte Config wird mit Fehlertext angezeigt |
| Dashboard | KPI-Kacheln, App-Karten (Severity-Balken, Trend, neu/behoben, Lücken), aktive Jobs, „Braucht Aufmerksamkeit“ (ablaufende Autorisierungen/Unterdrückungen, ungültige Targets) |
| Scan-Wizard | Ziel (eins/alle) → Optionen (Profil, Stufen, Triage sync/batch/dry-run, Baseline, require-auth, SARIF-Export) → Plan-Vorschau (Gates, Tools, Schritte) → Start; aktive Scans nur mit Eintippen der Target-ID |
| Live-Job | SSE, Stufen-Stepper, Scanner-Karten, Scope-Proxy-Statistik, Konsole mit Level-Filter (-q/-v/-vv), Suche, Download, Abbrechen, Kosten-Dialog, Ergebnis-Karte |
| Runs/Findings | Run-Liste + Vergleich, Run-Detail (7 Tabs inkl. Report im Sandbox-iframe, Audit-Log, Dateien/Raw), Finding-Explorer (Facetten, Suche, Sortierung, Gruppierung, Pagination), Detail-Drawer (Fundort, Evidenz, Triage, Verlauf, Akzeptieren, Übersteuern) |
| Verwaltung | Targets (Formular + YAML + Live-Validierung + ENV-Status + Gate-Vorschau + Duplizieren/Löschen/Versionen), Konfiguration (6 Formular-Tabs + YAML, Scope-Editor mit Bestätigungs-Dialog und Diff, Scope-Tester, Versionen), Unterdrückungen (alle 3 Matcher), Overrides, System (Doctor, Updates, Wartung/Prune mit Vorschau, Änderungsprotokoll, Schemas) |
| i18n | 583 Schlüssel; Deutsch steht als Default im Code (`t("key", "Text")`), `scripts/extract_i18n.py` erzeugt `de.ts`, `en.ts` ist von Hand; Vitest prüft Parität und Platzhalter |

Abweichungen vom Plan: Kein `react-hook-form`/`zod` (die Server-Validierung ist maßgeblich; Fehler werden pro Feldpfad angezeigt), keine generierten OpenAPI-Typen (die API liefert `dict`-Antworten, Typen stehen von Hand in `src/lib/types.ts`), keine TanStack-Table (schlichte Tabellen mit serverseitiger Sortierung/Pagination), kein Recharts (Sparkline/Balken sind inline-SVG/CSS).

**Bugs, die erst im echten Browser auffielen (alle behoben):** SQLite-Verbindung der FastAPI-Dependency wurde in anderem Thread geschlossen (→ `check_same_thread=False` + Parallelitätstest); Dashboard zählte Severity roh statt effektiv (Override/Triage); Tabellenspalte „Status“ lief aus dem Rahmen.

## W6 – Qualität, Betrieb, Doku, Sicherheitsprüfung  ✅

| Task | Ergebnis |
|---|---|
| W61 | Vitest + Testing Library + MSW: 41 Tests (Fortschrittsableitung, YAML-Helfer, API-Client, Komponenten, Dashboard, Scan-Wizard inkl. Tipp-Bestätigung, Findings-Filter, i18n-Parität) |
| W62 | Playwright (echtes Chromium) gegen den echten Server mit Fake-Scannern: 21 Tests – Scan-Lebenszyklus, Abbruch, Finding-Drawer per Tastatur, Accept/Override, Scope-Änderung mit Bestätigung + Scope-Tester, Target-Formular mit erhaltenen Kommentaren, Klartext-Credentials, CSRF/Origin/Host/Traversal, Read-only-Server, **axe-Prüfung (WCAG 2.1 AA) auf 9 Seiten** |
| W63 | `tests/web/test_parity.py` liest den CLI-Baum live aus; jede Option muss auf eine API-Route/ein Feld abgebildet sein oder bewusst ausgenommen werden (und die Route muss im OpenAPI-Schema existieren) |
| W64 | `scripts/build-webui.sh`, `examples/systemd/secaudit-web.service`, README-Abschnitt „Web-UI“, `webui/README.md`; Wheel enthält Frontend + Templates (geprüft) |
| W65 | `/security-review` mit unabhängiger Gegenprüfung jedes Befunds (siehe unten) |

**Sicherheitsprüfung – bestätigt und behoben:**
1. *Umgebungsvariablen lesbar* (hoch): `${VAR}` wurde in per Web geschriebenen Targets überall expandiert (`name: ${ANTHROPIC_API_KEY}` erschien in `GET /targets`, `validate`, `plan`, Reports). Jetzt: `${ENV}` nur in `web.auth.{username,password,token,cookie}`, Infrastruktur-Variablen (`ANTHROPIC_*`, `AWS_*`, `SECAUDIT_*`, `GITHUB_*` …) gesperrt, optional `webui.env_allowlist`.
2. *Transiente Credential-Dateien downloadbar* (mittel): `raw/nuclei-secrets.yaml`, `raw/zap/plan.yaml`, `raw/gl-*/report.json` lagen während des Scans abrufbar. Jetzt: nie ausgeliefert; Roh-Ausgaben insgesamt nur mit `webui.expose_raw: true` (Standard aus) und nie für laufende Runs.
3. *Config-Edit mit Host-Wirkung* (mittel): beliebige Docker-Images (`tools.images`), `targets_dir`/`workspace` außerhalb des Config-Ordners (Lesen fremder YAML-Dateien) und Zugriffsregeln `webui.*` waren über die API änderbar. Jetzt: Images nur per Digest-Pin, Pfade nur unterhalb des Config-Ordners, `webui.{host,port,allow_cidrs,allowed_hosts,read_only,expose_raw,env_allowlist}` nur auf dem Server änderbar; auch das Image-Format ist im Modell validiert (kein führendes `-`).
Als Fehlalarm bewertet: `tools.semgrep.configs` mit URL (nur blinder Abruf). Nicht gefunden: Umgehung von CIDR/Host/CSRF/Origin/CSP/Sandbox, Pfad-Traversal, SQL-Injection, XSS.

**Endstand Web-UI:** 263 Python-Tests (davon 53 Web-API-Tests + Paritätstest) · 41 Vitest · 21 Playwright · ruff/mypy(strict)/tsc/eslint sauber. Nicht ausgeführt: Selbst-Scan und Integrationstests mit echten Tools (semgrep/gitleaks/trivy/nuclei/Docker sind hier nicht installiert).

## Fix: Pipeline-/Scanner-Kacheln nach Verlassen und Zurückkehren (2026-10-18)
- Ursache: `useJobStream` hielt nur die letzten 5000 Events; `deriveProgress` leitete die Kacheln aus genau diesem Puffer ab. Bei langen Jobs (DEBUG-Logzeilen, Proxy-Zähler) fielen `stage_start`/`scanner_done` heraus, und ein neu geöffneter Stream (Replay ab Event 1) rekonstruierte einen "zurückgesetzten" Zustand.
- Fix: getrennter Puffer `progress` (nur Pipeline-Events: `state`, `audit` außer `proxy_allow`, Ziel-/Login-Logzeilen, plus das letzte Proxy-Event) speist die Kacheln; die Konsole bleibt auf 5000 begrenzt. Events werden in 50-ms-Batches gerendert (Replay großer Jobs).
- Tests: Vitest (`long jobs`), Playwright (Verlassen/Zurückkehren); der Abbruch-Test wartet jetzt auf den ersten Scanner (sonst Abbruch vor `run_start` ohne Run).

## Feature: Zugangsdaten über die Web-UI setzen (Vault) (2026-10-24)
- Anlass: Die `${VAR}`-Werte der Targets mussten bisher in der Umgebung des Server-Prozesses stehen (Neustart nötig, Werte nur per Shell/`EnvironmentFile` pflegbar). Die Festlegung „das UI setzt keine Umgebungsvariablen“ (PLAN-WEBUI §8) bleibt im Kern bestehen: Das UI setzt weiterhin nichts in `os.environ`, es schreibt in einen verschlüsselten Vault, der beim Auflösen als zweite Quelle gelesen wird.
- Speicherung (`src/secaudit/vault.py`): `<workspace>/secrets.enc`, AES-256-GCM (neue Abhängigkeit `cryptography`, lazy importiert), frischer Nonce je Schreibvorgang, atomar (temp + rename, 0600), `flock` gegen parallele Schreiber. Master-Key getrennt in `~/.config/secaudit/master.key` (0600; `SECAUDIT_MASTER_KEY_FILE` überschreibt), wird nur beim ersten Schreiben angelegt. Fehlt er neben einer vorhandenen Datei → Fehler statt neuer Schlüssel (sonst würden die Daten still verwaist); zu offene Rechte → abgelehnt.
- Auflösung: Umgebung vor Vault (`Ctx.env_lookup()`, `load_target(..., lookup=)`). Namen aus `INFRA_ENV` (dieselbe Liste wie die Policy für per UI geschriebene Targets, `ENV_DENY` ist jetzt ein Alias) werden nie aus dem Vault expandiert, auch nicht, wenn jemand sie gespeichert hat. `ANTHROPIC_API_KEY` ist die einzige speicherbare Ausnahme und wird nur von der Triage direkt gelesen (`TriageClient(api_key=)`, `submit/collect`, `run_target(api_key=)`), nie über ein `${…}`.
- API (`/api/v1/secrets`, GET/PUT/DELETE): write-only, kein Wert in irgendeiner Antwort (auch nicht in 422), `SecretStr` im Request-Modell, Audit-Log nur mit Aktion + Name. Schreiben nur von Loopback (`webui.secrets_remote_write: true` öffnet es; per UI nicht änderbar, in `WEBUI_LOCKED`), `--read-only` sperrt es, `webui.env_allowlist` gilt auch hier. Neuer Fehlertyp `Forbidden` → 403 `forbidden`.
- UI: Seite „Zugangsdaten“ (Quelle je Variable, „überschreibt Vault“, Warnung bei kaputtem Vault oder Key im Workspace), Dialog mit Passwortfeld; im Target-Editor „Wert setzen“ neben den ENV-Badges, Badges zeigen die Herkunft (`gesetzt (Vault)` / `(Umgebung)`). `env_status` liefert zusätzlich `source`.
- `secaudit doctor` zählt einen gespeicherten Anthropic-Key und meldet einen kaputten Vault bzw. einen Key im Workspace.
- Tests: 34 Vault-Unit, 25 Service, 28 API (inkl. CSRF/Origin, Read-only, Remote-Client, „kein Wert in keiner Antwort/Datei/Audit-Log“), 10 Vitest, 3 Playwright + axe für die neue Seite. Mutationsprüfung der Sicherheitseigenschaften (11 Mutanten: Remote-Sperre, Read-only, Wert im Audit-Log, Wert in der Antwort, Rechteprüfung, INFRA-Sperre, Key-Neuanlage über vorhandenem Vault, Umgebungs-Vorrang, fester Nonce, AAD) – alle erkannt. Globale Test-Fixture (`tests/conftest.py`) und die Playwright-Server setzen `SECAUDIT_MASTER_KEY_FILE` auf Wegwerf-Pfade, damit kein Test den echten Schlüssel anlegt.
- Grenzen: Schützt Kopien des Workspace und andere OS-Benutzer, nicht Code unter demselben Benutzer (liest Schlüssel und Datei). Ohne Login kann jeder Prozess auf dem Server-Rechner Werte setzen/überschreiben/löschen (nicht lesen) – wie schon bei den Config-Edits.
- Bekannt/unverändert: `test_init_files_and_templates_match_repo` (Vorlage `targets/example-symfony-app.yaml` ist im Working Tree gelöscht), `test_cancel_running_job_marks_run_aborted` und das Playwright-`leaving a running job…` (erwartet „Fertig“/„Läuft“, der Demo-Scan endet schon als „Gate verletzt“) waren vor dieser Änderung rot bzw. sind zeitabhängig.
