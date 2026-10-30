# secaudit Web-UI: Konzept und Implementierungsplan

> Stand 2026-10-18 · Basis: Analyse von `src/secaudit/` (CLI, Pipeline, Store, Reports, Config, Scope, Triage)
> Entscheidungen des Users: **React-SPA**, **alles editierbar** (inkl. Scope), Betrieb als **`secaudit web` auf dem Host**, UI **Deutsch + Englisch**.
> **Erster Schritt nach der Freigabe:** Dieses Konzept wird als `PLAN-WEBUI.md` im Repo-Root abgelegt (neben `PLAN.md`). Der Fortschritt kommt wie bisher in `PROGRESS.md`. Der User hat die Ausführung ohne Zwischenfreigaben angefordert: W0 bis W6 werden nacheinander umgesetzt, jeder Milestone endet mit grünen Tests (pytest, ruff, mypy, später Frontend-Tests) und einem PROGRESS-Eintrag. Der Node-Build (Node 22 + pnpm) ist ab W4 nötig; fehlt Node, wird er zuerst installiert bzw. der Schritt gemeldet.

---

## 0. Kontext und Ziel

`secaudit` ist ein vollständiges CLI: `init`, `doctor`, `update`, `scan`, `schema`, `targets list|validate|show`, `triage run|collect|accept|override`, `report generate|index`, `runs list|diff|prune`. Bedienung, Live-Fortschritt und Auswertung laufen heute nur im Terminal, über Markdown/HTML-Dateien und die SQLite-DB.

**Ziel:** Ein modernes Web-UI, das **jede Funktion und Option des CLI** im Browser abbildet: Scans starten, live verfolgen und abbrechen; Ergebnisse analysieren, vergleichen und triagieren; Targets, Scope, Suppressions und Config pflegen; Wartung erledigen. Es läuft nur in der internen Infrastruktur und hat **keine Benutzer-Authentifizierung**. Es gibt aber technische Schutzmaßnahmen gegen Drive-by-Angriffe aus dem Browser (§4).

**Leitplanken:**
1. CLI und Web nutzen **dieselbe Service-Schicht**. Das CLI verhält sich danach unverändert, und die bestehenden 170 Tests bleiben grün.
2. Alle bestehenden Sicherheitskontrollen gelten im Web genauso: Gates, Scope, Doppel-Gate für aktive Scans, Masking, 0600/0700-Rechte, Egress-Proxy.
3. Kein Secret gelangt in den Browser. Alle API-Ausgaben laufen durch `masking.mask`.
4. Zur Laufzeit wird kein Node gebraucht. Das gebaute Frontend liegt im Python-Paket.

---

## 1. Analyse-Ergebnisse, die das Design bestimmen

| Befund (Datei) | Konsequenz |
|---|---|
| `run_target()` (`pipeline/orchestrator.py:142`) ist eine reine asyncio-Koroutine ohne eigene Signal-Handler. Abbruch erfolgt per `task.cancel()`; Prozessgruppen und Container (Label `secaudit.run=<run_id>`) werden aufgeräumt. | Jobs laufen in einem Worker-Thread mit eigenem Event-Loop. Abbrechen heißt `loop.call_soon_threadsafe(task.cancel)`. |
| Fortschritt läuft nur über `Output` (`logging.py:48`): `info`/`verbose`/`debug`/`warn`/`error`/`result` plus `audit(event, **data)`. Das Objekt wird bis in Runner, Proxy, Auth und Triage durchgereicht. | `WebOutput(Output)` leitet alle Ereignisse (bereits maskiert) in einen Event-Bus pro Job. Das ist der Hook für den Live-Stream. |
| Es gibt keine Events `stage_start` oder `scanner_start`, nur Text. Live-Tool-Ausgaben erscheinen erst ab `Verbosity.VERBOSE` (`runner/process.py:109`). | Orchestrator um strukturierte Audit-Events erweitern. `WebOutput` läuft immer mit DEBUG; das UI filtert auf der Client-Seite (ersetzt `-q/-v/-vv`). |
| `sweep_stale_secrets(ws)` löscht beim Start eines Laufs die Credential-Dateien **aller** Runs, auch laufender. `start_run` markiert Runs, die länger als 6 h laufen, als `aborted`, obwohl `max_run_minutes` bis 24 h erlaubt. | Das blockiert parallele Jobs und wird in W0 behoben: aktive Runs auslassen, Grenze aus `max_run_minutes` ableiten. |
| Der Abbruchpfad deckt Triage, record und diff nicht ab, `store.close()` fehlt, andere Exceptions lassen den Run auf `running` stehen. | Der gesamte Lauf kommt in ein `try/finally`, damit der Status immer sauber gesetzt wird. |
| `Store` öffnet nur ein nacktes `sqlite3.connect` (kein WAL, kein busy_timeout, `check_same_thread`). Es fehlen: Override löschen, Finding-Historie, Pagination. Pruning steht als Raw-SQL im CLI. | Store erweitern; eine Verbindung pro Thread bzw. Request; `journal_mode=WAL` und `busy_timeout`. |
| `make_reports()` (`report/service.py:33`) ist synchron und ruft intern `asyncio.run(llm_summary())` auf. In einem laufenden Loop scheitert das stillschweigend. WeasyPrint kann den Prozess crashen. | Reports im Worker-Thread außerhalb eines Loops erzeugen. PDF im Web-Modus in einem Subprozess erzeugen. |
| Viel Logik steht inline im CLI: Validierung und Ablauf von `scan`, `triage accept` (YAML-Write per `safe_dump`, Kommentare gehen verloren), `report index`, `runs diff`, `runs prune`, Aggregation in `doctor`, Templates für `init`, `update`. | In W0 in `secaudit/services/` extrahieren. CLI und API rufen dieselben Funktionen auf. |
| Rückfragen gibt es nur im CLI: Bestätigung aktiver Scans durch Eintippen der Target-ID (`scan.py:142`) und die Kostenfrage per `confirm(est)`-Callback (`triage/pipeline.py:144`). | Im UI: Tipp-Bestätigung vor dem Start; die Kostenfrage pausiert den Job im Status `waiting_confirmation`, bis per Modal entschieden ist. |
| Ein geladenes Config-Modell enthält aufgelöste `${ENV}`-Werte und absolute Pfade (`config/loader.py`). | Nie zurückschreiben. Bearbeitet wird **roh** mit `ruamel.yaml` (Round-Trip, Kommentare bleiben), validiert per `model_validate`. |
| Inkonsistenz: `scan`/`targets` suchen per Dateiname, triage/report per `t.id`. | Das UI erzwingt Dateiname = `id` und warnt bei Abweichungen. |
| Kleine CLI-Fehler: `triage run --dry-run --mode batch` sendet trotzdem; `--mode` wird nicht validiert; `--baseline <prefix>` prüft die App nicht; `runs diff` kann `latest` nicht; `init` findet Templates nur im Source-Checkout; `load_outcome` verliert Proxy-, Auth- und Triage-Daten. | Wird in W0 im Service-Layer behoben. Das CLI profitiert mit. |

---

## 2. Architektur

```
Browser (React-SPA)                         secaudit web (ein Prozess, gleicher OS-User wie das CLI)
┌─────────────────────────┐   REST/JSON    ┌────────────────────────────────────────────────────────┐
│ Dashboard · Targets ·   │◀──────────────▶│ FastAPI  /api/v1/*   +  statisches SPA unter /           │
│ Scan-Wizard · Live-Job ·│   SSE (Events) │  Security-Middleware (Host/Origin/CSRF-Header/CIDR/CSP) │
│ Runs · Findings · Diff ·│◀───────────────│  Routers → Services (secaudit/services/*)               │
│ Suppressions · Settings │                │  JobManager ─ Queue ─ Worker-Threads (eigener Loop)     │
└─────────────────────────┘                │     └─ run_target / run_triage / make_reports / prune …│
                                           │     └─ WebOutput → EventBus (Ringpuffer + jsonl)        │
                                           └───────────┬───────────────────────────┬────────────────┘
                                                       │                           │
                                         secaudit.yaml, targets/*.yaml   .secaudit/ (secaudit.db, runs/, jobs/,
                                         *.ignore.yaml (ruamel)          config-history/, web-audit.log.jsonl)
```

### 2.1 Backend
- **Stack:** FastAPI und uvicorn als neues Extra `web` (`pip install -e '.[web]'`). `ruamel.yaml` wird Kern-Dependency, weil auch `triage accept` damit Kommentare erhält. SSE per `StreamingResponse`, ohne zusätzliche Bibliothek.
- **Neuer Befehl** `secaudit web [--host 127.0.0.1] [--port 8765] [--allow-cidr 10.0.0.0/8 …] [--allowed-host secaudit.intern] [--max-jobs 1] [--read-only]`. Defaults kommen aus dem neuen optionalen Config-Abschnitt `webui:`, CLI-Flags haben Vorrang.
- **Service-Layer** `src/secaudit/services/`: `system.py` (doctor, init, update), `targets.py`, `scans.py` (Validierung, Gates, Plan, Ausführung, Aggregation über mehrere Targets), `runs.py` (list, diff, prune, Historie), `reports.py` (generate, index), `triage.py` (run, collect, accept, override, remove override), `config_files.py` (lesen, validieren, Diff, atomar schreiben, Backup, Restore), `suppressions.py`. Die Services geben Dataclasses oder pydantic-DTOs zurück und werfen typisierte Fehler (`ConfigError`, `GateError`, `NotFound`, `Conflict`). Das CLI wird zum dünnen Wrapper, das API bildet die Fehler auf HTTP-Codes ab (422/404/409).

### 2.2 Job-System (`src/secaudit/web/jobs/`)
- **Jobarten:** `scan` (ein Target oder alle), `triage`, `triage_collect`, `report`, `portfolio_index`, `prune`, `update_check`, `update_apply`, `doctor`.
- **Ablauf:** `JobManager` mit FIFO-Queue. `max_jobs` ist standardmäßig 1 und konfigurierbar. Pro Target gibt es eine Sperre, also nie zwei Jobs gleichzeitig auf dasselbe Target. Jeder Job läuft in einem eigenen Thread mit `asyncio.run(...)`, sodass blockierender Sync-Code den Server nicht aufhält.
- **Status:** `queued → running → (waiting_confirmation) → succeeded | failed | cancelled`. Exit-Code-Semantik wie im CLI (0/1/2/130) plus `run_ids`.
- **Persistenz:** neue Tabelle `jobs` in `secaudit.db`, Events zusätzlich in `<ws>/jobs/<job_id>.events.jsonl` (0600, maskiert). Ein Neuladen der Seite oder ein Server-Neustart zeigt den kompletten Verlauf.
- **Events:** `WebOutput` liefert `log` (Level, Text), `audit` (alle bestehenden Events plus neue `stage_start`, `scanner_start`, `phase` für Post-Processing, Triage, Report und Gate), `progress`, `confirmation_required` und `job_state`. `proxy_allow` wird pro Sekunde zu einem Zähler-Event zusammengefasst. SSE mit `Last-Event-ID` spielt verpasste Events nach.
- **Rückfragen:**
  - Aktiver Scan: Das UI verlangt die Eingabe der Target-ID. Der Server prüft sie mit `confirm_active()` **vor** dem Einreihen. `--yes` gibt es im Web nicht.
  - Triage-Kosten über `max_cost_usd`: Der `confirm`-Callback blockiert den Worker an einem `threading.Event`. Das UI zeigt ein Modal mit der Schätzung. Nach Ablauf eines Timeouts (Standard 15 min) gilt die Frage als abgelehnt, und der Scan läuft wie im CLI weiter.
- **Abbruch:** `POST /jobs/{id}/cancel` löst `task.cancel()` aus; danach läuft der vorhandene Cleanup-Pfad. **Not-Aus** bricht alle Jobs ab und ruft `kill_all_secaudit_containers` auf (entspricht Ctrl-C).
- **Neustart:** Beim Start werden Jobs mit Status `running` als `aborted` markiert, ihre Run-Container per `kill_run_containers(run_id)` entfernt und `sweep_stale_secrets` ausgeführt. Bei einem Shutdown über systemd werden die Jobs sauber abgebrochen.

### 2.3 Frontend (`webui/`)
- **Stack:** Vite, React 19, TypeScript (strict), Tailwind CSS v4, shadcn/ui (Radix), TanStack Router, TanStack Query, TanStack Table (virtualisiert), Recharts, react-hook-form + zod, CodeMirror 6 (YAML-Editor mit Schema-Validierung, Code-Snippets), react-i18next (de/en), Dark/Light-Theme.
- **API-Typen** werden aus dem FastAPI-OpenAPI-Schema generiert (`openapi-typescript` + `openapi-fetch`). Ein CI-Check schlägt fehl, wenn sie veraltet sind.
- **Build:** `webui/` baut nach `src/secaudit/web/static/` (gitignored, im Wheel enthalten). `scripts/build-webui.sh` übernimmt das. Fehlen die Assets, startet `secaudit web` mit einer klaren Fehlermeldung. Zum Bauen braucht man einmalig Node 22 LTS + pnpm; beides ist hier noch nicht installiert.

---

## 3. Funktionsumfang: CLI-Parität (Pflicht) und Erweiterungen

### 3.1 Paritätsmatrix (jede Option ist abgedeckt)

| CLI | UI-Ort | API |
|---|---|---|
| global `-q/-v/-vv`, `--no-color` | Log-Level-Filter in der Live-Konsole (Quiet/Normal/Verbose/Debug), Theme | Client-seitig, Events mit Level |
| global `--config`, `$SECAUDIT_CONFIG` | Startparameter von `secaudit web` (gleiche Discovery), in den Settings angezeigt | `GET /system/info` |
| `init [--force]` | Einrichtungsassistent, wenn keine Config existiert; Überschreiben nur mit Bestätigung | `POST /system/init {force}` |
| `doctor` | Seite *System → Tools*: Tool-Tabelle (Modus, Version, Image/Digest, Hinweis), Docker, Anthropic-Credentials (nur gesetzt/nicht gesetzt), PDF-Engine | `GET /system/doctor` |
| `update [--apply]` | *System → Updates*: Prüfen, dann „Aktualisieren“ als Job mit Live-Log | Jobs `update_check` / `update_apply` |
| `schema` | *System → Schema*: Anzeige und Download | `GET /schema/finding` |
| `targets list` | Target-Übersicht mit Status ok/BLOCKED/INVALID und Ablaufwarnung der Autorisierung | `GET /targets` |
| `targets validate [APP]` | Button „Validieren“ (einzeln oder alle) mit Gründen und Hinweisen | `POST /targets/validate {app?, profile}` |
| `targets show APP` | Target-Detail (maskiert) | `GET /targets/{id}` |
| `scan APP` / `--all` | Scan-Wizard: ein Target, mehrere oder alle; bei mehreren eine Zusammenfassung pro Target | `POST /scans` → Job |
| `--profile passive\|active` | Profilwahl; „aktiv“ nur bei `allow_active` und nie gegen Produktion, mit Tipp-Bestätigung | Feld `profile`, `confirm_target_id` |
| `--stages sast,dast` | Checkboxen | `stages` |
| `--triage`, `--triage-mode sync\|batch`, `--triage-dry-run` | Triage-Abschnitt im Wizard, mit Kostenschätzung als Vorschau | `triage: {mode, dry_run}` |
| `--baseline <run>\|latest` | Auswahl eines Runs **dieser** App oder „latest“ | `baseline` |
| `--sarif-out PATH` | „SARIF zusätzlich an Serverpfad kopieren“ (Erweitert); SARIF-Download ist immer vorhanden | `sarif_out` |
| `--dry-run` | Schritt „Plan-Vorschau“ im Wizard: Gates, Tool-Verfügbarkeit, maskierte Kommandos | `POST /scans/plan` |
| `--require-auth` | Checkbox | `require_auth` |
| `--yes` | Im Web bewusst nicht vorhanden; ersetzt durch UI-Bestätigungen | – |
| `triage run RUN [--app] [--dry-run] [--mode] [--yes]` | Run-Detail → „Triage starten“: Modus, Dry-Run mit Payload-Viewer, Kostenmodal | `POST /runs/{id}/triage` → Job, `GET /runs/{id}/triage/payloads` |
| `triage collect RUN` | Run-Detail: Banner „Batch ausstehend“, Button „Ergebnisse abholen“ | `POST /runs/{id}/triage/collect` → Job |
| `triage accept FP --reason --days [--app]` | Finding-Drawer → „Akzeptieren (unterdrücken)“: Grund, Tage 1–365 | `POST /findings/{fp}/accept` |
| `triage override FP --reason [--severity] [--verdict] [--app]` | Finding-Drawer → „Übersteuern“ | `PUT /findings/{fp}/override` (+ neu: `DELETE`) |
| `report generate [RUN] [--app] [--formats]` | Run-Detail → „Reports neu erzeugen“ (Formate md, html, pdf, json, sarif) | `POST /runs/{id}/reports` → Job |
| `report index` | Dashboard (live) und „index.md schreiben“ | `GET /portfolio`, `POST /portfolio/index` |
| `runs list [--app]` | Runs-Liste mit Filtern (App, Status, Zeitraum) und Pagination | `GET /runs` |
| `runs diff OLD NEW` | Vergleichsansicht für zwei Runs derselben App (auch `latest`) | `GET /runs/diff?a=&b=&app=` |
| `runs prune --raw-older-than --keep --dry-run` | *Wartung*: Formular, Dry-Run-Vorschau, Ausführen | `POST /maintenance/prune` → Job |
| Exit-Codes 0/1/2/130 | Job-Badge: OK / Gate verletzt / Fehler (nichts gescannt) / abgebrochen | `job.exit_code` |
| Ctrl-C (Kill-Switch) | „Abbrechen“ pro Job, „Not-Aus“ global | `POST /jobs/{id}/cancel`, `POST /jobs/cancel-all` |

### 3.2 Erweiterungen (wegen „alles editierbar“ und Analyse im Browser)
- **Config-Editor** `secaudit.yaml`:
  - Formular mit Abschnitten Allgemein, Scope, Report, Tools, Triage, Web-UI, plus ein YAML-Tab.
  - Live-Validierung über den Server, Diff-Vorschau vor dem Speichern, Versionshistorie mit Wiederherstellen.
  - **Scope-Tester:** prüft URL, Host:Port oder CIDR per `ScopeGuard.check_url/check_endpoint` gegen den aktuellen oder den bearbeiteten Scope.
- **Target-Editor:** Anlegen (Wizard), Bearbeiten (Formular + YAML), Duplizieren, Löschen (verschiebt in die Historie). Gate-Prüfung und Plan-Vorschau direkt im Editor.
- **Suppression-Manager:** globale (`secaudit.ignore.yaml`) und Target-Dateien; CRUD für alle drei Matcher-Typen; abgelaufene und bald ablaufende Einträge sind markiert. Bearbeitet wird mit ruamel, Kommentare bleiben erhalten.
- **Finding-Explorer:**
  - Facetten: effektive Severity, Kategorie, Tool, Status, Verdict, nur neue, CWE/CVE; Volltextsuche; Gruppierung nach Regel.
  - Detail-Drawer: Beschreibung, Fundort (Code-Snippet mit Highlighting, HTTP, Dependency mit Fix-Versionen, Image, TLS), redigierte Evidenz, Triage (Verdict, Konfidenz, Risiko, Erreichbarkeit, Fix-Schritte, Patch als Diff), Quellen, Referenzen, **Historie über Runs** (first/last seen, neu).
- **Run-Detail:** Kennzahlen, Gate-Ergebnis, Abdeckung inkl. Lücken, Diff neu/behoben/unverändert, Executive Summary, Anhang (Scope, Autorisierung, Proxy-Statistik mit blockierten Hosts, Auth-Ergebnis, Triage-Kosten), **Audit-Log-Viewer** (filterbar nach Event), Artefakte (HTML-Report in einer Sandbox-iframe, Downloads für md, pdf, sarif, findings.json und raw/ mit Warnhinweis).
- **Dashboard:** Kacheln pro App (letzter Run, Severity-Verteilung, neue Findings, Lücken, Trend-Sparkline), laufende und wartende Jobs, ablaufende Autorisierungen und Suppressions.

---

## 4. Sicherheitskonzept (ohne Benutzer-Auth)

Weil es keine Anmeldung gibt, ist das Hauptrisiko, dass eine **fremde Webseite im Browser eines internen Nutzers** Requests an das UI schickt (CSRF oder DNS-Rebinding). Sie könnte so den Scope erweitern oder Scans starten. Gegenmaßnahmen:

| Kontrolle | Umsetzung |
|---|---|
| Bind | Standard `127.0.0.1`; ein Netzwerk-Bind muss explizit mit `--host` gesetzt werden und erzeugt beim Start eine Warnung |
| IP-Allowlist | `--allow-cidr` / `webui.allow_cidrs`; jeder andere Client erhält 403 |
| DNS-Rebinding | Host-Header muss in `webui.allowed_hosts` stehen (TrustedHost) |
| CSRF | Jeder schreibende Request braucht `Content-Type: application/json` **und** den Header `X-Secaudit-CSRF: 1`. Zusätzlich muss `Origin`/`Referer` zum erlaubten Host passen. CORS ist nicht aktiviert, Preflights scheitern also. |
| Browser-Härtung | Strenge CSP (`default-src 'self'`, kein Inline-Script), `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`; HTML-Reports nur in `<iframe sandbox>` mit eigener CSP `sandbox` |
| Secrets | Felder für Passwort, Token und Cookie akzeptieren nur `${VAR}` (Klartext → 422). Das UI zeigt nur „gesetzt (Umgebung/Vault) / fehlt“, nie Werte; es kann Werte in den verschlüsselten Vault schreiben, aber nie lesen (Schreiben nur von Loopback, `webui.secrets_remote_write` öffnet es). Alle Antworten laufen durch `mask()`. |
| Änderungsnachweis | Jede schreibende Aktion landet in `<ws>/web-audit.log.jsonl` (Zeit, Client-IP, optional `X-Forwarded-User`, Datei, Diff). Config-Backups liegen unter `<ws>/config-history/` (0600). Schreiben ist atomar (temp + rename). |
| Scope-Änderung | Eigenes Bestätigungsmodal mit hinzugefügten und entfernten Einträgen; laufende Jobs behalten ihren Config-Snapshot |
| Notbremse | `--read-only` bzw. `webui.read_only: true` schaltet alle schreibenden Endpunkte ab (Scans bleiben möglich) |
| Gates | unverändert serverseitig; das UI blendet nur aus, entscheidet aber nicht |

---

## 5. Projektstruktur (neu und geändert)

```
src/secaudit/
├── services/            # NEU: system, targets, scans, runs, reports, triage, suppressions, config_files, errors
├── web/                 # NEU
│   ├── app.py           # FastAPI-Factory, Lifespan (Recovery, Shutdown), Static-Serving
│   ├── security.py      # Host/Origin/CSRF/CIDR/CSP-Middleware
│   ├── schemas.py       # API-DTOs (pydantic)
│   ├── routers/         # system, config, targets, scans, jobs, runs, findings, triage, suppressions, portfolio, maintenance
│   ├── jobs/            # manager.py, worker.py, events.py (EventBus/SSE), output.py (WebOutput)
│   └── static/          # Build-Ausgabe des SPA (gitignored)
├── cli/commands/web.py  # NEU: `secaudit web`
├── cli/commands/*.py    # GEÄNDERT: dünne Wrapper um services/
├── pipeline/orchestrator.py  # GEÄNDERT: Events, try/finally, Sweep-Fix
├── store/db.py          # GEÄNDERT: WAL, jobs-Tabelle, Historie, Override löschen, Pagination, prune
├── pipeline/rebuild.py  # GEÄNDERT: Manifest (Proxy/Auth/Triage) beim Rebuild wiederherstellen
├── config/models.py     # GEÄNDERT: optionaler Abschnitt `webui`
└── templates/           # NEU: init-Templates als Package-Data (importlib.resources)
webui/                   # NEU: Vite-Projekt (src/api, src/components/ui, src/features/*, src/i18n/{de,en})
tests/unit/services/ · tests/web/   # NEU
examples/systemd/secaudit-web.service  # NEU
scripts/build-webui.sh                  # NEU
```

---

## 6. Milestones und Tasks

Nach jedem Milestone: `pytest -m "not integration"`, `ruff check .`, `mypy src` (strict), ab W4 zusätzlich `pnpm lint && pnpm typecheck && pnpm test`. Danach Eintrag in PROGRESS.md und OK vom User.

### W0 – Core-Härtung und Service-Layer (Voraussetzung, verbessert auch das CLI)
| Task | Inhalt |
|---|---|
| W01 | `services/` extrahieren. Die CLI-Commands rufen nur noch Services auf. Bestehende CLI-Tests bleiben **unverändert grün**, neue Service-Unit-Tests kommen dazu. |
| W02 | Nebenläufigkeit: `sweep_stale_secrets` lässt Runs mit Status `running` aus; die Grenze für veraltete Runs kommt aus `max_run_minutes`; der ganze `run_target` steht in `try/finally` (Status `aborted`/`failed`, `store.close()`); Store mit WAL, `busy_timeout` und einer Verbindung pro Thread |
| W03 | Strukturierte Events `stage_start`, `scanner_start`, `phase` im Orchestrator; `Output` bekommt eine dokumentierte Sink-Schnittstelle |
| W04 | Store: `delete_override`, `list_overrides`, `finding_history(app, fp)`, gefilterte und paginierte Finding- und Run-Queries, `prune()` als Methode, Tabelle `jobs`; `load_outcome` stellt Proxy, Auth und Triage aus dem Manifest wieder her |
| W05 | CLI-Fehler beheben: batch + dry-run, `--mode` validieren, Baseline-App prüfen, `runs diff --app` mit `latest`, `init`-Templates als Package-Data, PDF optional per Subprozess |
| W06 | `config_files`-Service: ruamel-Round-Trip, Validierung (Global, Target mit `allow_missing_env`, Suppressions), Erkennung von Klartext-Secrets, Diff, atomares Schreiben, Backup/Restore, Audit; `triage accept` nutzt ihn (Kommentare bleiben) |

### W1 – Web-Backend: Fundament und lesende API
| Task | Inhalt |
|---|---|
| W11 | Extra `web`, `secaudit web` (Flags, `webui`-Config), App-Factory, Static-Serving mit SPA-Fallback, OpenAPI unter `/api/docs` |
| W12 | Security-Middleware gemäß §4, mit Tests für jede Regel (falscher Host, fehlender Header, fremde Origin, IP außerhalb der Allowlist) |
| W13 | Lesende Endpunkte: system (info, doctor), schema, config (roh + geparst, maskiert), targets (list, show, validate), runs (list, detail, diff), findings (Filter, Detail, Historie), audit-log (paginiert), artifacts (Whitelist, Pfad-Traversal-Schutz), portfolio |
| W14 | Fehler-Mapping (ConfigError → 422 mit Feldpfaden, NotFound → 404, Conflict → 409) und Plan-Vorschau `POST /scans/plan` |

### W2 – Job-System und Live-Events
| Task | Inhalt |
|---|---|
| W21 | `JobManager` (Queue, `max_jobs`, Target-Sperren), Worker-Thread mit eigenem Loop, Persistenz in Tabelle `jobs` und `.events.jsonl` |
| W22 | `WebOutput` + EventBus, SSE-Endpunkt mit `Last-Event-ID`-Replay, Zusammenfassung der Proxy-Events |
| W23 | Scan-Jobs (einzeln, mehrere, alle) mit allen Optionen, Tipp-Bestätigung für aktive Scans, Kosten-Bestätigung per `waiting_confirmation` und Timeout |
| W24 | Jobs für triage, collect, report, portfolio-index, prune, update-check und update-apply |
| W25 | Abbrechen, Not-Aus, Recovery beim Start, sauberer Shutdown; Tests mit Fake-Scannern (bestehendes Muster `scanners=`/`dast=` aus `tests/unit/test_orchestrator.py`) und `FakeSDK` aus `tests/unit/test_triage.py` |

### W3 – Schreibende API
| Task | Inhalt |
|---|---|
| W31 | Config: `PUT /config` (YAML oder Formular-JSON → ruamel-Merge), Validieren ohne Speichern, Historie/Restore, Scope-Tester, JSON-Schema-Endpunkte für Formulare (`GlobalConfig`/`TargetConfig.model_json_schema()`) |
| W32 | Targets: anlegen, ändern, duplizieren, löschen (Dateiname = id), ENV-Status der referenzierten `${VAR}` |
| W33 | Suppressions-CRUD (global und pro Target), accept, override setzen und löschen |
| W34 | `init`, Read-only-Modus, Web-Audit-Log; Tests inkl. Erhalt von Kommentaren und Ablehnung von Klartext-Secrets |

### W4 – Frontend: Fundament und Analyse-Ansichten
| Task | Inhalt |
|---|---|
| W41 | Scaffold (Vite/React/TS/Tailwind/shadcn), Layout (Sidebar: Dashboard, Scans, Runs, Findings, Targets, Suppressions, Einstellungen, System), Dark/Light, i18n de/en, generierter API-Client, Fehler-Toasts, CSRF-Header im Fetch-Wrapper |
| W42 | Dashboard/Portfolio |
| W43 | Runs-Liste, Run-Detail (Kennzahlen, Abdeckung, Diff, Summary, Anhang, Artefakte, Report-iframe, Audit-Log-Viewer) |
| W44 | Finding-Explorer (Tabelle, Facetten, Suche, Gruppierung) und Detail-Drawer inkl. Triage-Darstellung und Historie |
| W45 | Run-Vergleich, Targets-Übersicht und Target-Detail (lesend), System (Doctor, Schema) |

### W5 – Frontend: Interaktion und Verwaltung
| Task | Inhalt |
|---|---|
| W51 | Scan-Wizard (Target(s) → Profil/Stages → Triage/Baseline/Auth/Erweitert → Plan-Vorschau → Start) mit Tipp-Bestätigung für aktive Scans |
| W52 | Live-Job-Ansicht: Stage-Stepper (Preflight → SAST parallel → DAST sequenziell → Post-Processing → Triage → Report → Gate), Scanner-Karten mit Status und Dauer, Live-Konsole mit Level-Filter, Proxy-Live-Statistik, Abbrechen, Kostenmodal; globale Job-Leiste |
| W53 | Triage-Flows (Run, Dry-Run-Payload-Viewer, Batch-Collect), Accept- und Override-Dialoge, Reports neu erzeugen |
| W54 | Config-Editor (Formular + YAML/CodeMirror, Diff vor dem Speichern, Scope-Modal, Scope-Tester, Historie), Target-Editor und Anlage-Wizard, Suppression-Manager |
| W55 | Einrichtungsassistent (init), Updates, Wartung (prune), Read-only-Hinweise; Barrierefreiheit (Tastatur, Kontraste) und responsives Layout |

### W6 – Qualität, Betrieb, Doku
| Task | Inhalt |
|---|---|
| W61 | Frontend-Tests: Vitest + Testing Library + MSW (Komponenten, Formulare) |
| W62 | E2E mit Playwright gegen `secaudit web` im Testmodus (Fake-Scanner, temporärer Workspace): Scan-Lebenszyklus, Abbruch, Kostenmodal, Accept/Override, Config-Edit mit Diff, CSRF-Ablehnung; optional `@integration` gegen das Lab (`lab/up.sh`) mit echten Tools |
| W63 | Paritätstest: Für jeden CLI-Befehl und jede Option existiert ein API-Test (Checkliste aus §3.1) |
| W64 | Betrieb: `examples/systemd/secaudit-web.service` (gleicher User, `EnvironmentFile` für `${VAR}` und `ANTHROPIC_API_KEY`), optional Hinweise zu einem Reverse-Proxy (Caddy/nginx mit `X-Forwarded-User`), README-Abschnitt „Web-UI“ |
| W65 | Sicherheitsprüfung: Selbst-Scan (`secaudit scan secaudit --stages sast`), `/security-review` über den Branch, manuelle Prüfung von CSRF, Rebinding und Pfad-Traversal |

---

## 7. Verifikation (End-to-End)

1. `pip install -e '.[dev,web]'`, `scripts/build-webui.sh`, `secaudit web --host 127.0.0.1`, Browser auf `http://127.0.0.1:8765`.
2. Einrichtungsassistent in einem leeren Verzeichnis, dann Scope über das UI auf `localhost` setzen (Diff-Modal prüfen; Kommentare in `secaudit.yaml` bleiben erhalten).
3. `./lab/up.sh`; im UI ein Lab-Target anlegen; Plan-Vorschau prüfen (entspricht `secaudit scan lab --dry-run -v`).
4. Passiven Scan SAST+DAST starten: Stage-Stepper, Live-Log, Proxy-Statistik; das Ergebnis muss mit einem CLI-Lauf übereinstimmen (gleiche Fingerprints, gleicher Exit-Code).
5. Scan abbrechen: Run steht auf `aborted`, keine Container mit Label `secaudit.run` übrig (`docker ps --filter label=secaudit.run`), keine Credential-Dateien.
6. Zwei Jobs auf verschiedene Targets mit `--max-jobs 2`: Beide laufen fertig, keine gelöschten Secret-Dateien (Regressionstest für den Sweep-Fix).
7. Aktiven Scan ohne `allow_active` versuchen: Gate-Fehler; mit `allow_active`: Tipp-Bestätigung erforderlich.
8. Triage-Dry-Run: Payload-Viewer zeigt keine Secrets. Kosten über dem Budget erzeugen das Modal; Ablehnen lässt den Scan weiterlaufen.
9. Accept und Override im Drawer: `<id>.ignore.yaml` behält Kommentare; Override wirkt sofort nach „Reports neu erzeugen“ und lässt sich wieder entfernen.
10. Sicherheit: `curl` ohne `X-Secaudit-CSRF`, mit fremdem `Host` oder fremder `Origin` → 403; Artefakt-Pfad `../../secret.key` → 404.
11. CLI-Regression: `pytest -m "not integration"`, `pytest -m integration` (Lab), `ruff`, `mypy` und alle CLI-Befehle aus dem README.

---

## 8. Offene Punkte und Annahmen
- Node 22 LTS + pnpm werden für den Frontend-Build installiert (nur auf der Build-Maschine).
- Credentials für Targets (`${VAR}`) und `ANTHROPIC_API_KEY` kommen aus der Prozessumgebung des Web-Servers (systemd `EnvironmentFile`) **oder** aus dem Vault (2026-10-24, löst die frühere Festlegung „das UI setzt keine Umgebungsvariablen“ ab). Das UI setzt weiterhin keine Umgebungsvariablen: Der Vault wird beim Auflösen von `${VAR}` als zweite Quelle gelesen, die Umgebung hat Vorrang. Siehe README „Zugangsdaten im Vault“.
- Der Web-Server läuft als derselbe OS-User wie das CLI (Dateirechte 0600/0700).
- Default `max_jobs = 1`. Mehr Parallelität ist nach W02 möglich, erhöht aber die Last auf gemeinsam genutzter Infrastruktur und konkurriert um den trivy-Cache.

---

## Umsetzungsabweichungen (Stand nach W6)

| Plan | Umsetzung | Grund |
|---|---|---|
| Frontend: react-hook-form + zod, TanStack Table, Recharts | Formulare arbeiten direkt auf dem YAML-Dokument (`yaml`-Lib, Kommentare bleiben), schlichte Tabellen mit serverseitiger Sortierung/Pagination, Sparkline/Balken als SVG/CSS | Server-Validierung ist maßgeblich; weniger Abhängigkeiten, keine Doppel-Validierung |
| API-Typen aus OpenAPI generieren | von Hand in `webui/src/lib/types.ts` | die API liefert überwiegend `dict`-Antworten; generierte Typen wären `unknown` |
| `--sarif-out PATH` | `sarif_export` (Dateiname unter `<workspace>/exports/`) | beliebiger Zielpfad wäre ohne Login ein Datei-Schreib-Primitiv |
| `--yes` | entfällt; Bestätigungen in der Oberfläche (Eintippen der Target-ID, Kosten-Dialog) | keine interaktive Konsole |
| Docker-Container-Betrieb | nur `secaudit web` auf dem Host + systemd-Beispiel | wie entschieden |
| Selbst-Scan (W65) | nicht ausgeführt (semgrep/gitleaks/trivy sind auf dieser Maschine nicht installiert) | stattdessen `/security-review`, axe-Prüfung, CSRF-/Traversal-Tests |
| Pro-Scan-Jobs „aktuelle Config-Snapshot“ | Config wird beim Start des Jobs geladen; spätere Edits wirken nicht auf laufende Jobs | wie geplant |
| Playwright-Tests mit echten Tools (`@integration`) | E2E läuft gegen Fake-Scanner (`tests/web/demo_server.py`); echte Tools bleiben bei den bestehenden `-m integration`-Tests | Tools/Docker lokal nicht vorhanden |

Zusätzlich gefunden und behoben (nicht im Plan): FastAPI führt Setup/Teardown synchroner `yield`-Dependencies in verschiedenen Threads aus (SQLite → `check_same_thread=False` + Parallelitätstest); Abbruch während der Kosten-Rückfrage überschrieb den Endstatus; Prune-Job nutzte die SQLite-Verbindung in einem anderen Thread; `recover()` rief `asyncio.run` im laufenden Loop; Enter auf einer Finding-Zeile schloss den Drawer sofort wieder (keypress landete auf dem Schließen-Button); Zeilen-Komponente wurde bei jedem Render neu gemountet (Fokusverlust); Formular-Labels waren nicht mit ihren Feldern verknüpft; Badge-Kontraste unter WCAG AA.
