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
