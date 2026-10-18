LABELS: dict[str, dict[str, str]] = {
    "de": {
        "title": "Security-Report", "run": "Run", "profile_env": "Profil / Umgebung", "code_state": "Code-Stand",
        "tools": "Tools", "summary": "Zusammenfassung", "open_findings": "offene Findings", "critical": "kritisch",
        "high": "hoch", "medium": "mittel", "low": "niedrig", "info": "info", "since_last": "Seit dem letzten Lauf",
        "new": "neu", "fixed": "behoben", "unchanged": "unverändert", "first_run": "Erster Lauf für diese App – kein Vergleich möglich.",
        "no_findings": "Keine offenen Findings.", "suppressed_n": "unterdrückte Findings (siehe unten)",
        "category": "Kategorie", "coverage": "Abdeckung", "gaps": "Lücken", "gaps_note": "lieferte(n) keine Ergebnisse. "
        "Fehlende Funde bedeuten hier **nicht**, dass nichts vorhanden ist.", "scanner": "Scanner", "status": "Status",
        "details": "Details", "duration": "Dauer", "findings": "Findings", "location": "Fundort", "source": "Quelle",
        "evidence": "Evidenz (redigiert)", "fix": "Fix", "references": "Referenzen", "occurrences": "Vorkommen",
        "likely_fp": "Wahrscheinliche False Positives (LLM)", "likely_fp_note": "Nicht ausgeblendet, sondern zur "
        "Prüfung getrennt aufgeführt. Übernehmen mit `secaudit triage accept <fingerprint> --reason …`.",
        "suppressed": "Unterdrückte Findings", "reason": "Grund", "expires": "Läuft ab", "title_col": "Titel",
        "fixed_since": "Seit dem letzten Lauf behoben", "appendix": "Anhang: Scope, Autorisierung, Methodik",
        "allowed_scope": "Erlaubter Scope", "authorization": "Autorisierung", "valid_until": "gültig bis",
        "limits": "Grenzen: Automatisierte Scanner finden nicht alle Schwachstellen; dieser Report ersetzt keinen manuellen Test. "
        "semgrep überspringt standardmäßig Verzeichnisse namens `tests/`.", "proxy": "Egress-Proxy",
        "proxy_stats": "{a} Verbindungen erlaubt, {b} außerhalb des Scopes blockiert", "auth": "DAST-Login",
        "triage_section": "LLM-Triage", "triage_line": "{n} Findings bewertet ({c} aus dem Cache, {f} ohne Ergebnis), "
        "Modell {m}, Kosten ≈ ${cost}", "triage_note": "Die Triage ist eine Empfehlung; Entscheidungen bleiben beim Menschen.",
        "exec": "Executive Summary", "top_risks": "Top-Risiken", "verdict": "LLM-Urteil", "confidence": "Konfidenz",
        "adj_sev": "Severity nach Triage", "risk": "Risiko", "root_cause": "Ursache", "override": "Manuelle Entscheidung",
        "new_badge": "neu", "reachability": "Erreichbarkeit", "matrix": "Übersicht", "none": "–",
        "verdicts": "true_positive=Treffer;likely_true_positive=wahrscheinlicher Treffer;needs_review=prüfen;"
        "likely_false_positive=wahrscheinlich False Positive;false_positive=False Positive",
        "portfolio": "Portfolio-Übersicht", "app": "App", "last_run": "Letzter Lauf", "gate": "Gate",
        "tpl_summary": "{app}: {n} offene Findings ({crit} kritisch, {high} hoch, {med} mittel).",
        "tpl_gaps": "Achtung: {g} lieferte(n) keine Ergebnisse – die Aussage gilt nur für die tatsächlich gelaufenen Scanner.",
        "tpl_order": "Empfohlene Reihenfolge: {steps}.", "tpl_secrets": "Secrets rotieren und entfernen ({n})",
        "tpl_crit": "kritische/hohe Findings beheben ({n})", "tpl_deps": "Abhängigkeiten aktualisieren ({n})",
        "tpl_rest": "übrige Findings nach Severity abarbeiten ({n})", "tpl_clean": "Keine Sofortmaßnahmen nötig.",
    },
    "en": {
        "title": "Security report", "run": "Run", "profile_env": "Profile / environment", "code_state": "Code state",
        "tools": "Tools", "summary": "Summary", "open_findings": "open findings", "critical": "critical",
        "high": "high", "medium": "medium", "low": "low", "info": "info", "since_last": "Since the last run",
        "new": "new", "fixed": "fixed", "unchanged": "unchanged", "first_run": "First run for this app – no comparison available.",
        "no_findings": "No open findings.", "suppressed_n": "suppressed findings (see below)",
        "category": "Category", "coverage": "Coverage", "gaps": "Gaps", "gaps_note": "produced no results. "
        "Missing findings here do **not** mean nothing is there.", "scanner": "Scanner", "status": "Status",
        "details": "Details", "duration": "Duration", "findings": "Findings", "location": "Location", "source": "Source",
        "evidence": "Evidence (redacted)", "fix": "Fix", "references": "References", "occurrences": "occurrences",
        "likely_fp": "Likely false positives (LLM)", "likely_fp_note": "Not hidden, listed separately for review. "
        "Accept with `secaudit triage accept <fingerprint> --reason …`.",
        "suppressed": "Suppressed findings", "reason": "Reason", "expires": "Expires", "title_col": "Title",
        "fixed_since": "Fixed since the last run", "appendix": "Appendix: scope, authorization, methodology",
        "allowed_scope": "Allowed scope", "authorization": "Authorization", "valid_until": "valid until",
        "limits": "Limits: automated scanners do not find every vulnerability; this report does not replace manual testing. "
        "semgrep skips directories named `tests/` by default.", "proxy": "Egress proxy",
        "proxy_stats": "{a} connections allowed, {b} blocked as out of scope", "auth": "DAST login",
        "triage_section": "LLM triage", "triage_line": "{n} findings assessed ({c} from cache, {f} without result), "
        "model {m}, cost ≈ ${cost}", "triage_note": "Triage is a recommendation; decisions stay with humans.",
        "exec": "Executive summary", "top_risks": "Top risks", "verdict": "LLM verdict", "confidence": "Confidence",
        "adj_sev": "Severity after triage", "risk": "Risk", "root_cause": "Root cause", "override": "Manual decision",
        "new_badge": "new", "reachability": "Reachability", "matrix": "Overview", "none": "–",
        "verdicts": "true_positive=true positive;likely_true_positive=likely true positive;needs_review=needs review;"
        "likely_false_positive=likely false positive;false_positive=false positive",
        "portfolio": "Portfolio overview", "app": "App", "last_run": "Latest run", "gate": "Gate",
        "tpl_summary": "{app}: {n} open findings ({crit} critical, {high} high, {med} medium).",
        "tpl_gaps": "Note: {g} produced no results – conclusions only cover the scanners that actually ran.",
        "tpl_order": "Recommended order: {steps}.", "tpl_secrets": "rotate and remove secrets ({n})",
        "tpl_crit": "fix critical/high findings ({n})", "tpl_deps": "update dependencies ({n})",
        "tpl_rest": "work through the remaining findings by severity ({n})", "tpl_clean": "No immediate action required.",
    },
}


def verdict_labels(lang: str) -> dict[str, str]:
    return dict(p.split("=", 1) for p in LABELS[lang]["verdicts"].split(";"))
