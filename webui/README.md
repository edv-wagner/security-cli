# secaudit web UI

React 19 + TypeScript + Tailwind v4 single-page app, served by `secaudit web` (FastAPI). Built output goes to
`../src/secaudit/web/static` and is shipped in the Python package.

```
pnpm install
pnpm dev          # http://localhost:5173, proxies /api to a running `secaudit web` on 127.0.0.1:8765
pnpm typecheck && pnpm lint && pnpm test      # unit/component tests (Vitest + Testing Library + MSW)
pnpm e2e          # Playwright against tests/web/demo_server.py (fake scanners, temp workspace, no network)
pnpm build        # → ../src/secaudit/web/static
```

* Translations: German is the default text in the code — `t("key", "Deutsch")`. Run `python scripts/extract_i18n.py`
  to refresh `src/i18n/de.ts`, then add the English text to `src/i18n/en.ts`. `pnpm test` fails on missing keys.
* All API calls go through `src/lib/api.ts` (CSRF header, uniform errors). Types are hand-written in `src/lib/types.ts`.
* `pnpm exec playwright install chromium` once before `pnpm e2e`.
* To look at the UI with demo data: `python -m tests.web.demo_server /tmp/demo 8799` (set `DEMO_PAUSE=2` for slow scans).
