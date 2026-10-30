import { defineConfig, devices } from "@playwright/test";

// The suite talks to the real FastAPI server with fake scanners (tests/web/demo_server.py): no tools, no network.
const py = "../.venv/bin/python";
export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  reporter: [["list"]],
  use: { baseURL: "http://localhost:8799", trace: "retain-on-failure", locale: "de-DE" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `rm -rf webui/.e2e-rw && SECAUDIT_MASTER_KEY_FILE=webui/.e2e-rw/master.key DEMO_PAUSE=0.7 ${py.replace("../", "")} -m tests.web.demo_server webui/.e2e-rw 8799`,
      cwd: "..", url: "http://localhost:8799/api/v1/health", reuseExistingServer: false, timeout: 60_000,
    },
    {
      command: `rm -rf webui/.e2e-ro && SECAUDIT_MASTER_KEY_FILE=webui/.e2e-ro/master.key DEMO_READONLY=1 ${py.replace("../", "")} -m tests.web.demo_server webui/.e2e-ro 8798`,
      cwd: "..", url: "http://localhost:8798/api/v1/health", reuseExistingServer: false, timeout: 60_000,
    },
  ],
});
