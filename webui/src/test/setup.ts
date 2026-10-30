import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterAll, afterEach, beforeAll } from "vitest";
import i18n from "@/i18n";
import { server } from "./server";

// Node's fetch needs absolute URLs; the app uses relative /api/v1 paths
const realFetch = globalThis.fetch;
globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) =>
  realFetch(typeof input === "string" && input.startsWith("/") ? `http://localhost${input}` : input, init)) as typeof fetch;

beforeAll(async () => { await i18n.changeLanguage("de"); server.listen({ onUnhandledFrame: "error" }); });
afterEach(() => { cleanup(); server.resetHandlers(); });
afterAll(() => server.close());
