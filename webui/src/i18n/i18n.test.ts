import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { de } from "./de";
import { en } from "./en";

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? (f === "i18n" || f === "test" ? [] : walk(p)) : /\.tsx?$/.test(f) && !/\.test\./.test(f) ? [p] : [];
  });
}

describe("translations", () => {
  it("de and en have exactly the same keys", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(de).sort());
  });

  it("every placeholder used in German exists in English", () => {
    const ph = (s: string) => [...s.matchAll(/\{\{(\w+)\}\}/g)].map((m) => m[1]).sort();
    for (const k of Object.keys(de)) expect(ph(en[k] ?? ""), k).toEqual(ph(de[k]));
  });

  it("no translation is empty", () => {
    for (const [k, v] of Object.entries(en)) expect(v.trim().length, k).toBeGreaterThan(0);
  });

  it("every t('key', …) used in the source has a German entry (run scripts/extract_i18n.py)", () => {
    const used = new Set<string>();
    for (const f of walk(join(__dirname, ".."))) {
      for (const m of readFileSync(f, "utf8").matchAll(/\bt\(\s*"([A-Za-z0-9_.]+)"\s*,/g)) used.add(m[1]);
    }
    const missing = [...used].filter((k) => !(k in de));
    expect(missing).toEqual([]);
  });
});
