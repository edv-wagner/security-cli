import { envName, envRef, fromLines, getIn, isPlain, lines, setIn } from "./yamlDoc";

const base = `# my target
id: shop   # keep this comment
web:
  base_url: https://x.example.com
  auth:
    type: form_login
    password: \${SHOP_PASS}
`;

describe("yamlDoc", () => {
  it("reads nested values", () => {
    expect(getIn(base, ["web", "base_url"])).toBe("https://x.example.com");
    expect(getIn(base, ["web", "auth", "nope"])).toBeUndefined();
  });

  it("keeps comments when editing", () => {
    const out = setIn(base, ["web", "base_url"], "https://y.example.com");
    expect(out).toContain("# my target");
    expect(out).toContain("# keep this comment");
    expect(out).toContain("https://y.example.com");
  });

  it("removes a key for empty values and prunes parents that became empty", () => {
    const t = "a:\n  b:\n    c: 1\nz: 2\n";
    expect(setIn(t, ["a", "b", "c"], "")).toBe("z: 2\n");
    expect(setIn(t, ["a", "b", "c"], [])).toBe("z: 2\n");
  });

  it("creates missing parents", () => {
    expect(getIn(setIn("id: x\n", ["tls", "endpoints"], ["a:443"]), ["tls", "endpoints"])).toEqual(["a:443"]);
  });

  it("leaves invalid YAML untouched", () => {
    const bad = "a: [unclosed";
    expect(setIn(bad, ["a"], "x")).toBe(bad);
  });

  it("handles line lists and env references", () => {
    expect(fromLines(" a \n\n b\n")).toEqual(["a", "b"]);
    expect(lines(["a", "b"])).toBe("a\nb");
    expect(lines(undefined)).toBe("");
    expect(envName("${SHOP_PASS}")).toBe("SHOP_PASS");
    expect(envName("plain")).toBe("");
    expect(envRef(" X ")).toBe("${X}");
    expect(envRef("")).toBeUndefined();
    expect(isPlain("hunter2")).toBe(true);
    expect(isPlain("${A}")).toBe(false);
    expect(isPlain("")).toBe(false);
  });
});
