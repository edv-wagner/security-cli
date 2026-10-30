import { parseDocument, type Document } from "yaml";

/** Edit YAML text while keeping comments and layout (the `yaml` Document API round-trips them). */
export function tryParse(text: string): { doc: Document; error: string | null } {
  const doc = parseDocument(text);
  return { doc, error: doc.errors.length ? doc.errors[0].message : null };
}

export type Path = (string | number)[];

export function getIn(text: string, path: Path): unknown {
  const { doc, error } = tryParse(text);
  if (error) return undefined;
  const v = doc.getIn(path, true) as any;
  return v && typeof v === "object" && "toJSON" in v ? v.toJSON() : v;
}

/** Sets a value; undefined / "" / empty array removes the key (and prunes parents that become empty). */
export function setIn(text: string, path: Path, value: unknown): string {
  const { doc, error } = tryParse(text);
  if (error) return text;
  const empty = value === undefined || value === "" || value === null || (Array.isArray(value) && value.length === 0);
  if (empty) {
    doc.deleteIn(path);
    for (let i = path.length - 1; i > 0; i--) {
      const parent = doc.getIn(path.slice(0, i), true) as any;
      if (parent && typeof parent === "object" && "items" in parent && parent.items.length === 0) doc.deleteIn(path.slice(0, i));
      else break;
    }
  } else {
    doc.setIn(path, value);
  }
  return doc.toString({ lineWidth: 0 });
}

export const lines = (v: unknown): string => (Array.isArray(v) ? v.join("\n") : "");
export const fromLines = (s: string): string[] => s.split("\n").map((x) => x.trim()).filter(Boolean);

const ENV = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;
export const envName = (v: unknown): string => (typeof v === "string" && ENV.exec(v) ? ENV.exec(v)![1] : "");
export const isPlain = (v: unknown): boolean => typeof v === "string" && v !== "" && !ENV.test(v);
export const envRef = (name: string): string | undefined => (name.trim() ? `\${${name.trim()}}` : undefined);

export const NEW_TARGET = `# Neues Target – Zugangsdaten nur als \${ENV_VAR}-Referenz
id: my-app
name: Meine Anwendung
environment: staging        # local | staging | production
exposure: internal          # internet | internal | local
authorization:
  statement: Eigene Anwendung
  valid_until: ${new Date(Date.now() + 180 * 86400000).toISOString().slice(0, 10)}
repo:
  path: ~/code/my-app
`;
