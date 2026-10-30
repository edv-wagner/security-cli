import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

type Mode = "light" | "dark" | "system";
const Ctx = createContext<{ mode: Mode; dark: boolean; setMode: (m: Mode) => void }>({ mode: "system", dark: false, setMode: () => {} });

function stored(): Mode {
  try { const v = localStorage.getItem("secaudit.theme"); if (v === "light" || v === "dark" || v === "system") return v; } catch { /* private mode */ }
  return "system";
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<Mode>(stored);
  const [sysDark, setSysDark] = useState(() => window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false);
  useEffect(() => {
    const mq = window.matchMedia?.("(prefers-color-scheme: dark)");
    if (!mq) return;
    const on = (e: MediaQueryListEvent) => setSysDark(e.matches);
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  const dark = mode === "dark" || (mode === "system" && sysDark);
  useEffect(() => { document.documentElement.classList.toggle("dark", dark); }, [dark]);
  const value = useMemo(() => ({
    mode, dark,
    setMode: (m: Mode) => { setModeState(m); try { localStorage.setItem("secaudit.theme", m); } catch { /* ignore */ } },
  }), [mode, dark]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
export const useTheme = () => useContext(Ctx);
