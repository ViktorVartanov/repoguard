import { createContext, useContext } from "react";
import type { IgnoredEntry, Settings, AppInfo } from "./api";
import type { UpdateState } from "./update";

export type View =
  | { name: "scan"; prefill?: string }
  | { name: "progress" }
  | { name: "results"; reportId: string; from?: "scan" | "history" }
  | { name: "history" }
  | { name: "site" }
  | { name: "ignored" }
  | { name: "settings" };

export interface Toast {
  id: number;
  kind: "ok" | "error" | "info";
  text: string;
}

export interface AppCtx {
  settings: Settings;
  updateSettings: (patch: Partial<Settings>) => Promise<void>;
  info: AppInfo | null;
  tokenSet: boolean;
  refreshToken: () => Promise<void>;
  ignored: IgnoredEntry[];
  ignoredSet: Set<string>;
  refreshIgnored: () => Promise<void>;
  navigate: (v: View) => void;
  toast: (text: string, kind?: Toast["kind"]) => void;
  startScan: (input: string) => Promise<void>;
  update: UpdateState;
  checkUpdate: (quiet?: boolean) => Promise<void>;
  installUpdate: () => Promise<void>;
}

export const AppContext = createContext<AppCtx | null>(null);

export function useApp(): AppCtx {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error("AppContext не инициализирован");
  return ctx;
}
