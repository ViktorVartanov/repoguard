// Типы совпадают с Rust (serde, camelCase) и обёртки над командами бэкенда.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Severity = "critical" | "high" | "medium" | "low";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];

export interface CommitInfo {
  id: string;
  shortId: string;
  author: string;
  time: number;
  summary: string;
}

export interface Finding {
  /** "config" — ошибка настройки (открытая база, ключ во фронтенде), "code" — уязвимость в коде (SQL-инъекция, XSS) */
  kind?: string;
  context?: string;
  reachableFrom?: string[];
  previousPaths?: string[];
  /** То же значение найдено ещё здесь: «файл:строка» */
  otherLocations?: string[];
  gitStatus?: "tracked" | "untracked" | "ignored" | "none";
  ruleId: string;
  title: string;
  description: string;
  advice: string;
  adviceEn: string;
  severity: Severity;
  file: string;
  line: number;
  column: number;
  maskedSecret: string;
  entropy: number;
  fingerprint: string;
  location: "current" | "historyOnly";
  commit?: CommitInfo;
  webLink?: string;
  /** Найдено в строках бинарного файла */
  fromBinary?: boolean;
  /** Ключ известного формата в документации */
  inDocs?: boolean;
}

export interface VulnFinding {
  issueTypes?: IssueCount[];
  confidence?: string;
  scope?: "runtime" | "dev" | "unknown" | "fixture";
  /** Только предупреждения RustSec «informational» (unmaintained и т. п.) */
  informational?: boolean;
  advisories?: Advisory[];
  advice?: string;
  adviceEn?: string;
  package: string;
  version: string;
  ecosystem: string;
  file: string;
  id: string;
  aliases: string[];
  summary: string;
  severity: Severity;
  cvss?: number;
  fixedIn?: string;
  url: string;
  fingerprint: string;
}

export type Advisory = Pick<VulnFinding, "id" | "aliases" | "summary" | "severity" | "cvss" | "fixedIn" | "url" | "fingerprint">;

export interface ScanOptions {
  history: boolean;
  maxCommits: number;
  dependencies: boolean;
  maxFileKb: number;
}

export interface SourceInfo {
  kind: "localFolder" | "remoteRepo";
  displayName: string;
  location: string;
  webUrl?: string;
  branch?: string;
  headCommit?: string;
}

export interface ScanStats {
  filesScanned: number;
  filesSkipped: number;
  commitsScanned: number;
  packagesChecked: number;
  rulesLoaded: number;
  ignoredFindings: number;
  durationMs: number;
  historyTruncated?: boolean;
}

export interface ScanReport {
  schemaVersion?: number;
  localSecrets?: Finding[];
  id: string;
  startedAt: number;
  toolVersion: string;
  source: SourceInfo;
  options: ScanOptions;
  findings: Finding[];
  vulnerabilities: VulnFinding[];
  stats: ScanStats;
  warnings: Note[];
  grade: Grade;
  summary?: Summary;
  /** Все пакеты проекта (для SBOM) */
  components?: { name: string; version: string; ecosystem: string; license?: string }[];
}

export interface IssueCount {
  label: string;
  labelEn: string;
  count: number;
}

export interface SummaryAction {
  severity: Severity;
  text: string;
  textEn: string;
  command: string;
}

export interface Summary {
  verdict: string;
  verdictEn: string;
  actions: SummaryAction[];
}

export type Grade = "A" | "B" | "C" | "D" | "F";

export interface Note {
  kind: "deps" | "historyLimit" | "notGit" | "gitOpen" | "empty" | "rules" | string;
  ru: string;
  en: string;
}

export interface HistoryEntry {
  id: string;
  startedAt: number;
  displayName: string;
  location: string;
  kind: SourceInfo["kind"];
  grade: Grade;
  critical: number;
  high: number;
  medium: number;
  low: number;
  secrets: number;
  vulnerabilities: number;
  durationMs: number;
}

export interface IgnoredEntry {
  fingerprint: string;
  title: string;
  file: string;
  source: string;
  addedAt: number;
}

export type Lang = "ru" | "en";
export type Theme = "dark" | "light" | "system";

export interface Settings {
  language: Lang;
  theme: Theme;
  scan: ScanOptions;
  consentAccepted: boolean;
  checkUpdates?: boolean;
}

export interface AppInfo {
  version: string;
  rulesCount: number;
  iacRulesCount?: number;
  dataDir: string;
}

export interface TargetInfo {
  kind: "folder" | "remote" | "invalid";
  display: string;
  message: string;
}

export type Stage =
  | "preparing"
  | "cloning"
  | "scanningFiles"
  | "scanningHistory"
  | "checkingDependencies"
  | "finishing";

export type ProgressEvent =
  | { type: "stage"; stage: Stage }
  | { type: "clone"; receivedObjects: number; totalObjects: number; receivedBytes: number }
  | { type: "files"; done: number; total: number }
  | { type: "commits"; done: number; total: number }
  | { type: "packages"; total: number }
  | { type: "found"; secrets: number };

export type ExportFormat = "html" | "json" | "sarif" | "sbom";

export type FixKind = "gitIgnore" | "enableRls" | "restrictPolicy" | "upgradeDependency" | "moveSecretToEnv" | "historyGuide";
export interface FileChange {
  path: string;
  expectedHash?: string | null;
  /** Содержимое для предпросмотра: секреты замаскированы на стороне Rust */
  displayBefore?: string | null;
  displayAfter: string;
}
export interface FixPlan {
  id: string;
  kind: FixKind;
  title: string;
  titleEn: string;
  explanation: string;
  explanationEn: string;
  changes: FileChange[];
  commands: string[];
  warnings: string[];
  warningsEn: string[];
}
export interface ApplyResult { changedFiles: string[]; backupPath: string }
export interface CommandResult { output: string; exitCode?: number | null }

/** Ошибка из Rust приходит строкой — приводим к понятному тексту. */
export function errorText(e: unknown): string {
  if (typeof e === "string") return e;
  if (e instanceof Error) return e.message;
  return String(e);
}

export interface SiteIssue {
  id: string;
  severity: Severity;
  title: string;
  titleRu: string;
  evidence: string;
  advice: string;
  adviceEn: string;
}

export interface SiteReport {
  url: string;
  finalUrl: string;
  status: number;
  issues: SiteIssue[];
  passed: string[];
  requests: number;
}

export const api = {
  appInfo: () => invoke<AppInfo>("app_info"),
  checkSite: (url: string) => invoke<SiteReport>("check_site", { url }),
  getSettings: () => invoke<Settings>("get_settings"),
  saveSettings: (settings: Settings) => invoke<void>("save_settings", { settings }),
  tokenStatus: () => invoke<boolean>("token_status"),
  saveToken: (token: string) => invoke<void>("save_token", { token }),
  deleteToken: () => invoke<void>("delete_token"),
  validateTarget: (input: string) => invoke<TargetInfo>("validate_target", { input }),
  startScan: (scanId: string, input: string, options: ScanOptions) => invoke<string>("start_scan", { scanId, input, options }),
  cancelScan: (scanId: string) => invoke<void>("cancel_scan", { scanId }),
  listHistory: () => invoke<HistoryEntry[]>("list_history"),
  getReport: (id: string) => invoke<ScanReport>("get_report", { id }),
  deleteReport: (id: string) => invoke<void>("delete_report", { id }),
  clearHistory: () => invoke<void>("clear_history"),
  exportReport: (id: string, format: ExportFormat, path: string, lang: Lang) =>
    invoke<void>("export_report", { id, format, path, lang }),
  listIgnored: () => invoke<IgnoredEntry[]>("list_ignored"),
  ignoreFinding: (fingerprint: string, title: string, file: string, source: string) =>
    invoke<void>("ignore_finding", { fingerprint, title, file, source }),
  unignoreFinding: (fingerprint: string) => invoke<void>("unignore_finding", { fingerprint }),
  openUrl: (url: string) => invoke<void>("open_url", { url }),
  revealFile: (reportId: string, file: string) => invoke<void>("reveal_file", { reportId, file }),
  openDataDir: () => invoke<void>("open_data_dir"),
  planFix: (reportId: string, fingerprint: string) => invoke<FixPlan>("plan_fix", { reportId, fingerprint }),
  applyFix: (reportId: string, planId: string) => invoke<ApplyResult>("apply_fix", { reportId, planId }),
  runFixCommand: (reportId: string, planId: string) => invoke<CommandResult>("run_fix_command", { reportId, planId }),
};

export function onScanProgress(cb: (p: { scanId: string; event: ProgressEvent }) => void): Promise<UnlistenFn> {
  return listen<{ scanId: string; event: ProgressEvent }>("scan://progress", (e) => cb(e.payload));
}
export function onScanFinished(cb: (p: { scanId: string; reportId: string }) => void): Promise<UnlistenFn> {
  return listen<{ scanId: string; reportId: string }>("scan://finished", (e) => cb(e.payload));
}
export function onScanFailed(
  cb: (p: { scanId: string; message: string; cancelled: boolean }) => void,
): Promise<UnlistenFn> {
  return listen<{ scanId: string; message: string; cancelled: boolean }>("scan://failed", (e) => cb(e.payload));
}
