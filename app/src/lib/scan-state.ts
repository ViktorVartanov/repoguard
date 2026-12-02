// Состояние идущего скана: какие этапы пройдены, счётчики, ошибка.
import type { ProgressEvent, Stage } from "./api";

export interface StageProgress {
  done: number;
  total: number;
  /** Для клонирования — скачано байт */
  bytes?: number;
}

export interface ScanState {
  scanId: string | null;
  input: string;
  displayName: string;
  remote: boolean;
  running: boolean;
  cancelling: boolean;
  cancelled: boolean;
  error: string | null;
  startedAt: number;
  stage: Stage;
  /** Этапы, которые реально были (в порядке появления) */
  seen: Stage[];
  progress: Partial<Record<Stage, StageProgress>>;
  found: number;
  packages: number;
}

export function initialScanState(input: string, displayName: string, remote: boolean): ScanState {
  return {
    scanId: null,
    input,
    displayName,
    remote,
    running: true,
    cancelling: false,
    cancelled: false,
    error: null,
    startedAt: Date.now(),
    stage: "preparing",
    seen: ["preparing"],
    progress: {},
    found: 0,
    packages: 0,
  };
}

export function reduceProgress(s: ScanState, e: ProgressEvent): ScanState {
  switch (e.type) {
    case "stage":
      return { ...s, stage: e.stage, seen: s.seen.includes(e.stage) ? s.seen : [...s.seen, e.stage] };
    case "clone":
      return {
        ...s,
        progress: { ...s.progress, cloning: { done: e.receivedObjects, total: e.totalObjects, bytes: e.receivedBytes } },
      };
    case "files":
      return { ...s, progress: { ...s.progress, scanningFiles: { done: e.done, total: e.total } } };
    case "commits":
      return { ...s, progress: { ...s.progress, scanningHistory: { done: e.done, total: e.total } } };
    case "packages":
      return { ...s, packages: e.total };
    case "found":
      return { ...s, found: Math.max(s.found, e.secrets) };
  }
}

/** Ожидаемые этапы — чтобы показать весь план сразу, а не только пройденное. */
export function plannedStages(s: ScanState, history: boolean, deps: boolean): Stage[] {
  const plan: Stage[] = ["preparing"];
  if (s.remote) plan.push("cloning");
  plan.push("scanningFiles");
  if (history) plan.push("scanningHistory");
  if (deps) plan.push("checkingDependencies");
  plan.push("finishing");
  // Если бэкенд пропустил этап (нет git / нет манифестов) — убираем его, когда стало ясно
  const currentIdx = plan.indexOf(s.stage);
  return plan.filter((st, i) => i >= currentIdx || s.seen.includes(st));
}
