// Обновления: программа спрашивает strityx.com/repoguard/latest.json, есть ли версия новее.
// Установщик подписан ключом STRITYX; без верной подписи Tauri его не запустит.
import { useCallback, useRef, useState } from "react";
import { check, type Update } from "@tauri-apps/plugin-updater";
import { relaunch } from "@tauri-apps/plugin-process";

export type UpdateStatus = "idle" | "checking" | "none" | "available" | "downloading" | "error";

export interface UpdateState {
  status: UpdateStatus;
  version?: string;
  progress?: number;
  error?: string;
}

export function useUpdater() {
  const [state, setState] = useState<UpdateState>({ status: "idle" });
  const found = useRef<Update | null>(null);

  /** quiet: при запуске программы ошибки сети не показываем */
  const checkNow = useCallback(async (quiet = false) => {
    setState({ status: "checking" });
    try {
      const u = await check({ timeout: 15000 });
      found.current = u;
      setState(u ? { status: "available", version: u.version } : { status: "none" });
    } catch (e) {
      setState(quiet ? { status: "idle" } : { status: "error", error: String(e) });
    }
  }, []);

  const install = useCallback(async () => {
    const u = found.current;
    if (!u) return;
    let total = 0;
    let done = 0;
    setState({ status: "downloading", version: u.version, progress: 0 });
    try {
      await u.downloadAndInstall((ev) => {
        if (ev.event === "Started") total = ev.data.contentLength ?? 0;
        if (ev.event === "Progress") {
          done += ev.data.chunkLength;
          setState({ status: "downloading", version: u.version, progress: total ? Math.min(99, Math.round((done / total) * 100)) : undefined });
        }
      });
      // На Windows установщик сам закрывает программу; на других системах перезапускаем
      await relaunch();
    } catch (e) {
      setState({ status: "error", version: u.version, error: String(e) });
    }
  }, []);

  return { state, checkNow, install };
}
