import { useCallback, useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import { EyeOff, Globe, History, Loader2, Settings as SettingsIcon, ShieldCheck, CheckCircle2, AlertCircle, Info } from "lucide-react";
import {
  api,
  errorText,
  onScanFailed,
  onScanFinished,
  onScanProgress,
  type AppInfo,
  type IgnoredEntry,
  type Settings,
} from "./lib/api";
import { AppContext, type AppCtx, type Toast, type View } from "./lib/app-context";
import { I18nContext, makeT } from "./lib/i18n";
import { initialScanState, reduceProgress, type ScanState } from "./lib/scan-state";
import { Logo } from "./components/ui";
import { ConsentDialog } from "./components/ConsentDialog";
import { ScanScreen } from "./screens/ScanScreen";
import { ProgressScreen } from "./screens/ProgressScreen";
import { ResultsScreen } from "./screens/ResultsScreen";
import { HistoryScreen } from "./screens/HistoryScreen";
import { IgnoredScreen } from "./screens/IgnoredScreen";
import { SettingsScreen } from "./screens/SettingsScreen";
import { SiteScreen } from "./screens/SiteScreen";
import { useUpdater } from "./lib/update";

function useSystemDark(): boolean {
  const [dark, setDark] = useState(() => window.matchMedia("(prefers-color-scheme: dark)").matches);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const h = (e: MediaQueryListEvent) => setDark(e.matches);
    mq.addEventListener("change", h);
    return () => mq.removeEventListener("change", h);
  }, []);
  return dark;
}

export default function App() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [tokenSet, setTokenSet] = useState(false);
  const [ignored, setIgnored] = useState<IgnoredEntry[]>([]);
  const [view, setView] = useState<View>({ name: "scan" });
  const [scan, setScan] = useState<ScanState | null>(null);
  const [toasts, setToasts] = useState<Toast[]>([]);
  const [consentFor, setConsentFor] = useState<string | null>(null);
  const [fatal, setFatal] = useState<string | null>(null);
  const scanIdRef = useRef<string | null>(null);
  const systemDark = useSystemDark();
  const updater = useUpdater();
  const updateChecked = useRef(false);

  const lang = settings?.language ?? "ru";
  const t = useMemo(() => makeT(lang), [lang]);

  const toast = useCallback((text: string, kind: Toast["kind"] = "ok") => {
    const id = Date.now() + Math.random();
    setToasts((list) => [...list.slice(-2), { id, kind, text }]);
    window.setTimeout(() => setToasts((list) => list.filter((x) => x.id !== id)), kind === "error" ? 6000 : 3000);
  }, []);

  const refreshToken = useCallback(async () => {
    setTokenSet(await api.tokenStatus().catch(() => false));
  }, []);
  const refreshIgnored = useCallback(async () => {
    setIgnored(await api.listIgnored().catch(() => []));
  }, []);

  // Загрузка при старте
  useEffect(() => {
    api.getSettings()
      .then(setSettings)
      .catch((e) => setFatal(errorText(e)));
    api.appInfo().then(setInfo).catch(() => undefined);
    void refreshToken();
    void refreshIgnored();
  }, [refreshToken, refreshIgnored]);

  // Проверка обновлений при запуске (можно выключить в настройках)
  useEffect(() => {
    if (!settings || updateChecked.current) return;
    updateChecked.current = true;
    if (settings.checkUpdates !== false) void updater.checkNow(true);
  }, [settings, updater]);

  // Тема
  useEffect(() => {
    const theme = settings?.theme ?? "dark";
    const effective = theme === "system" ? (systemDark ? "dark" : "light") : theme;
    document.documentElement.dataset.theme = effective;
    document.documentElement.lang = lang;
  }, [settings?.theme, systemDark, lang]);

  // События скана
  useEffect(() => {
    const subs = [
      onScanProgress(({ scanId, event }) => {
        if (scanId !== scanIdRef.current) return;
        setScan((s) => (s ? reduceProgress(s, event) : s));
      }),
      onScanFinished(({ scanId, reportId }) => {
        if (scanId !== scanIdRef.current) return;
        scanIdRef.current = null;
        setScan(null);
        setView({ name: "results", reportId, from: "scan" });
      }),
      onScanFailed(({ scanId, message, cancelled }) => {
        if (scanId !== scanIdRef.current) return;
        scanIdRef.current = null;
        setScan((s) => (s ? { ...s, error: message, cancelled, running: false } : s));
      }),
    ];
    return () => {
      subs.forEach((p) => p.then((un) => un()));
    };
  }, []);

  const updateSettings = useCallback(
    async (patch: Partial<Settings>) => {
      if (!settings) return;
      const next = { ...settings, ...patch };
      setSettings(next);
      try {
        await api.saveSettings(next);
      } catch (e) {
        toast(errorText(e), "error");
      }
    },
    [settings, toast],
  );

  const launch = useCallback(
    async (input: string) => {
      if (!settings) return;
      const target = await api.validateTarget(input);
      if (target.kind === "invalid") {
        toast(target.message, "error");
        return;
      }
      const id = `scan-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      scanIdRef.current = id;
      setScan({ ...initialScanState(input, target.display, target.kind === "remote"), scanId: id });
      setView({ name: "progress" });
      try {
        await api.startScan(id, input, settings.scan);
      } catch (e) {
        scanIdRef.current = null;
        setScan((s) => (s ? { ...s, error: errorText(e), running: false } : s));
      }
    },
    [settings, toast],
  );

  const startScan = useCallback(
    async (input: string) => {
      if (scanIdRef.current) {
        setView({ name: "progress" });
        return;
      }
      if (!settings?.consentAccepted) {
        setConsentFor(input);
        return;
      }
      await launch(input);
    },
    [settings?.consentAccepted, launch],
  );

  const navigate = useCallback((v: View) => setView(v), []);
  const ignoredSet = useMemo(() => new Set(ignored.map((i) => i.fingerprint)), [ignored]);

  if (fatal) {
    return <div className="loading-screen">{fatal}</div>;
  }
  if (!settings) {
    return (
      <div className="loading-screen">
        <Loader2 className="spin" />
      </div>
    );
  }

  const ctx: AppCtx = {
    settings,
    updateSettings,
    info,
    tokenSet,
    refreshToken,
    ignored,
    ignoredSet,
    refreshIgnored,
    navigate,
    toast,
    startScan,
    update: updater.state,
    checkUpdate: updater.checkNow,
    installUpdate: updater.install,
  };

  const scanning = Boolean(scan?.running);
  const nav: { key: View["name"]; label: string; icon: ReactElement; count?: number }[] = [
    { key: "scan", label: t("nav.scan"), icon: <ShieldCheck size={18} /> },
    { key: "site", label: t("nav.site"), icon: <Globe size={18} /> },
    { key: "history", label: t("nav.history"), icon: <History size={18} /> },
    { key: "ignored", label: t("nav.ignored"), icon: <EyeOff size={18} />, count: ignored.length || undefined },
    { key: "settings", label: t("nav.settings"), icon: <SettingsIcon size={18} /> },
  ];
  const activeNav =
    view.name === "progress" ? "scan" : view.name === "results" ? (view.from === "scan" ? "scan" : "history") : view.name;

  return (
    <I18nContext.Provider value={{ t, lang }}>
      <AppContext.Provider value={ctx}>
        <div className="app">
          <aside className="sidebar">
            <div className="brand">
              <Logo />
              <div>
                <div className="brand-name">RepoGuard</div>
                <div className="brand-sub">{t("nav.tagline")}</div>
              </div>
            </div>
            {nav.map((item) => (
              <button
                key={item.key}
                className={`nav-item${activeNav === item.key ? " active" : ""}`}
                onClick={() => setView(item.key === "scan" && scanning ? { name: "progress" } : ({ name: item.key } as View))}
              >
                {item.key === "scan" && scanning ? <Loader2 size={18} className="spin" /> : item.icon}
                {item.label}
                {item.count !== undefined && <span className="count">{item.count}</span>}
              </button>
            ))}
            <div className="sidebar-footer">
              RepoGuard {info?.version ?? "…"}
              <br />
              <a onClick={() => void api.openUrl("https://strityx.com")}>{t("status.developer")}</a>
            </div>
          </aside>

          <main className="main">
            {view.name === "scan" && <ScanScreen prefill={view.prefill} />}
            {view.name === "progress" && scan && (
              <ProgressScreen
                scan={scan}
                onCancel={() => {
                  if (scan.scanId) {
                    setScan({ ...scan, cancelling: true });
                    void api.cancelScan(scan.scanId);
                  }
                }}
                onRetry={() => {
                  const input = scan.input;
                  setScan(null);
                  void launch(input);
                }}
                onBack={() => {
                  const input = scan.input;
                  setScan(null);
                  setView({ name: "scan", prefill: input });
                }}
              />
            )}
            {view.name === "progress" && !scan && <ScanScreen />}
            {view.name === "results" && <ResultsScreen key={view.reportId} reportId={view.reportId} />}
            {view.name === "history" && <HistoryScreen />}
            {view.name === "site" && <SiteScreen />}
            {view.name === "ignored" && <IgnoredScreen />}
            {view.name === "settings" && <SettingsScreen />}
          </main>

          <footer className="statusbar">
            <span className="live">
              {scanning ? <Loader2 size={12} className="spin" /> : null}
              {scanning ? t("status.scanning") : t("status.ready")}
            </span>
            {info && (
              <span>
                {info.iacRulesCount
                  ? t("status.rules", { n: info.rulesCount.toLocaleString(lang), m: info.iacRulesCount.toLocaleString(lang) })
                  : t("status.rulesShort", { n: info.rulesCount.toLocaleString(lang) })}
              </span>
            )}
            <span>{t("status.local")}</span>
            {updater.state.status === "available" && (
              <button className="status-update" onClick={() => void updater.install()}>
                {t("update.available", { v: updater.state.version ?? "" })}
              </button>
            )}
            {updater.state.status === "downloading" && (
              <span className="live">
                <Loader2 size={12} className="spin" />
                {t("update.downloading", { p: updater.state.progress != null ? `${updater.state.progress}%` : "" })}
              </span>
            )}
            <span className="end">RepoGuard {info?.version ?? ""}  STRITYX</span>
          </footer>
        </div>

        {consentFor !== null && (
          <ConsentDialog
            onAccept={async () => {
              const input = consentFor;
              setConsentFor(null);
              const next = { ...settings, consentAccepted: true };
              setSettings(next);
              await api.saveSettings(next).catch(() => undefined);
              await launch(input);
            }}
            onClose={() => setConsentFor(null)}
          />
        )}

        <div className="toasts" role="status" aria-live="polite">
          {toasts.map((x) => (
            <div key={x.id} className={`toast ${x.kind}`}>
              {x.kind === "ok" ? <CheckCircle2 size={17} /> : x.kind === "error" ? <AlertCircle size={17} /> : <Info size={17} />}
              {x.text}
            </div>
          ))}
        </div>
      </AppContext.Provider>
    </I18nContext.Provider>
  );
}
