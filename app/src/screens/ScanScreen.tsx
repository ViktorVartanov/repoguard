import { useEffect, useRef, useState } from "react";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { open } from "@tauri-apps/plugin-dialog";
import { AlertCircle, CheckCircle2, FolderOpen, KeyRound, Link2, Lock, ScanSearch, ShieldCheck } from "lucide-react";
import { api, type HistoryEntry, type TargetInfo } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { formatDate } from "../lib/format";
import { GradeBadge, Switch } from "../components/ui";

const DEPTHS = [100, 1000, 5000, 1_000_000];

export function ScanScreen({ prefill }: { prefill?: string }) {
  const { t, lang } = useI18n();
  const { settings, updateSettings, tokenSet, navigate, startScan } = useApp();
  const looksLocal = (s: string) => /^([a-zA-Z]:[\\/]|\\\\|\/)/.test(s);
  const [mode, setMode] = useState<"remote" | "folder">(prefill && looksLocal(prefill) ? "folder" : "remote");
  const [url, setUrl] = useState(prefill && !looksLocal(prefill) ? prefill : "");
  const [folder, setFolder] = useState(prefill && looksLocal(prefill) ? prefill : "");
  const [check, setCheck] = useState<TargetInfo | null>(null);
  const [dragging, setDragging] = useState(false);
  const [recent, setRecent] = useState<HistoryEntry[]>([]);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  const value = mode === "remote" ? url : folder;
  const opts = settings.scan;

  useEffect(() => {
    api.listHistory().then((h) => setRecent(h.slice(0, 5))).catch(() => undefined);
  }, []);

  useEffect(() => {
    if (mode === "remote") inputRef.current?.focus();
  }, [mode]);

  // Проверка ввода «на лету» (с небольшой задержкой)
  useEffect(() => {
    if (!value.trim()) {
      setCheck(null);
      return;
    }
    let alive = true;
    const timer = window.setTimeout(() => {
      api.validateTarget(value).then((r) => alive && setCheck(r)).catch(() => undefined);
    }, 180);
    return () => {
      alive = false;
      window.clearTimeout(timer);
    };
  }, [value]);

  // Перетаскивание папки в окно
  useEffect(() => {
    const unlisten = getCurrentWebview().onDragDropEvent((event) => {
      const p = event.payload;
      if (p.type === "enter" || p.type === "over") setDragging(true);
      else if (p.type === "leave") setDragging(false);
      else if (p.type === "drop") {
        setDragging(false);
        if (p.paths.length > 0) {
          setMode("folder");
          setFolder(p.paths[0]);
        }
      }
    });
    return () => {
      void unlisten.then((un) => un());
    };
  }, []);

  const pickFolder = async () => {
    const selected = await open({ directory: true, multiple: false, title: t("scan.folder.pick") });
    if (typeof selected === "string") setFolder(selected);
  };

  const canStart = Boolean(value.trim()) && check?.kind !== "invalid" && !busy;
  const submit = async () => {
    if (!canStart) return;
    setBusy(true);
    try {
      await startScan(value.trim());
    } finally {
      setBusy(false);
    }
  };

  const depthIndex = Math.max(0, DEPTHS.findIndex((d) => d >= opts.maxCommits));

  return (
    <div className="page">
      <div className="page-narrow">
        <div className="page-header">
          <div className="hero-icon">
            <ScanSearch size={26} />
          </div>
          <div>
            <h1>{t("scan.title")}</h1>
            <p>{t("scan.subtitle")}</p>
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="segmented" role="tablist">
              <button role="tab" aria-selected={mode === "remote"} className={mode === "remote" ? "active" : ""} onClick={() => setMode("remote")}>
                <Link2 size={15} /> {t("scan.tab.remote")}
              </button>
              <button role="tab" aria-selected={mode === "folder"} className={mode === "folder" ? "active" : ""} onClick={() => setMode("folder")}>
                <FolderOpen size={15} /> {t("scan.tab.folder")}
              </button>
            </div>

            <div className="target-box">
              {mode === "remote" ? (
                <>
                  <input
                    ref={inputRef}
                    className={`input${check?.kind === "invalid" ? " invalid" : ""}`}
                    placeholder={t("scan.remote.placeholder")}
                    value={url}
                    spellCheck={false}
                    autoComplete="off"
                    onChange={(e) => setUrl(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && void submit()}
                  />
                  <TargetHint check={check} fallback={t("scan.remote.hint")} />
                </>
              ) : (
                <>
                  <div className="folder-pick">
                    <FolderOpen size={20} className="muted" />
                    <div className={folder ? "path" : "path muted"} style={folder ? undefined : { fontFamily: "inherit" }} title={folder}>
                      {folder || t("scan.folder.none")}
                    </div>
                    <button className="btn" onClick={() => void pickFolder()}>
                      {t("scan.folder.pick")}
                    </button>
                  </div>
                  {folder ? <TargetHint check={check} fallback="" /> : <div className="recognized muted">{t("scan.folder.drop")}</div>}
                </>
              )}
            </div>

            <div className="divider" />
            <div className="section-title">{t("scan.options")}</div>

            <div className="option">
              <Switch checked={opts.history} label={t("scan.opt.history")} onChange={(v) => void updateSettings({ scan: { ...opts, history: v } })} />
              <div className="option-text">
                <div className="option-title">{t("scan.opt.history")}</div>
                <div className="option-desc">{t("scan.opt.history.desc")}</div>
              </div>
              <select
                className="input input-sm"
                style={{ width: 170 }}
                disabled={!opts.history}
                aria-label={t("scan.opt.depth")}
                value={depthIndex}
                onChange={(e) => void updateSettings({ scan: { ...opts, maxCommits: DEPTHS[Number(e.target.value)] } })}
              >
                {DEPTHS.map((d, i) => (
                  <option key={d} value={i}>
                    {d >= 1_000_000 ? t("scan.opt.depth.all") : t("scan.opt.depth.n", { n: d.toLocaleString(lang) })}
                  </option>
                ))}
              </select>
            </div>

            <div className="option">
              <Switch checked={opts.dependencies} label={t("scan.opt.deps")} onChange={(v) => void updateSettings({ scan: { ...opts, dependencies: v } })} />
              <div className="option-text">
                <div className="option-title">{t("scan.opt.deps")}</div>
                <div className="option-desc">{t("scan.opt.deps.desc")}</div>
              </div>
            </div>

            {mode === "remote" && (
              <div className="token-line" style={{ marginTop: 8 }}>
                {tokenSet ? <KeyRound size={16} style={{ color: "var(--ok)" }} /> : <Lock size={16} />}
                <span style={{ flex: 1 }}>{tokenSet ? t("scan.token.on") : t("scan.token.off")}</span>
                {!tokenSet && (
                  <button className="btn btn-sm" onClick={() => navigate({ name: "settings" })}>
                    {t("scan.token.add")}
                  </button>
                )}
              </div>
            )}

            <div className="row" style={{ marginTop: 22 }}>
              <button className="btn btn-primary btn-lg" disabled={!canStart} onClick={() => void submit()}>
                <ShieldCheck size={18} /> {t("scan.start")}
              </button>
              <span className="muted small" style={{ marginLeft: 8 }}>
                {t("scan.privacy")}
              </span>
            </div>
          </div>
        </div>

        {recent.length > 0 && (
          <div className="card">
            <div className="card-body" style={{ paddingBottom: 12 }}>
              <div className="row" style={{ marginBottom: 6 }}>
                <div className="section-title" style={{ margin: 0 }}>
                  {t("scan.recent")}
                </div>
                <span className="spacer" />
                <button className="btn btn-ghost btn-sm" onClick={() => navigate({ name: "history" })}>
                  {t("scan.recent.all")}
                </button>
              </div>
              {recent.map((r) => (
                <div key={r.id} className="recent-item" onClick={() => navigate({ name: "results", reportId: r.id, from: "history" })}>
                  <GradeBadge grade={r.grade} small />
                  <div style={{ minWidth: 0, flex: 1 }}>
                    <div className="recent-name">{r.displayName}</div>
                    <div className="muted small">{formatDate(r.startedAt, lang)}</div>
                  </div>
                  <MiniCounts e={r} />
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {dragging && (
        <div className="drop-overlay">
          <div>
            <FolderOpen size={22} style={{ verticalAlign: "-4px", marginRight: 10 }} />
            {t("scan.tab.folder")}
          </div>
        </div>
      )}
    </div>
  );
}

function TargetHint({ check, fallback }: { check: TargetInfo | null; fallback: string }) {
  const { t } = useI18n();
  if (check?.kind === "invalid") {
    return (
      <div className="recognized bad">
        <AlertCircle size={15} /> {check.message}
      </div>
    );
  }
  if (check?.kind === "remote" || check?.kind === "folder") {
    return (
      <div className="recognized ok">
        <CheckCircle2 size={15} /> {t("scan.recognized")} <b>{check.display}</b>
      </div>
    );
  }
  return <div className="recognized muted">{fallback}</div>;
}

export function MiniCounts({ e }: { e: Pick<HistoryEntry, "critical" | "high" | "medium" | "low"> }) {
  const { t } = useI18n();
  const items = (["critical", "high", "medium", "low"] as const).filter((k) => e[k] > 0);
  if (items.length === 0) return <span className="mini low" style={{ color: "var(--ok)", background: "var(--ok-soft)" }}>✓</span>;
  return (
    <div className="mini-counts">
      {items.map((k) => (
        <span key={k} className={`mini ${k}`} title={t(`sev.${k}`)}>
          {e[k]}
        </span>
      ))}
    </div>
  );
}
