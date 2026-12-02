import { useEffect, useState } from "react";
import { AlertTriangle, Ban, Check, Loader2, RotateCcw, ArrowLeft } from "lucide-react";
import type { Stage } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { formatElapsed } from "../lib/format";
import { plannedStages, type ScanState } from "../lib/scan-state";

export function ProgressScreen({
  scan,
  onCancel,
  onRetry,
  onBack,
}: {
  scan: ScanState;
  onCancel: () => void;
  onRetry: () => void;
  onBack: () => void;
}) {
  const { t, lang } = useI18n();
  const { settings } = useApp();
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    if (!scan.running) return;
    const id = window.setInterval(() => setNow(Date.now()), 500);
    return () => window.clearInterval(id);
  }, [scan.running]);

  if (scan.error !== null) {
    return (
      <div className="page">
        <div className="progress-wrap">
          <div className="card">
            <div className="card-body">
              <div className="row" style={{ alignItems: "flex-start", gap: 14 }}>
                <div className="hero-icon" style={scan.cancelled ? undefined : { background: "var(--critical-soft)", color: "var(--critical)" }}>
                  {scan.cancelled ? <Ban size={24} /> : <AlertTriangle size={24} />}
                </div>
                <div style={{ flex: 1, minWidth: 0 }}>
                  <h2 style={{ fontSize: 20 }}>{scan.cancelled ? t("fail.cancelled") : t("fail.title")}</h2>
                  <div className="muted" style={{ marginTop: 4 }}>{scan.displayName}</div>
                  {!scan.cancelled && (
                    <div className="alert error selectable" style={{ marginTop: 16 }}>
                      {scan.error}
                    </div>
                  )}
                </div>
              </div>
              <div className="row" style={{ marginTop: 20 }}>
                <button className="btn btn-primary" onClick={onRetry}>
                  <RotateCcw size={16} /> {t("fail.retry")}
                </button>
                <button className="btn" onClick={onBack}>
                  <ArrowLeft size={16} /> {t("fail.back")}
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    );
  }

  const stages = plannedStages(scan, settings.scan.history, settings.scan.dependencies);
  const currentIdx = stages.indexOf(scan.stage);

  const detail = (stage: Stage): { text: string; ratio: number | null } | null => {
    const p = scan.progress[stage];
    switch (stage) {
      case "cloning":
        if (!p || p.total === 0) return null;
        return {
          text: t("progress.objects", {
            done: p.done.toLocaleString(lang),
            total: p.total.toLocaleString(lang),
            mb: ((p.bytes ?? 0) / 1_048_576).toFixed(1),
          }),
          ratio: p.done / p.total,
        };
      case "scanningFiles":
        if (!p) return null;
        return { text: t("progress.files", { done: p.done.toLocaleString(lang), total: p.total.toLocaleString(lang) }), ratio: p.total ? p.done / p.total : null };
      case "scanningHistory":
        if (!p) return null;
        return { text: t("progress.commits", { done: p.done.toLocaleString(lang), total: p.total.toLocaleString(lang) }), ratio: p.total ? p.done / p.total : null };
      case "checkingDependencies":
        return scan.packages ? { text: t("progress.packages", { total: scan.packages.toLocaleString(lang) }), ratio: null } : null;
      default:
        return null;
    }
  };

  return (
    <div className="page">
      <div className="progress-wrap">
        <div className="card">
          <div className="card-body">
            <h2 style={{ fontSize: 20, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
              {t("progress.title", { name: scan.displayName })}
            </h2>

            <ol className="stepper">
              {stages.map((stage, i) => {
                const state = i < currentIdx ? "done" : i === currentIdx ? "active" : "pending";
                const d = state === "active" ? detail(stage) : null;
                return (
                  <li key={stage} className={`step ${state}`}>
                    <div className="step-icon">
                      {state === "done" ? <Check size={15} strokeWidth={3} /> : state === "active" ? <Loader2 size={15} className="spin" /> : <span style={{ fontSize: 12 }}>{i + 1}</span>}
                    </div>
                    <div className="step-body">
                      <div className="step-title">{t(`stage.${stage}`)}</div>
                      {state === "active" && (
                        <>
                          {d && <div className="step-detail">{d.text}</div>}
                          <div className={`bar${d?.ratio == null ? " indeterminate" : ""}`}>
                            <div style={d?.ratio != null ? { width: `${Math.min(100, Math.round(d.ratio * 100))}%` } : undefined} />
                          </div>
                        </>
                      )}
                    </div>
                  </li>
                );
              })}
            </ol>

            <div className="counters">
              <div className="counter">
                <b style={scan.found > 0 ? { color: "var(--critical)" } : undefined}>{scan.found}</b>
                <span>{t("progress.found")}</span>
              </div>
              <div className="counter">
                <b>{formatElapsed(now - scan.startedAt)}</b>
                <span>{t("progress.elapsed")}</span>
              </div>
            </div>

            <div className="row" style={{ marginTop: 20 }}>
              <button className="btn" disabled={scan.cancelling || !scan.scanId} onClick={onCancel}>
                {scan.cancelling ? <Loader2 size={16} className="spin" /> : <Ban size={16} />}
                {scan.cancelling ? t("progress.cancelling") : t("progress.cancel")}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
