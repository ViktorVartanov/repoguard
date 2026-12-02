import { useState } from "react";
import { EyeOff, ExternalLink, Wrench, X } from "lucide-react";
import { api, errorText, type ScanReport, type VulnFinding } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { CodeBlock, SeverityBadge, useEscape } from "./ui";
import { FixDialog } from "./FixDialog";

export function VulnDrawer({ report, vuln: v, onClose, docked }: { report: ScanReport; vuln: VulnFinding; onClose: () => void; docked?: boolean }) {
  const { t, lang } = useI18n();
  const { toast, refreshIgnored } = useApp();
  const [busy, setBusy] = useState(false);
  const [fixing, setFixing] = useState(false);
  const local = report.source.kind === "localFolder";
  useEscape(() => { if (!fixing) onClose(); });

  const advice = lang === "ru" ? v.advice : v.adviceEn;
  const [adviceText, ...commandLines] = (advice ?? "").split("\n");

  const ignore = async () => {
    setBusy(true);
    try {
      await api.ignoreFinding(v.fingerprint, `${v.package}@${v.version} · ${v.id}`, v.file, report.source.displayName);
      await refreshIgnored();
      toast(t("detail.ignored"));
      onClose();
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      {!docked && <div className="drawer-backdrop" onClick={onClose} />}
      <aside className={`drawer${docked ? " docked" : ""}`} role={docked ? "region" : "dialog"} aria-modal={docked ? undefined : true} aria-label={v.id}>
        <div className="drawer-head">
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="row" style={{ marginBottom: 8 }}>
              <SeverityBadge severity={v.severity} />
              {v.scope === "dev" && <span className="tag">{t("results.devOnly")}</span>}
              {v.cvss != null && <span className="tag">CVSS {v.cvss.toFixed(1)}</span>}
            </div>
            <h2 className="selectable">{v.id}</h2>
            <div className="muted small selectable" style={{ marginTop: 4 }}>{v.summary}</div>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label={t("detail.close")}>
            <X size={18} />
          </button>
        </div>

        <div className="drawer-body">
          {v.scope === "dev" && <p>{t("results.devExplanation")}</p>}
          {(v.advisories?.length ?? 0) > 0 && (
            <section aria-label={t("results.advisories")}>
              <h3>{t("results.advisories")}</h3>
              {v.advisories?.map((a) => <div key={a.id} style={{ marginBottom: 16 }}>
                <SeverityBadge severity={a.severity} /> <button className="btn btn-ghost" onClick={() => void api.openUrl(a.url).catch((e) => toast(errorText(e), "error"))}>{a.id} <ExternalLink size={14} /></button>
                <p className="selectable">{a.summary}</p>
                <div className="muted">{a.aliases.join(", ")} · {a.fixedIn ? t("detail.vuln.fixCmd", { v: a.fixedIn }) : t("detail.vuln.noFix")}</div>
              </div>)}
            </section>
          )}
          <dl className="kv">
            <dt>{t("detail.vuln.package")}</dt>
            <dd>
              <b>{v.package}</b> <span className="mono">{v.version}</span> · {v.ecosystem}
            </dd>
            <dt>{t("detail.vuln.file")}</dt>
            <dd className="mono selectable">{v.file}</dd>
            {v.aliases.length > 0 && (
              <>
                <dt>ID</dt>
                <dd className="mono selectable">{v.aliases.join(", ")}</dd>
              </>
            )}
            {v.cvss != null && (
              <>
                <dt>{t("detail.vuln.cvss")}</dt>
                <dd>{v.cvss.toFixed(1)}</dd>
              </>
            )}
          </dl>

          <div className="advice" style={{ marginTop: 20 }}>
            <div className="advice-title">
              <Wrench size={17} /> {t("detail.vuln.fix")}
            </div>
            {v.fixedIn ? (
              <>
                <div>{t("detail.vuln.fixCmd", { v: v.fixedIn })}</div>
                {adviceText && <p>{adviceText}</p>}
                {commandLines.length > 0 && <CodeBlock code={commandLines.join("\n")} />}
              </>
            ) : (
              <div>{adviceText || t("detail.vuln.noFix")}</div>
            )}
          </div>
        </div>

        <div className="drawer-foot">
          <button className="btn btn-primary" onClick={() => void api.openUrl(v.url).catch((e) => toast(errorText(e), "error"))}>
            <ExternalLink size={16} /> {t("detail.vuln.more")}
          </button>
          {v.fixedIn && (
            <button className="btn" disabled={!local} title={local ? undefined : t("fix.remoteOnly")} onClick={() => setFixing(true)}>
              <Wrench size={16} /> {t("fix.button")}
            </button>
          )}
          <span className="spacer" />
          <button className="btn btn-ghost" disabled={busy} onClick={() => void ignore()}>
            <EyeOff size={16} /> {t("detail.ignore")}
          </button>
        </div>
      </aside>
      {fixing && <FixDialog report={report} fingerprint={v.fingerprint} onClose={() => setFixing(false)} />}
    </>
  );
}
