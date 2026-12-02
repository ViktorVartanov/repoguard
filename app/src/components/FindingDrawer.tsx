import { useState } from "react";
import { EyeOff, ExternalLink, FolderOpen, Lightbulb, X, History, Wrench } from "lucide-react";
import { api, errorText, type Finding, type ScanReport } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { findingTitle, formatDate } from "../lib/format";
import { CodeBlock, CopyButton, SeverityBadge, useEscape } from "./ui";
import { FixDialog } from "./FixDialog";

export function FindingDrawer({ report, finding: f, onClose, docked }: { report: ScanReport; finding: Finding; onClose: () => void; docked?: boolean }) {
  const { t, lang } = useI18n();
  const { toast, refreshIgnored } = useApp();
  const [busy, setBusy] = useState(false);
  const [fixing, setFixing] = useState(false);
  useEscape(() => { if (!fixing) onClose(); });

  const isGithub = report.source.webUrl?.startsWith("https://github.com/") ?? false;
  const local = report.source.kind === "localFolder";
  const location = f.fromBinary ? `${f.file} (${t("results.fromBinary")})` : f.line > 0 ? `${f.file}:${f.line}:${f.column}` : f.file;

  const ignore = async () => {
    setBusy(true);
    try {
      await api.ignoreFinding(f.fingerprint, f.title, f.file, report.source.displayName);
      await refreshIgnored();
      toast(t("detail.ignored"));
      onClose();
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const purgeCmd = `git filter-repo --invert-paths --path "${f.file}"`;
  const replaceCmd = `git filter-repo --replace-text replacements.txt`;

  return (
    <>
      {!docked && <div className="drawer-backdrop" onClick={onClose} />}
      <aside className={`drawer${docked ? " docked" : ""}`} role={docked ? "region" : "dialog"} aria-modal={docked ? undefined : true} aria-label={f.title}>
        <div className="drawer-head">
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="row" style={{ marginBottom: 8 }}>
              <SeverityBadge severity={f.severity} />
              {f.gitStatus === "untracked" && <span className="tag" style={{ whiteSpace: "normal" }}>{t("results.untracked")}</span>}
              {f.location === "historyOnly" && <span className="tag history"><History size={12} /> {t("results.historyTag")}</span>}
            </div>
            <h2>{findingTitle(f, lang)}</h2>
            <div className="muted small" style={{ marginTop: 4 }}>
              {f.kind === "config"
                ? t("detail.desc.config")
                : f.kind === "code"
                ? t("detail.desc.code")
                : lang === "ru" ? t(f.line > 0 ? "detail.desc.secret" : "detail.desc.file", { title: f.title }) : f.description}
            </div>
          </div>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label={t("detail.close")}>
            <X size={18} />
          </button>
        </div>

        <div className="drawer-body">
          {f.location === "historyOnly" && (
            <div className="alert info" style={{ marginBottom: 16 }}>
              <History size={18} style={{ flex: "none", marginTop: 2, color: "var(--link)" }} />
              <div className="small">{t("detail.historyNote")}</div>
            </div>
          )}

          <dl className="kv">
            <dt>{t("detail.where")}</dt>
            <dd className="mono selectable">{f.line > 0 || f.fromBinary ? location : `${f.file} (${t("results.wholeFile")})`}</dd>
            {(f.otherLocations?.length ?? 0) > 0 && (
              <>
                <dt>{t("detail.alsoIn")}</dt>
                <dd className="mono selectable">
                  {f.otherLocations!.map((p) => <div key={p}>{p}</div>)}
                </dd>
              </>
            )}
            {f.maskedSecret && f.line > 0 && (
              <>
                <dt>{f.kind === "code" ? t("detail.code") : t("detail.value")}</dt>
                <dd className="mono">{f.maskedSecret}</dd>
              </>
            )}
            {f.entropy > 0 && (
              <>
                <dt>{t("detail.entropy")}</dt>
                <dd>{f.entropy.toFixed(2)}</dd>
              </>
            )}
            {f.commit && (
              <>
                <dt>{t("detail.commit")}</dt>
                <dd>
                  <span className="mono selectable">{f.commit.shortId}</span> · {f.commit.author} · {formatDate(f.commit.time, lang)}
                  <div className="muted small selectable">{f.commit.summary}</div>
                </dd>
              </>
            )}
            <dt>{t("detail.rule")}</dt>
            <dd className="mono">{f.ruleId}</dd>
          </dl>

          <div className="advice" style={{ marginTop: 20 }}>
            <div className="advice-title">
              <Lightbulb size={17} /> {t("detail.todo")}
            </div>
            <div>{lang === "ru" ? f.advice : f.adviceEn}</div>
          </div>

          {f.gitStatus !== "untracked" && <details className="howto">
            <summary>{t("detail.history.title")}</summary>
            <p>{t("detail.history.text")}</p>
            {f.line === 0 ? (
              <CodeBlock code={purgeCmd} />
            ) : (
              <>
                <CodeBlock code={replaceCmd} />
                <p className="small muted" style={{ marginTop: 0 }}>
                  {lang === "ru"
                    ? "В replacements.txt запиши сам секрет — git filter-repo заменит его на ***REMOVED*** во всех коммитах. Потом: git push --force --all"
                    : "Put the secret itself into replacements.txt — git filter-repo will replace it with ***REMOVED*** in every commit. Then: git push --force --all"}
                </p>
              </>
            )}
          </details>}
        </div>

        <div className="drawer-foot">
          {f.webLink && (
            <button className="btn btn-primary" onClick={() => void api.openUrl(f.webLink!).catch((e) => toast(errorText(e), "error"))}>
              <ExternalLink size={16} /> {isGithub ? t("detail.openWeb") : t("detail.openWebOther")}
            </button>
          )}
          {local && f.location === "current" && (
            <button className="btn" onClick={() => void api.revealFile(report.id, f.file).catch((e) => toast(errorText(e), "error"))}>
              <FolderOpen size={16} /> {t("detail.reveal")}
            </button>
          )}
          <span title={t("detail.copyPath")}>
            <CopyButton text={f.file} />
          </span>
          {f.kind !== "code" && (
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
      {fixing && <FixDialog report={report} fingerprint={f.fingerprint} onClose={() => setFixing(false)} />}
    </>
  );
}
