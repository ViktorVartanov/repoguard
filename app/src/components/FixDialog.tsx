import { useEffect, useState } from "react";
import { Loader2, RotateCcw, Wrench, X } from "lucide-react";
import { api, errorText, type CommandResult, type FileChange, type FixPlan, type ScanReport } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { CodeBlock, useEscape } from "./ui";

type Line = { kind: "same" | "add" | "del" | "gap"; text: string };

/** Простой diff: общее начало и конец, изменённая середина, по 2 строки контекста. */
export function diffLines(before: string | null | undefined, after: string): Line[] {
  const split = (s: string) => {
    const lines = s.replace(/\r/g, "").split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    return lines;
  };
  const a = before ? split(before) : [];
  const b = split(after);
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length - 1;
  let endB = b.length - 1;
  while (endA >= start && endB >= start && a[endA] === b[endB]) { endA--; endB--; }
  const out: Line[] = [];
  const ctx = 2;
  if (start - ctx > 0) out.push({ kind: "gap", text: "…" });
  for (let i = Math.max(0, start - ctx); i < start; i++) out.push({ kind: "same", text: a[i] });
  for (let i = start; i <= endA; i++) out.push({ kind: "del", text: a[i] });
  for (let i = start; i <= endB; i++) out.push({ kind: "add", text: b[i] });
  const tail = Math.min(a.length, endA + 1 + ctx);
  for (let i = endA + 1; i < tail; i++) out.push({ kind: "same", text: a[i] });
  if (tail < a.length) out.push({ kind: "gap", text: "…" });
  return out;
}

function ChangeView({ change }: { change: FileChange }) {
  const { t } = useI18n();
  const lines = diffLines(change.displayBefore, change.displayAfter);
  return (
    <div className="fix-change">
      <div className="fix-file mono">
        {change.path} {change.displayBefore == null && <span className="tag">{t("fix.newFile")}</span>}
      </div>
      <pre className="fix-diff">
        {lines.map((l, i) => (
          <div key={i} className={`diff-${l.kind}`}>
            {l.kind === "add" ? "+ " : l.kind === "del" ? "- " : "  "}
            {l.text}
          </div>
        ))}
      </pre>
    </div>
  );
}

export function FixDialog({ report, fingerprint, onClose }: { report: ScanReport; fingerprint: string; onClose: () => void }) {
  const { t, lang } = useI18n();
  const { toast, startScan } = useApp();
  const [plan, setPlan] = useState<FixPlan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  const [cmd, setCmd] = useState<CommandResult | null>(null);
  useEscape(onClose);

  useEffect(() => {
    let alive = true;
    api.planFix(report.id, fingerprint)
      .then((p) => alive && setPlan(p))
      .catch((e) => alive && setError(errorText(e)));
    return () => { alive = false; };
  }, [report.id, fingerprint]);

  const ru = lang === "ru";
  const apply = async () => {
    if (!plan) return;
    setBusy(true);
    try {
      const r = await api.applyFix(report.id, plan.id);
      const text = t("fix.applied", { n: r.changedFiles.length, path: r.backupPath });
      setDone(text);
      toast(t("fix.appliedShort"));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const run = async () => {
    if (!plan) return;
    setBusy(true);
    try {
      const r = await api.runFixCommand(report.id, plan.id);
      setCmd(r);
      setDone(r.exitCode === 0 ? t("fix.commandOk") : t("fix.commandFailed", { code: String(r.exitCode ?? "?") }));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };
  const rescan = () => {
    onClose();
    void startScan(report.source.location);
  };

  const isCommand = plan?.kind === "upgradeDependency";
  const isGuide = plan?.kind === "historyGuide";

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal fix-modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <div className="row" style={{ justifyContent: "space-between", alignItems: "flex-start" }}>
          <h2><Wrench size={18} /> {plan ? (ru ? plan.title : plan.titleEn) : t("fix.title")}</h2>
          <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label={t("detail.close")}><X size={18} /></button>
        </div>

        {!plan && !error && <p className="muted"><Loader2 size={16} className="spin" /> {t("fix.preparing")}</p>}
        {error && <div className="alert error small">{error}</div>}

        {plan && !done && (
          <>
            <p>{ru ? plan.explanation : plan.explanationEn}</p>
            {plan.changes.map((c) => <ChangeView key={c.path} change={c} />)}
            {plan.commands.length > 0 && (
              <div className="fix-commands">
                {plan.commands.map((c) => <CodeBlock key={c} code={c} />)}
              </div>
            )}
            {(ru ? plan.warnings : plan.warningsEn).length > 0 && (
              <ul className="fix-warnings small">
                {(ru ? plan.warnings : plan.warningsEn).map((w) => <li key={w}>{w}</li>)}
              </ul>
            )}
          </>
        )}

        {done && <div className="alert ok small" style={{ marginBottom: 12 }}>{done}</div>}
        {cmd && <pre className="fix-output">{cmd.output.trim() || "—"}</pre>}

        <div className="row" style={{ justifyContent: "flex-end", gap: 8, marginTop: 16 }}>
          {done ? (
            <>
              <button className="btn" onClick={onClose}>{t("fix.close")}</button>
              <button className="btn btn-primary" onClick={rescan}><RotateCcw size={16} /> {t("results.rescan")}</button>
            </>
          ) : (
            <>
              <button className="btn" onClick={onClose}>{isGuide ? t("fix.close") : t("fix.cancel")}</button>
              {plan && !isGuide && (
                <button className="btn btn-primary" disabled={busy} onClick={() => void (isCommand ? run() : apply())}>
                  {busy && <Loader2 size={16} className="spin" />} {isCommand ? t("fix.run") : t("fix.apply")}
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
