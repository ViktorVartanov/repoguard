// Небольшие общие компоненты.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Copy } from "lucide-react";
import type { Grade, Severity } from "../lib/api";
import { useI18n } from "../lib/i18n";

export function SeverityBadge({ severity }: { severity: Severity }) {
  const { t } = useI18n();
  return <span className={`badge ${severity}`}>{t(`sev.${severity}`)}</span>;
}

export function GradeBadge({ grade, small }: { grade: Grade; small?: boolean }) {
  const { t } = useI18n();
  return (
    <div className={`grade grade-${grade}${small ? " sm" : ""}`} title={t("results.grade")} aria-label={`${t("results.grade")}: ${grade}`}>
      {grade}
    </div>
  );
}

export function Switch({ checked, onChange, label }: { checked: boolean; onChange: (v: boolean) => void; label: string }) {
  return (
    <label className="switch" title={label}>
      <input type="checkbox" checked={checked} aria-label={label} onChange={(e) => onChange(e.target.checked)} />
      <span />
    </label>
  );
}

export function EmptyState({ icon, title, text, good }: { icon: ReactNode; title: string; text?: string; good?: boolean }) {
  return (
    <div className={`empty${good ? " good" : ""}`}>
      <div className="icon">{icon}</div>
      <h3>{title}</h3>
      {text && <div>{text}</div>}
    </div>
  );
}

export function CopyButton({ text, label }: { text: string; label?: string }) {
  const { t } = useI18n();
  const [done, setDone] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <button
      className="btn btn-ghost btn-sm copy"
      title={label ?? t("detail.copyPath")}
      aria-label={label ?? t("detail.copyPath")}
      onClick={async (e) => {
        e.stopPropagation();
        try {
          await navigator.clipboard.writeText(text);
          setDone(true);
          window.clearTimeout(timer.current);
          timer.current = window.setTimeout(() => setDone(false), 1500);
        } catch {
          /* буфер обмена недоступен — молча */
        }
      }}
    >
      {done ? <Check size={15} /> : <Copy size={15} />}
      {label && <span>{done ? t("detail.copied") : label}</span>}
    </button>
  );
}

export function CodeBlock({ code }: { code: string }) {
  return (
    <div className="codeblock">
      {code}
      <CopyButton text={code} />
    </div>
  );
}

/** Закрытие по Esc для модалок и панелей. */
export function useEscape(onEscape: () => void) {
  const ref = useRef(onEscape);
  ref.current = onEscape;
  useEffect(() => {
    const h = (e: KeyboardEvent) => {
      if (e.key === "Escape") ref.current();
    };
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, []);
}

export function Logo({ size = 34 }: { size?: number }) {
  // Тот же рисунок, что у иконки приложения (src-tauri/icons/icon.svg)
  return (
    <svg className="brand-logo" width={size} height={size} viewBox="0 0 1024 1024" aria-hidden>
      <rect x="40" y="40" width="944" height="944" rx="170" fill="#1f2226" stroke="#3a3f46" strokeWidth="10" />
      <path d="M512 150 L800 252 V500 C800 690 680 822 512 886 C344 822 224 690 224 500 V252 Z" fill="#26292e" stroke="#7fb0e8" strokeWidth="54" strokeLinejoin="round" />
      <rect x="336" y="354" width="38" height="72" fill="#e5484d" />
      <rect x="404" y="372" width="290" height="36" rx="4" fill="#e6e8eb" />
      <rect x="336" y="470" width="38" height="72" fill="#f08c2e" />
      <rect x="404" y="488" width="236" height="36" rx="4" fill="#9aa1ab" />
      <rect x="336" y="586" width="38" height="72" fill="#d6b23a" />
      <rect x="404" y="604" width="168" height="36" rx="4" fill="#9aa1ab" />
    </svg>
  );
}
