import { useState } from "react";
import { ShieldCheck } from "lucide-react";
import { useI18n } from "../lib/i18n";
import { useEscape } from "./ui";

export function ConsentDialog({ onAccept, onClose }: { onAccept: () => void; onClose: () => void }) {
  const { t } = useI18n();
  const [checked, setChecked] = useState(false);
  useEscape(onClose);
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" role="dialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <div className="hero-icon" style={{ marginBottom: 14 }}>
          <ShieldCheck size={26} />
        </div>
        <h2>{t("consent.title")}</h2>
        <p>{t("consent.text")}</p>
        <label className="check">
          <input type="checkbox" checked={checked} onChange={(e) => setChecked(e.target.checked)} />
          <span>{t("consent.check")}</span>
        </label>
        <div className="row" style={{ marginTop: 20, justifyContent: "flex-end" }}>
          <button className="btn btn-ghost" onClick={onClose}>
            {t("common.cancel")}
          </button>
          <button className="btn btn-primary" disabled={!checked} onClick={onAccept}>
            {t("consent.ok")}
          </button>
        </div>
      </div>
    </div>
  );
}

export function ConfirmDialog({
  title,
  text,
  confirm,
  onConfirm,
  onCancel,
}: {
  title: string;
  text: string;
  confirm: string;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  useEscape(onCancel);
  return (
    <div className="modal-backdrop" onClick={onCancel}>
      <div className="modal" role="alertdialog" aria-modal="true" onClick={(e) => e.stopPropagation()}>
        <h2>{title}</h2>
        <p>{text}</p>
        <div className="row" style={{ justifyContent: "flex-end" }}>
          <button className="btn btn-ghost" onClick={onCancel} autoFocus>
            {t("common.cancel")}
          </button>
          <button className="btn btn-danger" style={{ borderColor: "var(--critical)" }} onClick={onConfirm}>
            {confirm}
          </button>
        </div>
      </div>
    </div>
  );
}
