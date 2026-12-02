import { EyeOff, Undo2 } from "lucide-react";
import { api, errorText } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { formatDate } from "../lib/format";
import { EmptyState } from "../components/ui";

export function IgnoredScreen() {
  const { t, lang } = useI18n();
  const { ignored, refreshIgnored, toast } = useApp();

  const restore = async (fp: string) => {
    try {
      await api.unignoreFinding(fp);
      await refreshIgnored();
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  return (
    <div className="page">
      <div className="page-narrow" style={{ maxWidth: 960 }}>
        <div className="page-header">
          <div>
            <h1>{t("ignored.title")}</h1>
            <p>{t("ignored.desc")}</p>
          </div>
        </div>
        <div className="card">
          {ignored.length === 0 ? (
            <EmptyState icon={<EyeOff size={28} />} title={t("ignored.empty")} text={t("ignored.empty.desc")} />
          ) : (
            ignored.map((e) => (
              <div key={e.fingerprint} className="list-row">
                <EyeOff size={18} className="muted" />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <b>{e.title}</b>
                  <div className="muted small mono" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {e.source ? `${e.source} · ` : ""}
                    {e.file}
                  </div>
                </div>
                <span className="muted small">{formatDate(e.addedAt, lang, false)}</span>
                <button className="btn btn-sm" onClick={() => void restore(e.fingerprint)}>
                  <Undo2 size={15} /> {t("ignored.restore")}
                </button>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
