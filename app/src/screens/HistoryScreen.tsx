import { useEffect, useState } from "react";
import { FolderOpen, Globe, History, Loader2, Trash2 } from "lucide-react";
import { api, errorText, type HistoryEntry } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { formatDate, formatDuration, shortPath } from "../lib/format";
import { EmptyState, GradeBadge } from "../components/ui";
import { ConfirmDialog } from "../components/ConsentDialog";
import { MiniCounts } from "./ScanScreen";

export function HistoryScreen() {
  const { t, lang } = useI18n();
  const { navigate, toast } = useApp();
  const [items, setItems] = useState<HistoryEntry[] | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  const load = () => api.listHistory().then(setItems).catch((e) => toast(errorText(e), "error"));
  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const remove = async (id: string) => {
    try {
      await api.deleteReport(id);
      setItems((list) => list?.filter((x) => x.id !== id) ?? null);
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  return (
    <div className="page">
      <div className="page-narrow" style={{ maxWidth: 960 }}>
        <div className="page-header">
          <div>
            <h1>{t("history.title")}</h1>
          </div>
          <span className="spacer" />
          {items && items.length > 0 && (
            <button className="btn btn-danger" onClick={() => setConfirmClear(true)}>
              <Trash2 size={16} /> {t("history.clear")}
            </button>
          )}
        </div>

        {items === null ? (
          <div className="loading-screen" style={{ height: 200 }}>
            <Loader2 className="spin" />
          </div>
        ) : items.length === 0 ? (
          <div className="card">
            <EmptyState icon={<History size={28} />} title={t("history.empty")} text={t("history.empty.desc")} />
          </div>
        ) : (
          <div className="card">
            {items.map((e) => (
              <div key={e.id} className="list-row clickable" onClick={() => navigate({ name: "results", reportId: e.id, from: "history" })}>
                <GradeBadge grade={e.grade} small />
                <div style={{ flex: 1, minWidth: 0 }}>
                  <div className="row" style={{ gap: 8 }}>
                    {e.kind === "remoteRepo" ? <Globe size={14} className="muted" /> : <FolderOpen size={14} className="muted" />}
                    <b style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.displayName}</b>
                  </div>
                  <div className="muted small" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {formatDate(e.startedAt, lang)} · {formatDuration(e.durationMs, lang)} ·{" "}
                    {e.kind === "localFolder" ? shortPath(e.location.replace(/\\/g, "/"), 50) : e.location.replace(/^https:\/\//, "").replace(/\.git$/, "")}
                  </div>
                </div>
                <div className="muted small" style={{ textAlign: "right", minWidth: 110 }}>
                  {t("history.secrets", { n: e.secrets })} · {t("history.vulns", { n: e.vulnerabilities })}
                </div>
                <MiniCounts e={e} />
                <button
                  className="btn btn-ghost btn-icon"
                  title={t("history.delete")}
                  aria-label={t("history.delete")}
                  onClick={(ev) => {
                    ev.stopPropagation();
                    void remove(e.id);
                  }}
                >
                  <Trash2 size={16} />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {confirmClear && (
        <ConfirmDialog
          title={t("history.clear")}
          text={t("history.clear.confirm")}
          confirm={t("common.delete")}
          onCancel={() => setConfirmClear(false)}
          onConfirm={async () => {
            setConfirmClear(false);
            try {
              await api.clearHistory();
              setItems([]);
            } catch (e) {
              toast(errorText(e), "error");
            }
          }}
        />
      )}
    </div>
  );
}
