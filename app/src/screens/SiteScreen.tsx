import { useState } from "react";
import { CheckCircle2, Globe, Loader2 } from "lucide-react";
import { api, errorText, type SiteReport } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { EmptyState, SeverityBadge, Switch } from "../components/ui";

/** Проверка своего сайта после деплоя: только безопасные GET-запросы. */
export function SiteScreen() {
  const { t, lang } = useI18n();
  const { toast } = useApp();
  const [url, setUrl] = useState("");
  const [owner, setOwner] = useState(false);
  const [busy, setBusy] = useState(false);
  const [report, setReport] = useState<SiteReport | null>(null);

  const ready = url.trim().length > 3 && owner && !busy;
  const run = async () => {
    if (!ready) return;
    setBusy(true);
    setReport(null);
    try {
      setReport(await api.checkSite(url.trim()));
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="page">
      <div className="page-narrow" style={{ maxWidth: 960 }}>
        <div className="page-header">
          <div>
            <h1>{t("site.title")}</h1>
            <p>{t("site.desc")}</p>
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <input
              className="input"
              placeholder="example.com"
              value={url}
              spellCheck={false}
              autoComplete="off"
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && void run()}
            />
            {/* Подпись видна рядом с переключателем и тоже его переключает: без неё было непонятно,
                почему кнопка «Проверить сайт» не нажимается */}
            <div style={{ margin: "14px 0", display: "flex", alignItems: "center", gap: 10 }}>
              <Switch checked={owner} onChange={setOwner} label={t("site.owner")} />
              <span style={{ cursor: "pointer", userSelect: "none" }} onClick={() => setOwner(!owner)}>
                {t("site.owner")}
              </span>
            </div>
            <button className="btn btn-primary" disabled={!ready} onClick={() => void run()}>
              {busy ? <Loader2 size={16} className="spin" /> : <Globe size={16} />} {busy ? t("site.running") : t("site.run")}
            </button>
            {!busy && !ready && (
              <div className="muted small" style={{ marginTop: 8 }}>
                {url.trim().length <= 3 ? t("site.needUrl") : t("site.needOwner")}
              </div>
            )}
          </div>
        </div>

        {report && (
          <>
            <div className="card" style={{ marginTop: 16 }}>
              <div className="card-body">
                <b>{report.issues.length === 0 ? t("site.clean") : t("site.found", { n: report.issues.length })}</b>
                <div className="muted small mono" style={{ marginTop: 4, wordBreak: "break-all" }}>
                  {report.finalUrl} · HTTP {report.status} · {t("site.requests", { n: report.requests })}
                </div>
              </div>
              {report.issues.length === 0 ? (
                <EmptyState good icon={<CheckCircle2 size={28} />} title={t("site.clean")} />
              ) : (
                report.issues.map((i) => (
                  <div key={i.id + i.evidence} className="list-row" style={{ alignItems: "flex-start" }}>
                    <SeverityBadge severity={i.severity} />
                    <div style={{ flex: 1, minWidth: 0 }}>
                      <b>{lang === "ru" ? i.titleRu : i.title}</b>
                      {i.evidence && (
                        <div className="muted small mono" style={{ wordBreak: "break-all", marginTop: 2 }}>
                          {i.evidence}
                        </div>
                      )}
                      <div className="small" style={{ marginTop: 6 }}>
                        {lang === "ru" ? i.advice : i.adviceEn}
                      </div>
                    </div>
                  </div>
                ))
              )}
            </div>
            {report.passed.length > 0 && (
              <div className="card" style={{ marginTop: 16 }}>
                <div className="card-body">
                  <b>{t("site.passed")}</b>
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 8, marginTop: 10 }}>
                    {report.passed.map((p) => (
                      <span key={p} className="small" style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                        <CheckCircle2 size={14} style={{ color: "var(--ok)" }} /> {p}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
