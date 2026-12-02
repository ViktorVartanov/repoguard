import { useState } from "react";
import { CheckCircle2, Download, ExternalLink, FolderOpen, KeyRound, Loader2, RefreshCw, Trash2 } from "lucide-react";
import { Switch } from "../components/ui";
import { api, errorText, type Lang, type Theme } from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";

export function SettingsScreen() {
  const { t } = useI18n();
  const { settings, updateSettings, tokenSet, refreshToken, toast, info, update, checkUpdate, installUpdate } = useApp();
  const [token, setToken] = useState("");
  const [saving, setSaving] = useState(false);
  const [maxKb, setMaxKb] = useState(String(settings.scan.maxFileKb));

  const saveToken = async () => {
    setSaving(true);
    try {
      await api.saveToken(token);
      setToken("");
      await refreshToken();
      toast(t("settings.token.saved"));
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setSaving(false);
    }
  };

  const removeToken = async () => {
    try {
      await api.deleteToken();
      await refreshToken();
      toast(t("settings.token.removed"));
    } catch (e) {
      toast(errorText(e), "error");
    }
  };

  const commitMaxKb = () => {
    const n = Math.round(Number(maxKb));
    if (!Number.isFinite(n) || n < 16) {
      setMaxKb(String(settings.scan.maxFileKb));
      return;
    }
    const clamped = Math.min(n, 65536);
    setMaxKb(String(clamped));
    if (clamped !== settings.scan.maxFileKb) void updateSettings({ scan: { ...settings.scan, maxFileKb: clamped } });
  };

  return (
    <div className="page">
      <div className="page-narrow">
        <div className="page-header">
          <h1>{t("settings.title")}</h1>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="section-title">{t("settings.appearance")}</div>
            <div className="option center">
              <div className="option-text">
                <div className="option-title">{t("settings.language")}</div>
              </div>
              <div className="segmented">
                {(["ru", "en"] as Lang[]).map((l) => (
                  <button key={l} className={settings.language === l ? "active" : ""} onClick={() => void updateSettings({ language: l })}>
                    {l === "ru" ? "Русский" : "English"}
                  </button>
                ))}
              </div>
            </div>
            <div className="option center">
              <div className="option-text">
                <div className="option-title">{t("settings.theme")}</div>
              </div>
              <div className="segmented">
                {(["dark", "light", "system"] as Theme[]).map((th) => (
                  <button key={th} className={settings.theme === th ? "active" : ""} onClick={() => void updateSettings({ theme: th })}>
                    {t(`settings.theme.${th}`)}
                  </button>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="section-title">{t("settings.token")}</div>
            <p className="muted" style={{ marginTop: 0 }}>{t("settings.token.desc")}</p>
            {tokenSet ? (
              <div className="token-line">
                <CheckCircle2 size={17} style={{ color: "var(--ok)" }} />
                <span style={{ flex: 1 }}>{t("settings.token.set")}</span>
                <button className="btn btn-sm btn-danger" onClick={() => void removeToken()}>
                  <Trash2 size={15} /> {t("settings.token.remove")}
                </button>
              </div>
            ) : (
              <>
                <div className="row">
                  <input
                    className="input"
                    type="password"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder={t("settings.token.placeholder")}
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                    onKeyDown={(e) => e.key === "Enter" && token.trim() && void saveToken()}
                  />
                  <button className="btn btn-primary btn-lg" disabled={!token.trim() || saving} onClick={() => void saveToken()}>
                    {saving ? <Loader2 size={16} className="spin" /> : <KeyRound size={16} />} {t("settings.token.save")}
                  </button>
                </div>
                <div className="row small muted" style={{ marginTop: 10 }}>
                  <span>{t("settings.token.how")}</span>
                  <a onClick={() => void api.openUrl("https://github.com/settings/personal-access-tokens/new")}>
                    {t("settings.token.create")} <ExternalLink size={12} style={{ verticalAlign: "-1px" }} />
                  </a>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="section-title">{t("settings.defaults")}</div>
            <div className="option center">
              <div className="option-text">
                <div className="option-title">{t("settings.maxFile")}</div>
              </div>
              <div className="row">
                <input
                  className="input input-sm"
                  style={{ width: 110, textAlign: "right" }}
                  inputMode="numeric"
                  value={maxKb}
                  onChange={(e) => setMaxKb(e.target.value.replace(/[^\d]/g, ""))}
                  onBlur={commitMaxKb}
                  onKeyDown={(e) => e.key === "Enter" && commitMaxKb()}
                />
                <span className="muted">{t("settings.kb")}</span>
              </div>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="section-title">{t("settings.data")}</div>
            <div className="row">
              <button className="btn" onClick={() => void api.openDataDir().catch((e) => toast(errorText(e), "error"))}>
                <FolderOpen size={16} /> {t("settings.data.open")}
              </button>
              <span className="muted small mono selectable" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                {info?.dataDir}
              </span>
            </div>
          </div>
        </div>

        <div className="card">
          <div className="card-body">
            <div className="section-title">{t("settings.about")}</div>
            <div className="stack small" style={{ gap: 6 }}>
              <div>
                <b>RepoGuard</b> {info?.version}
              </div>
              <div className="muted">{t("settings.about.rules", { n: info?.rulesCount ?? "…" })}</div>
              <div className="muted">{t("settings.about.osv")}</div>
              <div className="muted">{t("scan.privacy")}</div>
              <div className="muted">{t("status.developer")}, <a onClick={() => void api.openUrl("https://strityx.com")}>strityx.com</a></div>
            </div>
            <div className="row wrap" style={{ marginTop: 14 }}>
              {update.status === "available" || (update.status === "error" && update.version) ? (
                <button className="btn btn-primary" onClick={() => void installUpdate()}>
                  <Download size={16} /> {t("update.install", { v: update.version ?? "" })}
                </button>
              ) : (
                <button className="btn" disabled={update.status === "checking" || update.status === "downloading"} onClick={() => void checkUpdate()}>
                  {update.status === "checking" || update.status === "downloading" ? <Loader2 size={16} className="spin" /> : <RefreshCw size={16} />}
                  {update.status === "checking" ? t("update.checking") : t("update.check")}
                </button>
              )}
              {update.status === "none" && <span className="muted small">{t("update.none")}</span>}
              {update.status === "downloading" && <span className="muted small">{t("update.downloading", { p: update.progress != null ? `${update.progress}%` : "" })}</span>}
              {update.status === "error" && <span className="small" style={{ color: "var(--critical-text)" }}>{t("update.error", { e: update.error ?? "" })}</span>}
            </div>
            <div className="option center" style={{ paddingBottom: 0 }}>
              <div className="option-text">
                <div className="option-title">{t("update.auto")}</div>
                <div className="option-desc">{t("update.autoDesc")}</div>
              </div>
              <Switch checked={settings.checkUpdates !== false} label={t("update.auto")} onChange={(v) => void updateSettings({ checkUpdates: v })} />
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
