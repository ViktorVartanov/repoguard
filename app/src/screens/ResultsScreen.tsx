import { useEffect, useMemo, useRef, useState, type ReactElement } from "react";
import { save } from "@tauri-apps/plugin-dialog";
import {
  AlertTriangle, Braces, ChevronDown, Clock, Download, FileCode2, FileText, FolderOpen, GitBranch, GitCommitHorizontal,
  Code2, Globe, KeyRound, Loader2, Package, RotateCcw, Search, ShieldCheck, ShieldAlert,
} from "lucide-react";
import {
  api, errorText, SEVERITIES, type ExportFormat, type Finding, type ScanReport, type Severity, type VulnFinding,
} from "../lib/api";
import { useApp } from "../lib/app-context";
import { useI18n } from "../lib/i18n";
import { findingTitle, formatDate, formatDuration, placeOf, shortPath } from "../lib/format";
import { CopyButton, EmptyState, GradeBadge, SeverityBadge } from "../components/ui";
import { FindingDrawer } from "../components/FindingDrawer";
import { VulnDrawer } from "../components/VulnDrawer";

const PAGE = 200;

const majorOf = (v: string) => v.replace(/^v/, "").split(/[.\-+]/)[0];

/** «SQL-инъекции ×6, XSS ×4, ещё 12» — как в HTML-отчёте */
function issueLine(v: VulnFinding, lang: string): string {
  const types = v.issueTypes ?? [];
  const parts = types.slice(0, 3).map((x) => {
    const label = lang === "en" ? x.labelEn : x.label;
    return x.count > 1 ? `${label} ×${x.count}` : label;
  });
  const rest = types.slice(3).reduce((s, x) => s + x.count, 0);
  if (rest > 0) parts.push(lang === "en" ? `${rest} more` : `ещё ${rest}`);
  return parts.join(", ");
}
type Where = "all" | "current" | "history";

function gradeOf(findings: Finding[], vulns: VulnFinding[], capped: boolean): ScanReport["grade"] {
  const w = { critical: 40, high: 15, medium: 5, low: 1 } as const;
  const v = { critical: 15, high: 8, medium: 3, low: 0 } as const;
  // Как в движке: фикстуры и «informational» (пакет без поддержки) на оценку не влияют,
  // уязвимости уровня «Низкий» вместе дают не больше 3 баллов
  const scored = vulns.filter((x) => x.scope !== "fixture" && !x.informational);
  const dev = scored.filter((x) => x.scope === "dev").reduce((s, x) => s + Math.min(x.severity === "low" ? 1 : v[x.severity], 3), 0);
  const prod = scored.filter((x) => x.scope !== "dev");
  const low = Math.min(prod.filter((x) => x.severity === "low").length, 3);
  const counted = findings.filter((f) => f.gitStatus !== "ignored");
  const tests = counted.filter((f) => !!f.context).length;
  // Уязвимости в коде весят как уязвимые пакеты; «низкие» замечания кода и настройки — только повод проверить
  const code = counted.filter((f) => !f.context && f.kind === "code");
  const score = counted.filter((f) => !f.context && f.kind !== "code" && (!f.kind || f.severity !== "low")).reduce((s, f) => s + w[f.severity], 0)
    + code.reduce((s, f) => s + v[f.severity], 0)
    + prod.reduce((s, x) => s + v[x.severity], 0) + low + Math.min(dev + tests, 2);
  if (score === 0) return capped ? "B" : "A";
  if (score <= 5) return "B";
  if (score <= 15) return "C";
  if (score <= 40) return "D";
  return "F";
}

export function ResultsScreen({ reportId }: { reportId: string }) {
  const { t, lang } = useI18n();
  const { ignoredSet, startScan, toast, navigate } = useApp();
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<"secrets" | "config" | "code" | "deps">("secrets");
  const [sev, setSev] = useState<Severity | null>(null);
  const [where, setWhere] = useState<Where>("all");
  const [query, setQuery] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState<Finding | null>(null);
  const [selectedVuln, setSelectedVuln] = useState<VulnFinding | null>(null);
  const [menu, setMenu] = useState(false);
  const [exporting, setExporting] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    api.getReport(reportId).then(setReport).catch((e) => setError(errorText(e)));
  }, [reportId]);

  useEffect(() => {
    if (!menu) return;
    const close = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenu(false);
    };
    window.addEventListener("mousedown", close);
    return () => window.removeEventListener("mousedown", close);
  }, [menu]);

  // Игнор-лист применяется и к старым отчётам
  const findings = useMemo(() => report?.findings.filter((f) => !ignoredSet.has(f.fingerprint)) ?? [], [report, ignoredSet]);
  const vulns = useMemo(() => report?.vulnerabilities.filter((v) => !ignoredSet.has(v.fingerprint)) ?? [], [report, ignoredSet]);
  const hiddenNow = report ? report.findings.length + report.vulnerabilities.length - findings.length - vulns.length : 0;
  const capped = Boolean(report?.warnings.some((w) => w.kind === "dependencyCoverage" || w.kind === "deps"));
  const grade = report ? gradeOf(findings, vulns, capped) : "A";
  // Тестовые данные показываем отдельной свёрнутой группой, в общий список не смешиваем
  const testFindings = useMemo(() => findings.filter((f) => !!f.context), [findings]);
  const leakFindings = useMemo(() => findings.filter((f) => !f.context && !f.kind), [findings]);
  const configFindings = useMemo(() => findings.filter((f) => !f.context && f.kind === "config"), [findings]);
  const codeFindings = useMemo(() => findings.filter((f) => !f.context && f.kind === "code"), [findings]);
  const tabFindings = tab === "config" ? configFindings : tab === "code" ? codeFindings : leakFindings;

  // Общий счёт по секретам и зависимостям — так же, как считается оценка
  const counts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of leakFindings) c[f.severity]++;
    for (const f of configFindings) c[f.severity]++;
    for (const f of codeFindings) c[f.severity]++;
    for (const v of vulns) c[v.severity]++;
    return c;
  }, [leakFindings, configFindings, codeFindings, vulns]);
  const depsWarning = report?.warnings.find((w) => w.kind === "deps");
  const depsFailed = Boolean(report?.options.dependencies && depsWarning);

  const q = query.trim().toLowerCase();
  const filteredFindings = useMemo(
    () =>
      tabFindings.filter(
        (f) =>
          (!sev || f.severity === sev) &&
          (tab === "config" || tab === "code" || where === "all" || (where === "current" ? f.location === "current" : f.location === "historyOnly")) &&
          (!q ||
            [f.file, f.title, f.ruleId, f.commit?.shortId, f.commit?.author, f.commit?.summary, ...(f.otherLocations ?? [])]
              .filter(Boolean)
              .some((s) => s!.toLowerCase().includes(q))),
      ),
    [tabFindings, tab, sev, where, q],
  );
  const filteredVulns = useMemo(
    () =>
      vulns.filter(
        (v) =>
          (!sev || v.severity === sev) &&
          (!q || [v.package, v.id, v.summary, v.ecosystem, v.file, ...v.aliases,
            ...(v.advisories ?? []).flatMap((a) => [a.id, a.summary, ...a.aliases])].some((s) => s.toLowerCase().includes(q))),
      ),
    [vulns, sev, q],
  );

  useEffect(() => setLimit(PAGE), [tab, sev, where, q]);

  if (error) {
    return (
      <div className="page">
        <div className="page-narrow">
          <div className="alert error">{error}</div>
        </div>
      </div>
    );
  }
  if (!report) {
    return (
      <div className="loading-screen">
        <Loader2 className="spin" />
      </div>
    );
  }

  const s = report.source;
  const doExport = async (format: ExportFormat) => {
    setMenu(false);
    const safeName = s.displayName.replace(/[^\w.-]+/g, "_").slice(0, 60) || "report";
    const ext = format === "sbom" ? "json" : format;
    const path = await save({
      defaultPath: format === "sbom" ? `repoguard-${safeName}.cdx.json` : `repoguard-${safeName}.${ext}`,
      filters: [{ name: format.toUpperCase(), extensions: [ext] }],
    });
    if (!path) return;
    setExporting(true);
    try {
      await api.exportReport(report.id, format, path, lang);
      toast(t("results.exported"));
    } catch (e) {
      toast(errorText(e), "error");
    } finally {
      setExporting(false);
    }
  };

  const meta: { icon: ReactElement; text: string }[] = [];
  if (s.branch) meta.push({ icon: <GitBranch size={14} />, text: s.branch });
  if (s.headCommit) meta.push({ icon: <GitCommitHorizontal size={14} />, text: s.headCommit.slice(0, 7) });
  meta.push({ icon: <Clock size={14} />, text: `${formatDate(report.startedAt, lang)} · ${formatDuration(report.stats.durationMs, lang)}` });
  meta.push({ icon: <FileCode2 size={14} />, text: t("results.meta.files", { n: report.stats.filesScanned.toLocaleString(lang) }) });
  if (report.stats.commitsScanned) meta.push({ icon: <GitCommitHorizontal size={14} />, text: t("results.meta.commits", { n: report.stats.commitsScanned.toLocaleString(lang) }) });
  if (report.stats.packagesChecked) meta.push({ icon: <Package size={14} />, text: t("results.meta.packages", { n: report.stats.packagesChecked.toLocaleString(lang) }) });
  const hidden = report.stats.ignoredFindings + hiddenNow;

  const worst = SEVERITIES.filter((l) => counts[l] > 0).slice(0, 2);

  return (
    <div className="results-split">
    <div className="page">
      <div className="page-wide">
        <div className="result-head">
          <div className="result-title">
            <h1 title={s.location}>
              {s.webUrl ? <a onClick={() => void api.openUrl(s.webUrl!)}>{s.displayName}</a> : s.displayName}
            </h1>
            <div className="result-meta">
              <span>{s.kind === "remoteRepo" ? <Globe size={14} /> : <FolderOpen size={14} />}{s.kind === "remoteRepo" ? s.location.replace(/^https:\/\//, "").replace(/\.git$/, "") : shortPath(s.location, 50)}</span>
              {meta.map((m, i) => (
                <span key={i}>
                  {m.icon}
                  {m.text}
                </span>
              ))}
              {hidden > 0 && (
                <span>
                  <a onClick={() => navigate({ name: "ignored" })}>{t("results.meta.ignored", { n: hidden })}</a>
                </span>
              )}
            </div>
          </div>
          <button
            className="btn"
            onClick={() => void startScan(s.kind === "remoteRepo" && s.webUrl && s.branch ? `${s.webUrl}/tree/${s.branch}` : s.location)}
          >
            <RotateCcw size={16} /> {t("results.rescan")}
          </button>
          <div className="menu-wrap" ref={menuRef}>
            <button className="btn btn-primary" disabled={exporting} onClick={() => setMenu((m) => !m)}>
              {exporting ? <Loader2 size={16} className="spin" /> : <Download size={16} />} {t("results.export")} <ChevronDown size={15} />
            </button>
            {menu && (
              <div className="menu" role="menu">
                <button role="menuitem" onClick={() => void doExport("html")}>
                  <FileText size={16} /> {t("results.export.html")}
                </button>
                <button role="menuitem" onClick={() => void doExport("json")}>
                  <Braces size={16} /> {t("results.export.json")}
                </button>
                <button role="menuitem" onClick={() => void doExport("sarif")}>
                  <ShieldCheck size={16} /> {t("results.export.sarif")}
                </button>
                {(report.components?.length ?? 0) > 0 && (
                  <button role="menuitem" onClick={() => void doExport("sbom")}>
                    <Package size={16} /> {t("results.export.sbom")}
                  </button>
                )}
              </div>
            )}
          </div>
          <div className="result-grade">
            <GradeBadge grade={grade} />
            <div className="result-grade-text">
              <b>{t("results.gradeLine", { g: grade })}</b>
              <span className="muted">
                {worst.length ? worst.map((l) => `${t(`sev.${l}`).toLowerCase()}: ${counts[l]}`).join(", ") : t("results.gradeClean")}
              </span>
            </div>
          </div>
        </div>

        {report.summary && (
          <section className="summary-box" aria-label={t("results.summary")}>
            <p className="summary-verdict selectable">{lang === "en" ? report.summary.verdictEn : report.summary.verdict}</p>
            {report.summary.actions.length > 0 && (
              <>
                <h3>{t("results.firstSteps")}</h3>
                <ol className="summary-actions">
                  {report.summary.actions.map((a, i) => (
                    <li key={i}>
                      <SeverityBadge severity={a.severity} />
                      <span className="selectable">{lang === "en" ? a.textEn : a.text}</span>
                      {a.command && (
                        <span className="summary-cmd">
                          <code className="mono selectable">{a.command}</code>
                          <CopyButton text={a.command} />
                        </span>
                      )}
                    </li>
                  ))}
                </ol>
              </>
            )}
          </section>
        )}

        <div className="sev-cards">
          {SEVERITIES.map((level) => (
            <button
              key={level}
              className={`sev-card ${level}${counts[level] === 0 ? " zero" : ""}${sev === level ? " selected" : ""}`}
              onClick={() => setSev(sev === level ? null : level)}
              aria-pressed={sev === level}
            >
              <b>{counts[level]}</b>
              <span>{t(`sev.${level}`)}</span>
            </button>
          ))}
        </div>

        {report.warnings.length > 0 && (
          <div className="alert">
            <AlertTriangle size={18} style={{ color: "var(--medium)", flex: "none", marginTop: 2 }} />
            <div>
              <b>{t("results.warnings")}</b>
              <ul>
                {report.warnings.map((w, i) => (
                  <li key={i} className="selectable">{lang === "en" ? w.en : w.ru}</li>
                ))}
              </ul>
            </div>
          </div>
        )}

        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === "secrets"} className={`tab${tab === "secrets" ? " active" : ""}`} onClick={() => setTab("secrets")}>
            <KeyRound size={16} /> {t("results.tab.secrets")} <span className="pill">{leakFindings.length}</span>
          </button>
          {configFindings.length > 0 && (
            <button role="tab" aria-selected={tab === "config"} className={`tab${tab === "config" ? " active" : ""}`} onClick={() => setTab("config")}>
              <ShieldAlert size={16} /> {t("results.tab.config")} <span className="pill">{configFindings.length}</span>
            </button>
          )}
          {codeFindings.length > 0 && (
            <button role="tab" aria-selected={tab === "code"} className={`tab${tab === "code" ? " active" : ""}`} onClick={() => setTab("code")}>
              <Code2 size={16} /> {t("results.tab.code")} <span className="pill">{codeFindings.length}</span>
            </button>
          )}
          <button role="tab" aria-selected={tab === "deps"} className={`tab${tab === "deps" ? " active" : ""}`} onClick={() => setTab("deps")}>
            <Package size={16} /> {t("results.tab.deps")}{" "}
            {depsFailed ? (
              <span className="pill" style={{ color: "var(--medium)" }}>!</span>
            ) : (
              <span className="pill">{vulns.length}</span>
            )}
          </button>
        </div>

        {tab === "deps" && !depsFailed && <p className="muted">{t("results.packageCounts", {
          n: vulns.length, m: vulns.reduce((s, v) => s + (v.advisories?.length || 1), 0),
        })}</p>}

        {(tab !== "deps" ? tabFindings.length : vulns.length) > 0 && (
          <div className="toolbar">
            <div className="search">
              <Search size={16} />
              <input className="input input-sm" placeholder={t("results.search")} value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            {tab === "secrets" && report.options.history && (
              <div className="segmented">
                {(["all", "current", "history"] as Where[]).map((w) => (
                  <button key={w} className={where === w ? "active" : ""} onClick={() => setWhere(w)}>
                    {t(`results.where.${w}`)}
                  </button>
                ))}
              </div>
            )}
          </div>
        )}

        {tab !== "deps" ? (
          tabFindings.length === 0 ? (
            <EmptyState good icon={<ShieldCheck size={30} />} title={t("results.none.secrets")} text={t("results.none.secrets.desc")} />
          ) : filteredFindings.length === 0 ? (
            <EmptyState icon={<Search size={26} />} title={t("results.nomatch")} />
          ) : (
            <>
              <table className="table">
                <thead>
                  <tr>
                    <th style={{ width: 110 }}>{t("results.col.severity")}</th>
                    <th>{t("results.col.finding")}</th>
                    <th>{t("results.col.location")}</th>
                    <th style={{ width: 210 }}>{t("results.col.commit")}</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.slice(0, limit).map((f) => (
                    <tr
                      key={`${f.fingerprint}|${f.line}|${f.column}|${f.commit?.id ?? ""}`}
                      className={`clickable${selected?.fingerprint === f.fingerprint && selected.line === f.line ? " selected" : ""}`}
                      onClick={() => { setSelectedVuln(null); setSelected(f); }}
                    >
                      <td><SeverityBadge severity={f.severity} /></td>
                      <td>
                        <div className="cell-title">
                          {findingTitle(f, lang)} {f.location === "historyOnly" && <span className="tag history">{t("results.historyTag")}</span>}
                          {f.gitStatus === "untracked" && <span className="tag" style={{ whiteSpace: "normal" }}>{t("results.untracked")}</span>}
                          {f.fromBinary && <span className="tag">{t("results.fromBinary")}</span>}
                          {f.inDocs && <span className="tag">{t("results.inDocs")}</span>}
                        </div>
                        <div className="cell-sub">{lang === "ru" ? f.advice : f.adviceEn}</div>
                        {(f.otherLocations?.length ?? 0) > 0 && <div className="cell-sub">{t("results.alsoIn", { n: f.otherLocations!.length })}</div>}
                        {(f.previousPaths?.length ?? 0) > 0 && <div className="cell-sub">{t("results.previously", { p: f.previousPaths!.join(", ") })}</div>}
                        {f.location === "historyOnly" && (f.reachableFrom?.length ?? 0) > 0 && (
                          <div className="cell-sub">{t("results.reachable", { r: f.reachableFrom!.map((r) => r.replace(/^refs\/(heads|tags|remotes)\//, "")).join(", ") })}</div>
                        )}
                      </td>
                      <td>
                        <div className="cell-path" title={f.file}>
                          {shortPath(f.file, 56)}
                          {f.fromBinary ? null : f.line > 0 ? <span className="muted">:{f.line}</span> : <span className="muted"> · {t("results.wholeFile")}</span>}
                        </div>
                        {f.maskedSecret && f.line > 0 && <div className="cell-secret">{f.maskedSecret}</div>}
                      </td>
                      <td>
                        {f.commit ? (
                          <>
                            <div className="mono">{f.commit.shortId}</div>
                            <div className="cell-sub cell-nowrap">{f.commit.author} · {formatDate(f.commit.time, lang, false)}</div>
                          </>
                        ) : report.stats.historyTruncated && f.location === "current" && f.gitStatus === "tracked" ? (
                          <span className="muted small">{t("results.commit.beforeDepth", { n: report.stats.commitsScanned.toLocaleString(lang) })}</span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filteredFindings.length > limit && (
                <div className="row" style={{ justifyContent: "center", marginTop: 14 }}>
                  <button className="btn" onClick={() => setLimit((l) => l + PAGE)}>
                    {t("results.showMore", { n: Math.min(PAGE, filteredFindings.length - limit) })}
                  </button>
                </div>
              )}
            </>
          )
        ) : !report.options.dependencies ? (
          <EmptyState icon={<Package size={28} />} title={t("results.deps.off")} />
        ) : vulns.length === 0 ? (
          depsWarning ? (
            <EmptyState icon={<ShieldAlert size={28} />} title={t("results.warnings")} text={lang === "en" ? depsWarning.en : depsWarning.ru} />
          ) : report.stats.packagesChecked === 0 ? (
            <EmptyState icon={<Package size={28} />} title={t("results.none.deps")} text={t("results.deps.nomanifest")} />
          ) : (
            <EmptyState good icon={<ShieldCheck size={30} />} title={t("results.none.deps")} text={t("results.none.deps.desc")} />
          )
        ) : filteredVulns.length === 0 ? (
          <EmptyState icon={<Search size={26} />} title={t("results.nomatch")} />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: 110 }}>{t("results.col.severity")}</th>
                <th style={{ width: "26%" }}>{t("results.col.package")}</th>
                <th>{t("results.col.vuln")}</th>
                <th style={{ width: 140 }}>{t("results.col.fix")}</th>
              </tr>
            </thead>
            <tbody>
              {filteredVulns.slice(0, limit).map((v) => (
                <tr key={v.fingerprint} className={`clickable${selectedVuln?.fingerprint === v.fingerprint ? " selected" : ""}`} onClick={() => { setSelected(null); setSelectedVuln(v); }}>
                  <td><SeverityBadge severity={v.severity} /></td>
                  <td>
                    <div className="cell-title">
                      {v.package} {v.scope === "dev" && <span className="tag" title={t("results.devExplanation")}>{t("results.devOnly")}</span>}
                      {v.scope === "fixture" && <span className="tag" title={t("results.fixtureExplanation")}>{t("results.fixture")}</span>}
                      {v.informational && <span className="tag" title={t("results.unmaintainedExplanation")}>{t("results.unmaintained")}</span>}
                      {v.confidence === "approximate" && <span className="tag">{t("results.approx")}</span>}
                    </div>
                    <div className="cell-sub"><span className="mono">{v.version}</span> · {v.ecosystem}</div>
                  </td>
                  <td>
                    <div className="cell-title">
                      {issueLine(v, lang) || v.summary}
                    </div>
                    <div className="cell-sub">
                      {t("results.advisoryCount", { n: v.advisories?.length || 1 })}
                      {v.cvss != null && <> · CVSS {v.cvss.toFixed(1)}</>}
                    </div>
                  </td>
                  <td>
                    {v.fixedIn ? <span className="mono">{v.fixedIn}</span> : <span className="muted">{t("results.noFix")}</span>}
                    {v.fixedIn && majorOf(v.version) !== majorOf(v.fixedIn) && <div><span className="tag">{t("results.major")}</span></div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {testFindings.length > 0 && (
        <details className="page-wide group-box">
          <summary>{t("results.tests")} ({testFindings.length})</summary>
          <p className="muted">{t("results.testsExplanation")}</p>
          <table className="table">
            <tbody>{testFindings.map((f) => (
              <tr key={`${f.fingerprint}:${f.line}:${f.column}`} className="clickable" onClick={() => { setSelectedVuln(null); setSelected(f); }}>
                <td style={{ width: 110 }}><SeverityBadge severity={f.severity} /></td>
                <td>{findingTitle(f, lang)}</td><td className="cell-path">{placeOf(f, t("results.wholeFile"))}</td><td className="cell-secret">{f.line > 0 ? f.maskedSecret : ""}</td>
              </tr>
            ))}</tbody>
          </table>
        </details>
      )}
      {(report.localSecrets?.length ?? 0) > 0 && (
        <details className="page-wide group-box">
          <summary>{t("results.localSecrets")} ({report.localSecrets?.length})</summary>
          <p className="muted">{t("results.localExplanation")}</p>
          <table className="table">
            <thead><tr><th>{t("results.col.finding")}</th><th>{t("results.col.location")}</th><th>{t("results.masked")}</th></tr></thead>
            <tbody>{report.localSecrets?.map((f) => (
              <tr key={`${f.fingerprint}:${f.line}:${f.column}`}>
                <td>{findingTitle(f, lang)}</td><td className="cell-path">{placeOf(f, t("results.wholeFile"))}</td><td className="cell-secret">{f.line > 0 ? f.maskedSecret : ""}</td>
              </tr>
            ))}</tbody>
          </table>
        </details>
      )}
    </div>
      {selected && <FindingDrawer key={`${selected.fingerprint}:${selected.line}`} docked report={report} finding={selected} onClose={() => setSelected(null)} />}
      {selectedVuln && <VulnDrawer key={selectedVuln.fingerprint} docked report={report} vuln={selectedVuln} onClose={() => setSelectedVuln(null)} />}
    </div>
  );
}
