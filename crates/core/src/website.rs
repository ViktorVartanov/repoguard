//! Проверка своего сайта после деплоя: заголовки безопасности, HTTPS, cookie, CORS и файлы,
//! которые не должны быть доступны снаружи (`/.env`, `/.git/`, карты исходников, бэкапы).
//!
//! Только безопасные GET-запросы к адресу, который указал пользователь, не больше ~25 штук,
//! без перебора, подбора паролей и атак. Ответы проверяются по содержимому, а не только по коду 200:
//! многие сайты отдают на любой адрес главную страницу (SPA), это не утечка.

use std::io::Read;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::Severity;
use crate::util::mask;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SiteIssue {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub title_ru: String,
    /// Что именно увидели: адрес, заголовок, имя cookie (значения секретов замаскированы)
    pub evidence: String,
    pub advice: String,
    pub advice_en: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SiteReport {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    pub issues: Vec<SiteIssue>,
    /// Что проверено и в порядке
    pub passed: Vec<String>,
    pub requests: usize,
}

impl SiteReport {
    pub fn worst(&self) -> Option<Severity> {
        self.issues.iter().map(|i| i.severity).max()
    }
}

/// Ответ сервера в том виде, который нужен проверкам (удобно подставлять в тестах).
#[derive(Debug, Clone, Default)]
pub struct Resp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn all(&self, name: &str) -> Vec<&str> {
        self.headers.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str()).collect()
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

fn issue(id: &str, severity: Severity, title: &str, title_ru: &str, evidence: impl Into<String>, ru: &str, en: &str) -> SiteIssue {
    SiteIssue {
        id: id.into(), severity, title: title.into(), title_ru: title_ru.into(), evidence: evidence.into(),
        advice: ru.into(), advice_en: en.into(),
    }
}

// ---------------------------------------------------------------- заголовки главной страницы

/// Проверка заголовков ответа главной страницы.
pub fn check_headers(https: bool, r: &Resp, passed: &mut Vec<String>) -> Vec<SiteIssue> {
    let mut out = Vec::new();
    let html = r.header("content-type").is_some_and(|c| c.contains("html"));
    if https {
        match r.header("strict-transport-security") {
            Some(v) if max_age(v) >= 15_552_000 => passed.push("HSTS".into()),
            Some(v) => out.push(issue("site-hsts-short", Severity::Low, "HSTS max-age is short", "HSTS действует слишком недолго",
                format!("Strict-Transport-Security: {v}"),
                "Браузер запоминает «только HTTPS» меньше чем на полгода. Поставь `max-age=31536000; includeSubDomains`.",
                "Browsers remember HTTPS-only for less than six months. Use `max-age=31536000; includeSubDomains`.")),
            None => out.push(issue("site-no-hsts", Severity::Low, "No HSTS header", "Нет заголовка HSTS", "Strict-Transport-Security",
                "Без HSTS первый заход по http:// можно перехватить в чужом Wi-Fi и подменить сайт. Добавь `Strict-Transport-Security: max-age=31536000; includeSubDomains`.",
                "Without HSTS the first http:// visit can be intercepted on public Wi-Fi. Add `Strict-Transport-Security: max-age=31536000; includeSubDomains`.")),
        }
    }
    if html {
        let csp = r.header("content-security-policy");
        match csp {
            Some(v) if v.contains("'unsafe-inline'") && v.contains("script-src") && !v.contains("nonce-") && !v.contains("'strict-dynamic'") =>
                out.push(issue("site-csp-unsafe-inline", Severity::Low, "CSP allows inline scripts", "CSP разрешает встроенные скрипты",
                    format!("Content-Security-Policy: {}", short(v)),
                    "`'unsafe-inline'` в script-src почти отключает защиту CSP от XSS. Используй nonce или hash для своих скриптов.",
                    "`'unsafe-inline'` in script-src mostly disables CSP's XSS protection. Use nonces or hashes for your scripts.")),
            Some(_) => passed.push("Content-Security-Policy".into()),
            None => out.push(issue("site-no-csp", Severity::Low, "No Content-Security-Policy", "Нет Content-Security-Policy", "Content-Security-Policy",
                "CSP ограничивает, откуда странице можно грузить скрипты, и смягчает XSS. Начни с `Content-Security-Policy: default-src 'self'; frame-ancestors 'self'` и добавь нужные домены.",
                "CSP limits where scripts may load from and softens XSS. Start with `Content-Security-Policy: default-src 'self'; frame-ancestors 'self'` and add the domains you need.")),
        }
        let frames = r.header("x-frame-options").is_some() || csp.is_some_and(|v| v.contains("frame-ancestors"));
        if frames {
            passed.push("X-Frame-Options / frame-ancestors".into());
        } else {
            out.push(issue("site-no-frame-protection", Severity::Low, "Page can be framed (clickjacking)", "Страницу можно встроить в чужой сайт",
                "X-Frame-Options", "Чужой сайт может показать твою страницу в невидимой рамке и заставить пользователя нажать кнопку (clickjacking). Добавь `X-Frame-Options: DENY` или `frame-ancestors 'self'` в CSP.",
                "Another site can show your page in an invisible frame and trick users into clicking (clickjacking). Add `X-Frame-Options: DENY` or `frame-ancestors 'self'` to the CSP."));
        }
    }
    match r.header("x-content-type-options") {
        Some(v) if v.eq_ignore_ascii_case("nosniff") => passed.push("X-Content-Type-Options".into()),
        _ => out.push(issue("site-no-nosniff", Severity::Low, "No X-Content-Type-Options: nosniff", "Нет X-Content-Type-Options: nosniff",
            "X-Content-Type-Options", "Без `nosniff` браузер может принять загруженный пользователем файл за скрипт. Добавь `X-Content-Type-Options: nosniff`.",
            "Without `nosniff` a browser may treat an uploaded file as a script. Add `X-Content-Type-Options: nosniff`.")),
    }
    for name in ["server", "x-powered-by", "x-aspnet-version"] {
        if let Some(v) = r.header(name) {
            if v.chars().any(|c| c.is_ascii_digit()) {
                out.push(issue("site-version-leak", Severity::Low, "Server software version disclosed", "Сервер называет свою версию",
                    format!("{name}: {v}"), "Заголовок раскрывает программу и её версию: так проще подобрать известную уязвимость. Убери версию (`server_tokens off`, `app.disable('x-powered-by')`).",
                    "The header reveals the software and its version, which makes known exploits easier to pick. Hide it (`server_tokens off`, `app.disable('x-powered-by')`)."));
            }
        }
    }
    out.extend(check_cookies(https, r));
    out
}

fn max_age(v: &str) -> u64 {
    v.split(';').find_map(|p| p.trim().strip_prefix("max-age=").and_then(|x| x.trim_matches('"').parse().ok())).unwrap_or(0)
}

fn short(s: &str) -> String {
    if s.chars().count() > 120 { format!("{}…", s.chars().take(120).collect::<String>()) } else { s.to_string() }
}

/// Cookie сессии без Secure/HttpOnly/SameSite.
pub fn check_cookies(https: bool, r: &Resp) -> Vec<SiteIssue> {
    let mut out = Vec::new();
    for c in r.all("set-cookie") {
        let name = c.split('=').next().unwrap_or("").trim();
        let lower = c.to_ascii_lowercase();
        let attrs: Vec<&str> = lower.split(';').skip(1).map(str::trim).collect();
        let n = name.to_ascii_lowercase();
        let session = ["sess", "sid", "auth", "token", "jwt", "login", "remember", "connect.sid", "csrf"].iter().any(|w| n.contains(w));
        if !session {
            continue;
        }
        let mut missing = Vec::new();
        if https && !attrs.contains(&"secure") { missing.push("Secure"); }
        if !attrs.contains(&"httponly") && !n.contains("csrf") && !n.contains("xsrf") { missing.push("HttpOnly"); }
        if !attrs.iter().any(|a| a.starts_with("samesite")) { missing.push("SameSite"); }
        if !missing.is_empty() {
            out.push(issue("site-cookie-flags", Severity::Medium, "Session cookie without protective flags", "Cookie сессии без защитных флагов",
                format!("{name}: нет {}", missing.join(", ")),
                "Cookie входа без `Secure` уходит по незашифрованному http, без `HttpOnly` её крадёт любой XSS, без `SameSite` её отправляют запросы с чужих сайтов (CSRF). Поставь `Secure; HttpOnly; SameSite=Lax`.",
                "A login cookie without `Secure` travels over plain http, without `HttpOnly` any XSS can steal it, and without `SameSite` other sites' requests carry it (CSRF). Set `Secure; HttpOnly; SameSite=Lax`."));
        }
    }
    out
}

/// CORS: сайт возвращает чужой Origin обратно и разрешает cookie.
pub fn check_cors(r: &Resp, origin: &str) -> Option<SiteIssue> {
    let allow = r.header("access-control-allow-origin")?;
    let creds = r.header("access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
    if allow == origin && creds {
        return Some(issue("site-cors-reflect", Severity::High, "CORS trusts any website with cookies", "CORS доверяет любому сайту вместе с cookie",
            format!("Access-Control-Allow-Origin: {allow}; Access-Control-Allow-Credentials: true"),
            "Сервер разрешает запросы с cookie пользователя с любого сайта: чужая страница может читать его данные из твоего API. Разрешай только свои домены из списка.",
            "The server lets any website make requests with the user's cookies, so a foreign page can read their data from your API. Allow only your own domains."));
    }
    if allow == "null" && creds {
        return Some(issue("site-cors-null", Severity::Medium, "CORS trusts the null origin", "CORS доверяет origin null",
            "Access-Control-Allow-Origin: null", "Origin `null` можно получить из песочницы iframe на любом сайте. Убери `null` из списка разрешённых.",
            "A `null` origin can be produced by a sandboxed iframe on any site. Remove `null` from the allowlist."));
    }
    None
}

// ---------------------------------------------------------------- файлы, которых не должно быть снаружи

pub struct Probe {
    pub path: &'static str,
    id: &'static str,
    severity: Severity,
    title: &'static str,
    title_ru: &'static str,
    ru: &'static str,
    en: &'static str,
    /// Ответ действительно похож на этот файл (а не на страницу 404 или главную SPA)
    looks_like: fn(&Resp) -> bool,
}

fn not_html(r: &Resp) -> bool {
    let t = r.text();
    let head = t.trim_start().get(..200.min(t.trim_start().len())).unwrap_or("").to_ascii_lowercase();
    !head.starts_with("<!doctype") && !head.starts_with("<html") && !head.contains("<head")
}

fn env_file(r: &Resp) -> bool {
    not_html(r) && r.text().lines().filter(|l| {
        let l = l.trim();
        l.split_once('=').is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
    }).count() >= 2
}

fn git_head(r: &Resp) -> bool {
    r.text().trim_start().starts_with("ref: refs/") || (r.body.len() >= 40 && r.text().trim().chars().take(40).all(|c| c.is_ascii_hexdigit()))
}

fn git_config(r: &Resp) -> bool {
    not_html(r) && r.text().contains("[core]")
}

fn ds_store(r: &Resp) -> bool {
    r.body.len() > 8 && &r.body[4..8] == b"Bud1"
}

fn archive(r: &Resp) -> bool {
    r.body.starts_with(b"PK\x03\x04") || r.body.starts_with(b"\x1f\x8b") || r.body.starts_with(b"7z\xbc\xaf")
}

fn sql_dump(r: &Resp) -> bool {
    let t = r.text();
    not_html(r) && (t.contains("CREATE TABLE") || t.contains("INSERT INTO") || t.contains("-- MySQL dump") || t.contains("PostgreSQL database dump"))
}

fn phpinfo(r: &Resp) -> bool {
    let t = r.text();
    t.contains("phpinfo()") || t.contains("PHP Version") && t.contains("PHP License")
}

fn server_status(r: &Resp) -> bool {
    r.text().contains("Apache Server Status") || r.text().contains("Server Version:") && r.text().contains("Total accesses")
}

fn json_config(r: &Resp) -> bool {
    let t = r.text();
    not_html(r) && t.trim_start().starts_with('{') && ["password", "secret", "api_key", "apikey", "private_key", "token"].iter().any(|w| t.to_ascii_lowercase().contains(w))
}

pub static PROBES: &[Probe] = &[
    Probe { path: "/.env", id: "site-exposed-env", severity: Severity::Critical, title: "The .env file is publicly downloadable", title_ru: "Файл .env скачивается из интернета",
        ru: "Файл с ключами и паролями лежит в папке сайта и отдаётся любому. Сразу смени все ключи из него, убери файл из публичной папки и запрети отдачу скрытых файлов на сервере.",
        en: "The file with keys and passwords sits in the web root and is served to anyone. Rotate every key in it right away, remove it from the public folder and block hidden files on the server.",
        looks_like: env_file },
    Probe { path: "/.env.production", id: "site-exposed-env", severity: Severity::Critical, title: "The .env file is publicly downloadable", title_ru: "Файл .env скачивается из интернета",
        ru: "Файл с ключами и паролями лежит в папке сайта и отдаётся любому. Сразу смени все ключи из него и убери файл из публичной папки.",
        en: "The file with keys and passwords is served to anyone. Rotate every key in it right away and remove it from the public folder.",
        looks_like: env_file },
    Probe { path: "/.git/HEAD", id: "site-exposed-git", severity: Severity::Critical, title: "The .git folder is publicly accessible", title_ru: "Папка .git доступна из интернета",
        ru: "Через папку .git можно скачать весь исходный код и всю историю коммитов, включая удалённые секреты. Запрети доступ к `/.git` на сервере и смени ключи, которые когда-либо были в репозитории.",
        en: "The .git folder lets anyone download the whole source code and commit history, including removed secrets. Block `/.git` on the server and rotate any key that was ever in the repository.",
        looks_like: git_head },
    Probe { path: "/.git/config", id: "site-exposed-git", severity: Severity::Critical, title: "The .git folder is publicly accessible", title_ru: "Папка .git доступна из интернета",
        ru: "Через папку .git можно скачать весь исходный код и историю. Запрети доступ к `/.git` на сервере.",
        en: "The .git folder lets anyone download the source code and history. Block `/.git` on the server.",
        looks_like: git_config },
    Probe { path: "/.DS_Store", id: "site-exposed-ds-store", severity: Severity::Low, title: "macOS .DS_Store file is public", title_ru: "Файл .DS_Store доступен из интернета",
        ru: "Файл .DS_Store содержит список файлов папки, в том числе скрытых: по нему находят бэкапы и служебные файлы. Удали его с сервера.",
        en: ".DS_Store lists the folder's files, including hidden ones, which helps find backups and internal files. Delete it from the server.",
        looks_like: ds_store },
    Probe { path: "/backup.zip", id: "site-exposed-backup", severity: Severity::High, title: "Site backup is publicly downloadable", title_ru: "Бэкап сайта скачивается из интернета",
        ru: "Архив с копией сайта доступен любому: в нём код, конфиги и часто пароли. Убери архив из публичной папки и смени пароли из конфигов.",
        en: "A site backup archive is downloadable by anyone: it holds code, configs and often passwords. Remove it from the public folder and rotate config passwords.",
        looks_like: archive },
    Probe { path: "/backup.sql", id: "site-exposed-backup", severity: Severity::Critical, title: "Database dump is publicly downloadable", title_ru: "Дамп базы скачивается из интернета",
        ru: "Дамп базы данных доступен любому: это все данные пользователей. Немедленно удали файл и проверь логи сервера, кто его скачивал.",
        en: "A database dump is downloadable by anyone: that's all user data. Delete it immediately and check server logs for downloads.",
        looks_like: sql_dump },
    Probe { path: "/dump.sql", id: "site-exposed-backup", severity: Severity::Critical, title: "Database dump is publicly downloadable", title_ru: "Дамп базы скачивается из интернета",
        ru: "Дамп базы данных доступен любому. Немедленно удали файл и проверь логи сервера.",
        en: "A database dump is downloadable by anyone. Delete it immediately and check server logs.",
        looks_like: sql_dump },
    Probe { path: "/phpinfo.php", id: "site-exposed-phpinfo", severity: Severity::Medium, title: "phpinfo() page is public", title_ru: "Страница phpinfo() открыта",
        ru: "phpinfo показывает версии, пути и переменные окружения сервера (иногда с ключами). Удали файл.",
        en: "phpinfo shows server versions, paths and environment variables (sometimes keys). Delete the file.",
        looks_like: phpinfo },
    Probe { path: "/server-status", id: "site-exposed-status", severity: Severity::Medium, title: "Apache server-status is public", title_ru: "Страница server-status открыта",
        ru: "server-status показывает, кто и какие адреса сейчас открывает (включая токены в ссылках). Ограничь доступ к ней адресом 127.0.0.1.",
        en: "server-status shows who is requesting which URLs right now (tokens in links included). Restrict it to 127.0.0.1.",
        looks_like: server_status },
    Probe { path: "/config.json", id: "site-exposed-config", severity: Severity::High, title: "Config file with secrets is public", title_ru: "Конфиг с секретами доступен из интернета",
        ru: "Файл настроек со словами password/secret/token отдаётся любому. Убери его из публичной папки и смени ключи.",
        en: "A config file mentioning password/secret/token is served to anyone. Remove it from the public folder and rotate the keys.",
        looks_like: json_config },
];

/// Проверка одного «опасного» адреса по ответу.
pub fn check_probe(p: &Probe, url: &str, r: &Resp) -> Option<SiteIssue> {
    if r.status != 200 || r.body.is_empty() || !(p.looks_like)(r) {
        return None;
    }
    // Значения из .env и конфигов в отчёт не попадают: только имена переменных
    let evidence = if p.id == "site-exposed-env" {
        let names: Vec<String> = r.text().lines().filter_map(|l| l.split_once('=')).map(|(k, v)| format!("{}={}", k.trim(), mask(v.trim())))
            .take(5).collect();
        format!("{url} ({})", names.join(", "))
    } else {
        url.to_string()
    };
    Some(issue(p.id, p.severity, p.title, p.title_ru, evidence, p.ru, p.en))
}

/// Ссылки на скрипты страницы, для которых проверим карты исходников (.map).
pub fn script_urls(html: &str, base: &str) -> Vec<String> {
    let re = regex::Regex::new(r#"<script[^>]+src=["']([^"']+\.js)(?:\?[^"']*)?["']"#).expect("script re");
    let mut out: Vec<String> = re.captures_iter(html).filter_map(|c| resolve(base, &c[1])).filter(|u| same_host(base, u)).collect();
    out.dedup();
    out.truncate(5);
    out
}

pub fn sourcemap(r: &Resp) -> bool {
    let t = r.text();
    not_html(r) && t.contains("\"mappings\"") && t.contains("\"sources\"")
}

fn host_of(url: &str) -> &str {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    rest.split(['/', '?', '#']).next().unwrap_or(rest)
}

fn same_host(a: &str, b: &str) -> bool {
    host_of(a).eq_ignore_ascii_case(host_of(b))
}

/// Абсолютный адрес из ссылки на странице.
pub fn resolve(base: &str, link: &str) -> Option<String> {
    if link.starts_with("http://") || link.starts_with("https://") {
        return Some(link.to_string());
    }
    let scheme = base.split_once("://")?.0;
    if let Some(rest) = link.strip_prefix("//") {
        return Some(format!("{scheme}://{rest}"));
    }
    let origin = format!("{scheme}://{}", host_of(base));
    if link.starts_with('/') {
        return Some(format!("{origin}{link}"));
    }
    let path = base.split_once("://")?.1;
    let dir = path.find('/').map(|i| &path[i..]).unwrap_or("/");
    let dir = &dir[..dir.rfind('/').map(|i| i + 1).unwrap_or(dir.len())];
    Some(format!("{origin}{dir}{link}"))
}

/// Нормализовать адрес, который ввёл пользователь: `example.com` → `https://example.com/`.
pub fn normalize(input: &str) -> anyhow::Result<String> {
    let t = input.trim();
    let url = if t.starts_with("http://") || t.starts_with("https://") { t.to_string() } else { format!("https://{t}") };
    let host = host_of(&url);
    if host.is_empty() || host.contains(' ') || !host.contains('.') && !host.starts_with("localhost") && !host.starts_with("127.") {
        anyhow::bail!("это не похоже на адрес сайта: {input}");
    }
    Ok(if url[url.find("://").unwrap_or(0) + 3..].contains('/') { url } else { format!("{url}/") })
}

// ---------------------------------------------------------------- сеть

const BODY_LIMIT: u64 = 512 * 1024;
const EVIL_ORIGIN: &str = "https://repoguard-cors-check.example";

struct Client {
    agent: ureq::Agent,
    requests: usize,
}

impl Client {
    fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            .user_agent(concat!("RepoGuard-SiteCheck/", env!("CARGO_PKG_VERSION"), " (owner self-check)"))
            .proxy(ureq::Proxy::try_from_env())
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
            .build();
        Self { agent: config.into(), requests: 0 }
    }

    fn get(&mut self, url: &str, origin: Option<&str>) -> anyhow::Result<Resp> {
        self.requests += 1;
        // Небольшая пауза: проверка не должна выглядеть как нагрузка на сайт
        if self.requests > 1 {
            std::thread::sleep(Duration::from_millis(120));
        }
        let mut req = self.agent.get(url);
        if let Some(o) = origin {
            req = req.header("Origin", o);
        }
        let mut resp = req.call()?;
        let status = resp.status().as_u16();
        let headers = resp.headers().iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let mut body = Vec::new();
        let _ = resp.body_mut().as_reader().take(BODY_LIMIT).read_to_end(&mut body);
        Ok(Resp { status, headers, body })
    }

    /// GET со следованием за перенаправлениями (до 5), только в пределах того же сайта.
    fn follow(&mut self, url: &str) -> anyhow::Result<(String, Resp)> {
        let mut current = url.to_string();
        for _ in 0..5 {
            let r = self.get(&current, None)?;
            if (300..400).contains(&r.status) {
                if let Some(next) = r.header("location").and_then(|l| resolve(&current, l)) {
                    current = next;
                    continue;
                }
            }
            return Ok((current, r));
        }
        anyhow::bail!("слишком много перенаправлений: {url}")
    }
}

/// Проверить сайт. `input` — адрес, который ввёл владелец сайта.
pub fn check_site(input: &str) -> anyhow::Result<SiteReport> {
    let url = normalize(input)?;
    let mut c = Client::new();
    let mut issues = Vec::new();
    let mut passed = Vec::new();
    let https = url.starts_with("https://");

    let (final_url, main) = match c.follow(&url) {
        Ok(x) => x,
        Err(e) if https => {
            // HTTPS не отвечает — пробуем http, чтобы сказать, что сайт без шифрования
            let http = url.replacen("https://", "http://", 1);
            let (f, r) = c.follow(&http).map_err(|_| e)?;
            issues.push(issue("site-no-https", Severity::High, "Site does not work over HTTPS", "Сайт не работает по HTTPS", &http,
                "Сайт открывается только по http: пароли и cookie передаются открытым текстом. Подключи бесплатный сертификат (Let's Encrypt, Cloudflare).",
                "The site only works over http: passwords and cookies travel in plain text. Add a free certificate (Let's Encrypt, Cloudflare)."));
            (f, r)
        }
        Err(e) => return Err(e),
    };
    let final_https = final_url.starts_with("https://");
    if !https && !final_https && issues.is_empty() {
        issues.push(issue("site-no-https", Severity::High, "Site does not work over HTTPS", "Сайт не работает по HTTPS", &final_url,
            "Сайт открывается по http без перехода на https: пароли и cookie передаются открытым текстом. Подключи сертификат и перенаправление на https.",
            "The site is served over http without redirecting to https: passwords and cookies travel in plain text. Add a certificate and an https redirect."));
    }
    issues.extend(check_headers(final_https, &main, &mut passed));

    // http:// должен перенаправлять на https://
    if final_https {
        let http = final_url.replacen("https://", "http://", 1);
        if let Ok(r) = c.get(&http, None) {
            let to_https = (300..400).contains(&r.status) && r.header("location").is_some_and(|l| l.starts_with("https://"));
            if to_https {
                passed.push("http → https".into());
            } else if r.status == 200 {
                issues.push(issue("site-no-https-redirect", Severity::Medium, "http:// does not redirect to https://", "http:// не перенаправляет на https://", &http,
                    "Сайт отвечает и по http без перехода на https: пользователь, набравший адрес без https, работает без шифрования. Включи перенаправление 301 на https.",
                    "The site also answers over http without redirecting, so users who type the address without https are unencrypted. Add a 301 redirect to https."));
            }
        }
    }

    // CORS: тот же адрес с чужим Origin
    if let Ok(r) = c.get(&final_url, Some(EVIL_ORIGIN)) {
        match check_cors(&r, EVIL_ORIGIN) {
            Some(i) => issues.push(i),
            None => passed.push("CORS".into()),
        }
    }

    // Служебные файлы
    let origin = format!("{}://{}", if final_https { "https" } else { "http" }, host_of(&final_url));
    let mut seen = std::collections::HashSet::new();
    for p in PROBES {
        if seen.contains(p.id) && p.severity < Severity::Critical {
            continue;
        }
        let u = format!("{origin}{}", p.path);
        let Ok(r) = c.get(&u, None) else { continue };
        if let Some(i) = check_probe(p, &u, &r) {
            if seen.insert(p.id) {
                issues.push(i);
            }
        }
    }
    if !issues.iter().any(|i| i.id.starts_with("site-exposed")) {
        passed.push(".env, .git, бэкапы и служебные страницы закрыты".into());
    }

    // Карты исходников: по ним восстанавливается исходный код фронтенда (и ключи в нём)
    let html = main.text();
    let mut maps = Vec::new();
    for js in script_urls(&html, &final_url) {
        let map = format!("{js}.map");
        if let Ok(r) = c.get(&map, None) {
            if r.status == 200 && sourcemap(&r) {
                maps.push(map);
            }
        }
    }
    if !maps.is_empty() {
        issues.push(issue("site-sourcemaps", Severity::Medium, "Source maps are public", "Карты исходников доступны всем", maps.join(", "),
            "Файлы .map восстанавливают исходный код фронтенда с комментариями и иногда с ключами. Отключи их в продакшен-сборке (`productionBrowserSourceMaps: false`, `build.sourcemap: false`) или не выкладывай .map на сервер.",
            "The .map files rebuild the frontend source code with comments and sometimes keys. Disable them in production builds (`productionBrowserSourceMaps: false`, `build.sourcemap: false`) or don't deploy .map files."));
    }

    issues.sort_by_key(|a| std::cmp::Reverse(a.severity));
    Ok(SiteReport { url, final_url, status: main.status, issues, passed, requests: c.requests })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(normalize("example.com").unwrap(), "https://example.com/");
        assert_eq!(normalize("http://example.com/app").unwrap(), "http://example.com/app");
        assert!(normalize("not a site").is_err());
        assert_eq!(resolve("https://a.com/x/y.html", "/s.js").unwrap(), "https://a.com/s.js");
        assert_eq!(resolve("https://a.com/x/y.html", "s.js").unwrap(), "https://a.com/x/s.js");
        assert_eq!(resolve("https://a.com/", "//cdn.com/s.js").unwrap(), "https://cdn.com/s.js");
        assert_eq!(max_age("max-age=31536000; includeSubDomains"), 31_536_000);
    }
}
