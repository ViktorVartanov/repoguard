//! Пароли и ключи, записанные как «имя = значение».
//!
//! Форматы: JSON, XML (элементы и атрибуты), YAML, INI, .properties, .env, shell,
//! PHP (`define()`, массивы, `$переменные`), JS/TS-объекты, присваивания в Python/Ruby/Go/Java
//! и вызовы `.login("user", "password")`.
//!
//! Имя поля разбирается на слова (`_`, `-`, camelCase): `sshUserPassword`, `DB_PASSWORD`,
//! `_authToken`, `AUTH_KEY`. Значение проверяется на плейсхолдеры, переменные окружения,
//! пути к файлам и т.п. В коде значение берётся только из строкового литерала — так
//! `password: string` (тип) или `password = req.body.password` не считаются находкой.

use std::sync::LazyLock;

use regex::Regex;

use crate::util::shannon_entropy;

pub const PASSWORD: &str = "repoguard-hardcoded-password";
pub const SECRET: &str = "repoguard-hardcoded-secret";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Password,
    Secret,
}

impl Kind {
    pub fn rule_id(self) -> &'static str {
        match self {
            Kind::Password => PASSWORD,
            Kind::Secret => SECRET,
        }
    }
}

/// Найденное значение: байтовое смещение начала значения в тексте и само значение.
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: &'static str,
    pub start: usize,
    pub value: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileKind {
    /// Конфиги: значение может быть без кавычек (`Password=abc`, `password: abc`)
    Config,
    /// Код: только строковые литералы
    Code,
}

/// `name = value`, `name: value`, `"name": "value"`, `name="value"` (XML-атрибут), `'name' => 'value'`.
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?m)(?:^|[^A-Za-z0-9_$.])\$?["'`]?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,80})["'`]?[ \t]*(?P<sep>=>|:=|==|=|::|:)[ \t]*"#,
        r#"(?:"(?P<dq>(?:[^"\\\r\n]|\\.)*)"|'(?P<sq>(?:[^'\\\r\n]|\\.)*)'|`(?P<bq>[^`\r\n]*)`|(?P<bare>[^\s"'`,;#{}\[\]()]+))"#,
    ))
    .expect("ASSIGN")
});

/// PHP: `define('DB_PASSWORD', 'value')`
static DEFINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"define\(\s*['"](?P<name>[A-Za-z_][A-Za-z0-9_]*)['"]\s*,\s*(?:'(?P<sq>(?:[^'\\\r\n]|\\.)*)'|"(?P<dq>(?:[^"\\\r\n]|\\.)*)")"#)
        .expect("DEFINE")
});

/// XML-элемент: `<Pass encoding="base64">value</Pass>`
static XML_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"<(?P<name>[A-Za-z_][\w.:-]{0,60})(?:\s[^<>]*)?>(?P<val>[^<>\r\n]+)</(?P<close>[A-Za-z_][\w.:-]{0,60})>")
        .expect("XML_ELEMENT")
});

/// Без разделителя, как в .netrc и .esmtprc: `password pass123`, `password "x"`
static SPACED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)(?:^|[ \t])(?P<name>password|passwd|passphrase)[ \t]+(?:"(?P<dq>[^"\r\n]*)"|(?P<bare>[^\s"=:]\S*))"#).expect("SPACED")
});

/// Пароль вторым аргументом входа: `conn.login('user@example.com', 'value', …)`
static LOGIN_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\.(?:login|logIn|log_in|signIn|sign_in|signin|authenticate|auth)\s*\(\s*(?:'[^'\r\n]{1,100}'|"[^"\r\n]{1,100}")\s*,\s*"#,
        r#"(?:'(?P<sq>[^'\r\n]+)'|"(?P<dq>[^"\r\n]+)")"#,
    ))
    .expect("LOGIN_CALL")
});

/// Слова в файле, без которых искать нечего (быстрый фильтр).
const KEYWORDS: &[&str] = &["pass", "pwd", "secret", "token", "key", "auth", "credential", "login", "signin", "salt"];

pub fn scan(path: &str, content: &str) -> Vec<Hit> {
    let Some(kind) = file_kind(path) else { return Vec::new() };
    let lower = content.to_ascii_lowercase();
    if !KEYWORDS.iter().any(|k| lower.contains(k)) && !path.ends_with("pgpass") {
        return Vec::new();
    }

    let strict = is_live_config(path, content);
    let mut hits = Vec::new();
    for c in ASSIGN.captures_iter(content) {
        let sep = &c["sep"];
        // Сравнения (`==`) и пути (`std::`) — не присваивание
        if sep == "==" || sep == "::" {
            continue;
        }
        let value = c.name("dq").or_else(|| c.name("sq")).or_else(|| c.name("bq"));
        let (m, quoted) = match (value, c.name("bare")) {
            (Some(m), _) => (m, true),
            (None, Some(m)) => (m, false),
            _ => continue,
        };
        if !quoted && kind == FileKind::Code {
            continue;
        }
        // В коде значение с пробелами обычно SQL, сообщение или шаблон, а не пароль.
        // Соли WordPress (`'MW1x(>M%0Vl 2(#o0|…'`) тоже с пробелами, но это не текст.
        if kind == FileKind::Code && !strict && looks_like_text(m.as_str().trim()) {
            continue;
        }
        // ${NAME:?message} и ${NAME:-default} в shell/compose — подстановка, имя внутри неё
        let name_at = c.name("name").expect("name").start();
        if content[..name_at].ends_with("${") {
            continue;
        }
        // Пример в doctest: >>> token = '...'
        let line_start = content[..name_at].rfind('\n').map_or(0, |i| i + 1);
        let head = content[line_start..name_at].trim_start();
        if head.starts_with(">>>") || head.starts_with("... ") {
            continue;
        }
        push(&mut hits, &c["name"], m.start(), m.as_str(), None, strict);
    }
    for c in DEFINE.captures_iter(content) {
        if let Some(m) = c.name("sq").or_else(|| c.name("dq")) {
            push(&mut hits, &c["name"], m.start(), m.as_str(), None, strict);
        }
    }
    for c in XML_ELEMENT.captures_iter(content) {
        if c["name"] == c["close"] {
            let m = c.name("val").expect("val");
            push(&mut hits, &c["name"], m.start(), m.as_str(), None, strict);
        }
    }
    for c in LOGIN_CALL.captures_iter(content) {
        if let Some(m) = c.name("sq").or_else(|| c.name("dq")) {
            push(&mut hits, "password", m.start(), m.as_str(), Some(Kind::Password), strict);
        }
    }
    if strict {
        // «password значение» без знака равенства — только в файлах этого формата,
        // иначе комментарий «# password for the db» дал бы находку «for»
        const SPACED_FILES: &[&str] = &[".netrc", "_netrc", ".esmtprc", ".fetchmailrc", ".msmtprc"];
        let file_name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
        if SPACED_FILES.contains(&file_name.as_str()) {
            for c in SPACED.captures_iter(content) {
                let Some(m) = c.name("dq").or_else(|| c.name("bare")) else { continue };
                let line_start = content[..m.start()].rfind('\n').map_or(0, |i| i + 1);
                if content[line_start..].trim_start().starts_with('#') {
                    continue;
                }
                push(&mut hits, &c["name"], m.start(), m.as_str(), Some(Kind::Password), strict);
            }
        }
        // .pgpass: host:port:database:user:password
        if path.rsplit('/').next().is_some_and(|n| n.eq_ignore_ascii_case(".pgpass") || n.eq_ignore_ascii_case("pgpass.conf")) {
            let mut offset = 0;
            for line in content.split_inclusive('\n') {
                let text = line.trim_end_matches(['\r', '\n']);
                if !text.trim_start().starts_with('#') {
                    if let Some(pos) = nth_unescaped_colon(text, 4) {
                        push(&mut hits, "password", offset + pos + 1, &text[pos + 1..], Some(Kind::Password), strict);
                    }
                }
                offset += line.len();
            }
        }
    }

    hits.sort_by_key(|h| h.start);
    hits.dedup_by_key(|h| h.start);
    hits
}

fn push(hits: &mut Vec<Hit>, name: &str, start: usize, raw: &str, forced: Option<Kind>, strict: bool) {
    let words = words(name);
    let mut kind = forced.or_else(|| classify(&words));
    // Сохранённые пароли браузера: encryptedUsername расшифровывается тем же key4.db
    if kind.is_none() && strict && words.first().is_some_and(|w| w == "encrypted") {
        kind = Some(Kind::Secret);
    }
    let Some(kind) = kind else { return };
    let value = raw.trim();
    let ok = if strict { plausible_strict(value, kind) } else { plausible(value, kind, name, &words) };
    if !ok {
        return;
    }
    let start = start + (raw.len() - raw.trim_start().len());
    hits.push(Hit { rule: kind.rule_id(), start, value: value.to_string(), name: name.to_string() });
}

/// «Живой» конфиг: хранилище паролей приложения (.netrc, .pgpass, filezilla, wp-config,
/// .env) или профиль shell. Здесь значение настоящее, даже если это `admin` или `password`:
/// шаблонов таких файлов не бывает, а заглушки в них никто не пишет.
fn is_live_config(path: &str, content: &str) -> bool {
    const SHELL_PROFILES: &[&str] = &[".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".zprofile", ".zshenv"];
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    SHELL_PROFILES.contains(&name.as_str())
        || crate::dangerous::find(path, Some(content)).is_some_and(|d| d.id != "repoguard-database-dump")
}

/// Обычный текст или шаблон строки: «Enter your password», `ALTER USER %(user)s …`.
fn looks_like_text(v: &str) -> bool {
    if !v.contains(char::is_whitespace) {
        return false;
    }
    if v.contains("%(") || v.contains("%s") || v.contains("{{") || v.contains("${") {
        return true;
    }
    let letters = v.chars().filter(|c| c.is_alphabetic() || c.is_whitespace()).count();
    letters * 100 >= v.chars().count() * 85
}

/// Байтовая позиция n-го двоеточия, не экранированного `\`.
fn nth_unescaped_colon(text: &str, n: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut seen = 0;
    for i in 0..b.len() {
        if b[i] == b':' && (i == 0 || b[i - 1] != b'\\') {
            seen += 1;
            if seen == n {
                return Some(i);
            }
        }
    }
    None
}

fn file_kind(path: &str) -> Option<FileKind> {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    if crate::detect::is_test_path(&lower) {
        return None; // в тестах и фикстурах пароли фейковые по определению
    }
    let slashed = format!("/{lower}");
    if ["/locales/", "/locale/", "/i18n/", "/lang/", "/translations/", "/l10n/"].iter().any(|d| slashed.contains(d)) {
        return None; // переводы: «password»: «Пароль»
    }
    if slashed.starts_with("/docs/") || slashed.starts_with("/doc/") || slashed.starts_with("/documentation/") {
        return None; // документация: примеры конфигов с выдуманными паролями
    }
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    if name.ends_with(".min.js") || name.ends_with(".min.css") || name.ends_with(".d.ts") {
        return None;
    }
    // Шаблоны конфигов: .env.example, config.sample.yml, wp-config-sample.php
    if name.split(['.', '-', '_']).any(|p| ["example", "examples", "sample", "template", "tmpl", "tpl", "dist"].contains(&p)) {
        return None;
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    const SKIP: &[&str] = &["md", "markdown", "rst", "adoc", "asciidoc", "lock", "sum", "map", "svg", "snap", "po", "pot", "csv", "tsv", "log"];
    if SKIP.contains(&ext) {
        return None;
    }
    const CONFIG: &[&str] = &[
        "ini", "cfg", "conf", "config", "cnf", "properties", "prop", "env", "yaml", "yml", "toml", "xml", "json", "json5",
        "plist", "sh", "bash", "zsh", "fish", "rc", "tfvars", "hcl", "tf", "service", "desktop",
    ];
    let dotfile = name.starts_with('.') && !name[1..].contains('.');
    if dotfile || name.starts_with(".env") || !name.contains('.') || CONFIG.contains(&ext) {
        Some(FileKind::Config)
    } else {
        Some(FileKind::Code)
    }
}

/// `sshUserPassword` → [ssh, user, password]; `AUTH_KEY` → [auth, key]; `APIKey` → [api, key].
/// Берём последний сегмент пути имени: `spring.datasource.password` → password.
pub fn words(name: &str) -> Vec<String> {
    let last = name.rsplit(['.', '/']).next().unwrap_or(name);
    let chars: Vec<char> = last.chars().collect();
    let mut out = Vec::new();
    let mut cur = String::new();
    for (i, &c) in chars.iter().enumerate() {
        if c == '_' || c == '-' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        if c.is_ascii_uppercase() && !cur.is_empty() {
            let prev = chars[i - 1];
            let next_lower = chars.get(i + 1).is_some_and(|n| n.is_ascii_lowercase());
            if prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_lower) {
                out.push(std::mem::take(&mut cur));
            }
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.into_iter()
        .map(|w| w.trim_end_matches(|c: char| c.is_ascii_digit()).to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

const PASSWORD_WORDS: &[&str] = &["password", "passwd", "pwd", "pass", "passphrase", "passcode", "passwort", "pword"];
const SECRET_WORDS: &[&str] = &[
    "secret", "token", "apikey", "privatekey", "secretkey", "accesskey", "authkey", "authtoken", "accesstoken", "apitoken",
    "apisecret", "clientsecret", "credential", "credentials", "salt",
];
/// `<слово>_key` — секрет; `public_key`, `site_key`, `client_key`, `anon_key` — нет.
const KEY_PREFIXES: &[&str] = &[
    "api", "access", "secret", "private", "auth", "encryption", "encrypt", "signing", "sign", "master", "app", "session",
    "account", "crypt", "cipher", "hmac", "jwt", "nonce",
];

pub fn classify(words: &[String]) -> Option<Kind> {
    let last = words.last()?.as_str();
    let prev = words.len().checked_sub(2).map(|i| words[i].as_str());
    if PASSWORD_WORDS.contains(&last) {
        return Some(Kind::Password);
    }
    if SECRET_WORDS.contains(&last) {
        return Some(Kind::Secret);
    }
    if last == "key" && prev.is_some_and(|p| KEY_PREFIXES.contains(&p)) {
        return Some(Kind::Secret);
    }
    // WordPress: LOGGED_IN_KEY
    if last == "key" && prev == Some("in") && words.len() >= 3 && words[words.len() - 3] == "logged" {
        return Some(Kind::Secret);
    }
    // Rails: secret_key_base
    if last == "base" && words.len() >= 3 && words[words.len() - 3] == "secret" && prev == Some("key") {
        return Some(Kind::Secret);
    }
    if words.len() == 1 {
        // npm `_auth`, docker `"auth"`
        if last == "auth" {
            return Some(Kind::Secret);
        }
        // Слитные имена: dbpasswd, adminpassword, clientsecret, csrftoken
        for (suffix, kind) in [
            ("password", Kind::Password),
            ("passwd", Kind::Password),
            ("secret", Kind::Secret),
            ("token", Kind::Secret),
            ("apikey", Kind::Secret),
            ("secretkey", Kind::Secret),
            ("privatekey", Kind::Secret),
            ("accesskey", Kind::Secret),
        ] {
            if last.len() > suffix.len() && last.ends_with(suffix) {
                return Some(kind);
            }
        }
        if last.len() > 3 && last.len() <= 8 && last.ends_with("pwd") {
            return Some(Kind::Password);
        }
    }
    None
}

fn plausible(value: &str, kind: Kind, name: &str, words: &[String]) -> bool {
    let n = value.chars().count();
    let min = match kind {
        Kind::Password => 4,
        Kind::Secret => 8,
    };
    if n < min || n > 400 || is_placeholder(value, name, words) {
        return false;
    }
    if kind == Kind::Secret {
        // Токены и ключи случайны: «mysecretvalue» — скорее пример, чем ключ
        if shannon_entropy(value) < 3.0 || (n < 20 && !value.chars().any(|c| c.is_ascii_digit())) {
            return false;
        }
    }
    true
}

/// Живой конфиг: отбрасываем только пустое, ссылки на переменные и явные шаблоны.
fn plausible_strict(value: &str, kind: Kind) -> bool {
    let n = value.chars().count();
    let min = match kind {
        Kind::Password => 3,
        Kind::Secret => 4,
    };
    if n < min || n > 400 {
        return false;
    }
    let l = value.to_lowercase();
    const EMPTY: &[&str] = &["null", "none", "nil", "undefined", "true", "false", "empty", "blank"];
    const TEMPLATE: &[&str] = &["your", "xxxx", "changeme", "change_me", "changethis", "placeholder", "replace_", "replaceme", "redacted", "****", "<put", "enter_"];
    const STARTS: &[&str] = &["${", "$(", "{{", "{%", "<%", "#{", "%(", "env:", "process.env", "os.environ", "enc[", "vault:", "op://"];
    let first = value.chars().next().unwrap_or(' ');
    let last = value.chars().last().unwrap_or(' ');
    !(EMPTY.contains(&l.as_str())
        || TEMPLATE.iter().any(|t| l.contains(t))
        || STARTS.iter().any(|t| l.starts_with(t))
        || (first == '$' && value[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_'))
        || matches!((first, last), ('%', '%') | ('<', '>'))
        || value.chars().all(|c| c == first))
}

/// Не секрет: пусто, шаблон, переменная окружения, путь к файлу ключа, пример из документации.
pub fn is_placeholder(value: &str, name: &str, words: &[String]) -> bool {
    let v = value.trim();
    let l = v.to_lowercase();
    if l.is_empty() || crate::util::is_known_public(v) {
        return true;
    }
    // Значение повторяет имя: `HeaderAccessControlAllowCredentials = "Access-Control-Allow-Credentials"`
    let norm = |s: &str| s.chars().filter(char::is_ascii_alphanumeric).collect::<String>().to_ascii_lowercase();
    let nv = norm(v);
    if nv.len() >= 6 && norm(name).contains(&nv) {
        return true;
    }
    const EXACT: &[&str] = &[
        "null", "none", "nil", "undefined", "true", "false", "yes", "no", "on", "off", "changeme", "change_me", "change-me",
        "changeit", "password", "passwd", "pass", "secret", "token", "example", "test", "testing", "tests", "demo", "sample",
        "default", "dummy", "fake", "mock", "foo", "bar", "baz", "foobar", "admin", "administrator", "root", "user", "username",
        "guest", "postgres", "mysql", "redis", "mongo", "dev", "development", "local", "localhost", "prod", "production",
        "staging", "123456", "1234567", "12345678", "123456789", "qwerty", "letmein", "string", "str", "text", "any", "value",
        "required", "optional", "hidden", "masked", "redacted", "removed", "todo", "tbd", "n/a", "notset", "not-set", "unset",
        "empty", "blank", "xxx", "xxxx", "hashed", "hash", "encrypted", "bcrypt", "argon2", "sha256", "md5",
    ];
    if EXACT.contains(&l.as_str()) {
        return true;
    }
    const CONTAINS: &[&str] = &[
        "example", "your", "xxxx", "changeme", "change_me", "change-me", "placeholder", "replace_", "replace-", "replaceme",
        "replace with", "dummy", "redacted", "fixme", "<put", "enter_", "enter-", "****", "changethis", "change_this",
        "change-this",
    ];
    if CONTAINS.iter().any(|w| l.contains(w)) {
        return true;
    }
    const STARTS: &[&str] = &[
        "${", "$(", "{{", "{%", "<%", "#{", "%(", "%{", "env:", "env(", "env.", "env[", "process.env", "import.meta.env",
        "os.environ", "os.getenv", "getenv", "system.getenv", "environment.", "secrets.", "vars.", "!", "enc[", "vault:",
        "ref+", "arn:aws:", "sm://", "op://", "keyvault", "@microsoft.keyvault", "http://", "https://", "file:", "classpath:",
        "/", "./", "../", "~/", "\\\\",
    ];
    if STARTS.iter().any(|p| l.starts_with(p)) {
        return true;
    }
    let first = v.chars().next().unwrap_or(' ');
    let last = v.chars().last().unwrap_or(' ');
    // Переменная shell/PHP ($DB_PASS), но не хэш ($2y$…)
    if first == '$' && v[1..].starts_with(|c: char| c.is_ascii_alphabetic() || c == '_' || c == '{' || c == '(') {
        return true;
    }
    // Подстановка shell: ${VAR:?message}
    if first == '?' {
        return true;
    }
    // Идентификатор, а не значение: _password_reset_token, scram-sha-256, session_key
    if v.contains(['_', '-'])
        && v.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && v.split(['_', '-']).all(|p| p.chars().all(|c| c.is_ascii_alphabetic()) || p.chars().all(|c| c.is_ascii_digit()))
    {
        return true;
    }
    // %VAR%, <…>, […], {…} (шаблон или зашифрованный пароль Maven)
    if matches!((first, last), ('%', '%') | ('<', '>') | ('[', ']') | ('{', '}')) {
        return true;
    }
    // Все символы одинаковые: ********, ........
    if v.chars().all(|c| c == first) {
        return true;
    }
    // Только цифры: порт, PIN, Auth=1
    if v.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return true;
    }
    // Имя переменной окружения вместо значения: "DB_PASSWORD"
    if v.contains('_') && v.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
        return true;
    }
    // Ключ перевода или путь к настройке: auth.password.placeholder
    if v.contains('.') && v.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')) {
        return true;
    }
    // Путь модуля или класса: django.contrib.auth.tokens.PasswordResetTokenGenerator
    let segments: Vec<&str> = v.split('.').collect();
    if segments.len() >= 3
        && segments.iter().all(|p| {
            let core = p.trim_end_matches(|c: char| c.is_ascii_digit());
            p.len() - core.len() <= 2 && !core.is_empty() && core.chars().all(|c| c.is_ascii_alphabetic() || c == '_')
        })
    {
        return true;
    }
    // Путь к файлу с ключом, а не сам ключ
    const FILE_EXT: &[&str] = &[
        ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".json", ".txt", ".crt", ".cer", ".gpg", ".asc", ".ppk", ".pub",
        ".env", ".yml", ".yaml", ".xml",
    ];
    if FILE_EXT.iter().any(|e| l.ends_with(e)) || v.get(1..3) == Some(":\\") {
        return true;
    }
    // Значение повторяет имя: password = "password", DB_PASSWORD=db_password
    let norm = |s: &str| s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase();
    let nv = norm(v);
    if nv == norm(name) || nv == words.join("") || words.last().is_some_and(|w| nv == *w) {
        return true;
    }
    // Текст, а не пароль: «Enter your password», «Mot de passe», «Пароль»
    let prose = v.contains(' ')
        && !v.chars().any(|c| c.is_ascii_digit())
        && v.chars().all(|c| c.is_alphabetic() || " .,!?:'-".contains(c));
    if prose || (!v.is_ascii() && v.chars().all(|c| c.is_alphabetic() || c == ' ')) {
        return true;
    }
    // Публичный ключ Supabase и демо-ключ локального Supabase
    if l.starts_with("eyj") {
        match crate::misconfig::jwt_role(v).as_deref() {
            Some("anon") => return true,
            Some(_) if crate::misconfig::is_supabase_demo_jwt(v) => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Фейковые значения генерируются во время теста.
    fn fake(seed: u64, len: usize) -> String {
        let chars: Vec<char> = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789".chars().collect();
        let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                chars[(x % chars.len() as u64) as usize]
            })
            .collect()
    }

    fn found(path: &str, text: &str) -> Vec<(String, String)> {
        scan(path, text).into_iter().map(|h| (h.rule.to_string(), h.value)).collect()
    }

    #[track_caller]
    fn assert_finds(path: &str, text: &str, rule: &str, value: &str) {
        let f = found(path, text);
        assert!(f.iter().any(|(r, v)| r == rule && v == value), "ожидали {rule}={value} в {path}, нашли {f:?}\n{text}");
    }

    #[test]
    fn names_are_split_into_words() {
        assert_eq!(words("sshUserPassword"), ["ssh", "user", "password"]);
        assert_eq!(words("AUTH_KEY"), ["auth", "key"]);
        assert_eq!(words("APIKey"), ["api", "key"]);
        assert_eq!(words("_authToken"), ["auth", "token"]);
        assert_eq!(words("spring.datasource.password"), ["password"]);
        assert_eq!(words("db-pass2"), ["db", "pass"]);
        assert_eq!(classify(&words("dbpasswd")), Some(Kind::Password));
        assert_eq!(classify(&words("secret_key_base")), Some(Kind::Secret));
        assert_eq!(classify(&words("HEROKU_API_KEY")), Some(Kind::Secret));
        for not_secret in ["passwordField", "public_key", "client_key", "site_key", "anon_key", "token_type", "ssh_key_path", "BypassProxy", "compass", "max_tokens", "password_hash"] {
            assert_eq!(classify(&words(not_secret)), None, "{not_secret}");
        }
    }

    #[test]
    fn password_fields_in_every_format() {
        let p = format!("Pw{}", fake(1, 10));
        let t = fake(2, 32);
        let cases = [
            ("deploy/sftp.json", format!("{{\n  \"host\": \"example.com\",\n  \"password\": \"{p}\"\n}}"), PASSWORD),
            ("db/robomongo.json", format!("{{\"userName\": \"mongo\", \"userPassword\" : \"{p}\"}}"), PASSWORD),
            ("filezilla/sites.xml", format!("<Server>\n  <User>root</User>\n  <Pass encoding=\"base64\">{t}</Pass>\n</Server>"), PASSWORD),
            ("db/dbeaver.xml", format!("<connection host=\"localhost\" user=\"app\" password=\"{p}\"/>"), PASSWORD),
            ("config/database.yml", format!("production:\n  adapter: mysql2\n  password: {p}\n"), PASSWORD),
            ("server.ini", format!("[server]\nAdminPassword={p}\n"), PASSWORD),
            ("config", format!("IRC_NICK=bot\nIRC_PASS={p}\n"), PASSWORD),
            ("app.properties", format!("spring.datasource.password={p}\n"), PASSWORD),
            ("web/.env", format!("APP_ENV=local\nREDIS_PASSWORD={p}\n"), PASSWORD),
            ("wp/config.php", format!("<?php\ndefine( 'DB_PASSWORD', '{p}' );\n"), PASSWORD),
            ("app/config.php", format!("<?php\n$config = ['db' => ['password' => '{p}']];\n"), PASSWORD),
            ("public_html/conn.php", format!("<?php\n    $dbpasswd = '{p}';\n"), PASSWORD),
            ("src/db.js", format!("const db = {{ host: 'x', password: \"{p}\" }};\n"), PASSWORD),
            ("src/settings.py", format!("DATABASES = {{'default': {{'PASSWORD': '{p}'}}}}\n"), PASSWORD),
            ("main.go", format!("cfg := Config{{Password: \"{p}\"}}\n"), PASSWORD),
            ("web/js/sf.js", format!("conn.login('user@example.com', '{p}', function(err) {{}});\n"), PASSWORD),
            ("mail.py", format!("server.login(\"bot@corp.io\", \"{p}\")\n"), PASSWORD),
            (".bashrc", format!("export SERVICE_TOKEN={t}\n"), SECRET),
            (".npmrc", format!("_auth = {t}\n"), SECRET),
            ("hub", format!("github.com:\n- user: octo\n  oauth_token: \"{t}\"\n"), SECRET),
            ("wp-config.php", format!("define('AUTH_KEY', '{t}');\n"), SECRET),
            (".docker/config.json", format!("{{\"auths\": {{\"r\": {{\"auth\": \"{t}\"}}}}}}"), SECRET),
            ("config/secrets.yml", format!("production:\n  secret_key_base: {t}\n"), SECRET),
            ("src/client.ts", format!("const client = new Api({{ apiKey: '{t}' }});\n"), SECRET),
        ];
        for (path, text, rule) in &cases {
            // В XML-элементе FileZilla пароль — base64-строка t
            let value = if *rule == SECRET || path.starts_with("filezilla") { &t } else { &p };
            assert_finds(path, text, rule, value);
        }
    }

    #[test]
    fn value_position_points_at_the_value() {
        let p = format!("Pw{}", fake(3, 10));
        let text = format!("[db]\nhost = x\npassword = {p}\n");
        let hits = scan("app.ini", &text);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(&text[hits[0].start..hits[0].start + p.len()], p);
    }

    #[test]
    fn placeholders_and_references_are_ignored() {
        let cases = [
            ("a.yml", "password: \"\""),
            ("a.yml", "password: changeme"),
            ("a.yml", "password: password"),
            ("a.yml", "db_password: db_password"),
            ("a.yml", "password: xxx"),
            ("a.yml", "password: <your-password>"),
            ("a.yml", "password: ${DB_PASSWORD}"),
            ("a.yml", "password: \"{{ vault_db_password }}\""),
            ("a.yml", "token: ${{ secrets.GITHUB_TOKEN }}"),
            ("a.yml", "password: !vault |"),
            ("a.yml", "password: ENC[AES256_GCM,data:abc]"),
            ("a.bat", "set PASSWORD=%DB_PASSWORD%"),
            ("a.env", "API_KEY=your_api_key_here"),
            ("a.env", "SECRET_KEY=replace-me-with-a-real-key"),
            ("a.env", "DB_PASSWORD=postgres"),
            ("a.env", "DB_PASSWORD=$POSTGRES_PASSWORD"),
            ("a.json", "{\"password\": null, \"token\": true, \"pass\": 1234}"),
            ("a.json", "{\"privateKey\": \"~/.ssh/id_rsa\", \"private_key\": \"/etc/keys/app.pem\"}"),
            ("a.json", "{\"passwordField\": \"password\", \"usernameField\": \"login\"}"),
            ("a.json", "{\"promptForPass\": false, \"keyboardInteractiveForPass\": false}"),
            ("a.json", "{\"label\": \"Password\", \"password\": \"Enter your password\"}"),
            ("a.json", "{\"password\": \"auth.form.password\"}"),
            ("a.json", "{\"token\": \"abcdefgh\"}"),
            ("a.json", "{\"password\": \"********\"}"),
            ("a.xml", "<password>{COQLCE6DU6GtcS5P=}</password>"),
            ("a.ts", "interface User { password: string; token?: string }"),
            ("a.ts", "const password = req.body.password;"),
            ("a.ts", "if (password == \"hunter2\") {}"),
            ("a.ts", "const apiKey = process.env.API_KEY;"),
            ("a.py", "password: str = Field(...)"),
            ("a.go", "// token = abcdefghijklmnopqrstuvwxyz"),
            ("a.ts", "<input type=\"password\" name=\"password\" placeholder=\"Password\" />"),
        ];
        for (path, text) in cases {
            assert!(found(path, text).is_empty(), "ложное срабатывание в {path}: {:?}\n{text}", found(path, text));
        }
    }

    #[test]
    fn docs_tests_templates_and_translations_are_skipped() {
        let p = format!("Pw{}", fake(4, 10));
        let text = format!("password: {p}\n");
        for path in [
            "README.md", "docs/setup.rst", "tests/config.yml", "spec/fixtures/db.yml", "src/app.test.ts", ".env.example",
            "config.sample.yml", "wp-config-sample.php", "locales/en/auth.json", "src/i18n/ru.yml", "dist/app.min.js",
        ] {
            assert!(found(path, &text).is_empty(), "{path}");
        }
        assert!(!found("config/app.yml", &text).is_empty());
    }

    #[test]
    fn anon_supabase_jwt_is_not_a_secret() {
        let b = base64_like;
        let header = b(r#"{"alg":"HS256","typ":"JWT"}"#);
        let anon = b(r#"{"role":"anon","iss":"supabase"}"#);
        let text = format!("{{\"token\": \"{header}.{anon}.{}\"}}", fake(5, 43));
        assert!(found("a.json", &text).is_empty(), "{:?}", found("a.json", &text));
    }

    /// base64url без паддинга — без внешних крейтов
    fn base64_like(s: &str) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let b = s.as_bytes();
        let mut out = String::new();
        for chunk in b.chunks(3) {
            let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
            for i in 0..=chunk.len() {
                out.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            }
        }
        out
    }
}
