//! Опасные файлы по имени: .git-credentials, .netrc, id_rsa, wp-config.php…
//! Список — в rules/dangerous-files.toml, чтобы его было легко расширять без кода.

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;

use crate::model::Severity;

pub const DANGEROUS_FILES_TOML: &str = include_str!("../../../rules/dangerous-files.toml");

#[derive(Deserialize)]
struct RawList {
    file: Vec<RawFile>,
}

#[derive(Deserialize)]
struct RawFile {
    id: String,
    title: String,
    severity: String,
    path: String,
    exclude: Option<String>,
    content: Option<String>,
    description: String,
    advice_ru: String,
    advice_en: String,
}

#[derive(Debug)]
pub struct DangerousFile {
    pub id: String,
    pub title: String,
    pub severity: Severity,
    pub path: Regex,
    pub exclude: Option<Regex>,
    pub content: Option<Regex>,
    pub description: String,
    pub advice_ru: String,
    pub advice_en: String,
}

pub fn parse(text: &str) -> anyhow::Result<Vec<DangerousFile>> {
    let raw: RawList = toml::from_str(text)?;
    raw.file
        .into_iter()
        .map(|f| {
            let severity = match f.severity.as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                "low" => Severity::Low,
                other => anyhow::bail!("{}: неизвестный уровень {other}", f.id),
            };
            Ok(DangerousFile {
                severity,
                path: Regex::new(&f.path)?,
                exclude: f.exclude.as_deref().map(Regex::new).transpose()?,
                content: f.content.as_deref().map(Regex::new).transpose()?,
                id: f.id,
                title: f.title,
                description: f.description,
                advice_ru: f.advice_ru,
                advice_en: f.advice_en,
            })
        })
        .collect()
}

pub static LIST: LazyLock<Vec<DangerousFile>> =
    LazyLock::new(|| parse(DANGEROUS_FILES_TOML).expect("rules/dangerous-files.toml"));

/// Первый подходящий блок списка. `content` — текст файла (None для бинарных: тогда
/// блоки с условием по содержимому не срабатывают).
pub fn find(path: &str, content: Option<&str>) -> Option<&'static DangerousFile> {
    LIST.iter().find(|f| {
        f.path.is_match(path)
            && !f.exclude.as_ref().is_some_and(|e| e.is_match(path))
            && match (&f.content, content) {
                (None, _) => true,
                (Some(re), Some(text)) => re.is_match(text),
                (Some(_), None) => false,
            }
    })
}

pub fn by_id(id: &str) -> Option<&'static DangerousFile> {
    LIST.iter().find(|f| f.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(path: &str, content: &str) -> Option<&'static str> {
        find(path, Some(content)).map(|f| f.id.as_str())
    }

    #[test]
    fn list_parses_and_ids_are_unique() {
        let mut ids: Vec<_> = LIST.iter().map(|f| f.id.as_str()).collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n);
        assert!(n >= 15);
    }

    #[test]
    fn dangerous_names_are_found() {
        let cases = [
            (".git-credentials", "repoguard-git-credentials"),
            ("home/.netrc", "repoguard-netrc"),
            ("db/.pgpass", "repoguard-pgpass"),
            ("proftpdpasswd", "repoguard-ftp-passwd"),
            ("web/.htpasswd", "repoguard-htpasswd"),
            ("etc/shadow", "repoguard-shadow-file"),
            (".mozilla/firefox/logins.json", "repoguard-browser-passwords"),
            ("backup/passwords.kdbx", "repoguard-keepass-database"),
            ("src/test/resources/alibabacreds.kdbx", "repoguard-keepass-database"),
            ("old/vault.kdb", "repoguard-keepass-database"),
            ("misc-keys/putty.ppk", "repoguard-private-key-file"),
            ("deploy/id_rsa", "repoguard-private-key-file"),
            ("deploy/id_ed25519", "repoguard-private-key-file"),
            ("certs/server.pem", "repoguard-private-key-file"),
            ("android/release.jks", "repoguard-private-key-file"),
            ("android/app.keystore", "repoguard-private-key-file"),
            ("ios/dist.p12", "repoguard-private-key-file"),
            ("config/master.key", "repoguard-private-key-file"),
            ("jenkins/credentials.xml", "repoguard-jenkins-credentials"),
            ("cloud/.s3cfg", "repoguard-cloud-credentials"),
            (".aws/credentials", "repoguard-cloud-credentials"),
            ("public_html/wp-config.php", "repoguard-wordpress-config"),
            (".env", "repoguard-env-file"),
            ("api/.env.production", "repoguard-env-file"),
            (".env.local", "repoguard-env-file"),
            ("db/prod.sqlite3", "repoguard-database-dump"),
            ("db/dump.sql", "repoguard-database-dump"),
        ];
        for (path, expected) in cases {
            assert_eq!(id(path, "password=x"), Some(expected), "{path}");
        }
    }

    #[test]
    fn content_condition_is_required() {
        let token = format!("_authToken={}", "a1b2".repeat(9));
        assert_eq!(id(".npmrc", &format!("//registry.npmjs.org/:{token}")), Some("repoguard-package-registry-auth"));
        assert_eq!(id(".npmrc", "save-exact=true\nengine-strict=true\n"), None, "обычный .npmrc без токена");
        assert_eq!(id(".pypirc", "[pypi]\nusername = __token__\npassword = pypi-x\n"), Some("repoguard-package-registry-auth"));
        assert_eq!(id(".docker/config.json", r#"{"auths":{"x":{"auth":"dXNlcjpwYXNzd29yZA=="}}}"#), Some("repoguard-docker-auth-file"));
        assert_eq!(id(".docker/config.json", r#"{"credsStore":"desktop"}"#), None);
        assert_eq!(id("filezilla/recentservers.xml", "<Pass>x</Pass>"), Some("repoguard-app-saved-passwords"));
        assert_eq!(id(".vscode/sftp.json", r#"{"host":"x","privateKeyPath":"~/.ssh/id"}"#), None, "без пароля");
        assert_eq!(id("hub", "github.com:\n- oauth_token: x\n"), Some("repoguard-github-cli-config"));
        assert_eq!(id("src/hub", "export const hub = 1"), None);
        // Бинарный файл: условие по содержимому проверить нельзя — не помечаем
        assert!(find(".npmrc", None).is_none());
        assert_eq!(find("keys/app.p12", None).map(|f| f.id.as_str()), Some("repoguard-private-key-file"));
        assert_eq!(find(".mozilla/firefox/abc.default/key4.db", None).map(|f| f.id.as_str()), Some("repoguard-browser-passwords"));
    }

    #[test]
    fn harmless_files_are_not_flagged() {
        for path in [
            ".env.example", ".env.sample", ".env.local.example", ".env.vault", ".envrc", "src/environment.ts",
            "deploy/id_rsa.pub", "certs/fullchain.pem", "app/cert/cert.pem", "keys/README.md",
            "wp-config-sample.php", "src/logins.json", "migrations/001_init.sql", "docs/shadow.md",
            "config/credentials.yml.enc", "netrc.go",
        ] {
            assert_eq!(id(path, "password=x"), None, "{path}");
        }
    }
}
