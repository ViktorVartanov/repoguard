//! Откуда сканируем: локальная папка или удалённый репозиторий (клонируем во временную папку).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use git2::build::RepoBuilder;
use git2::{FetchOptions, ProxyOptions, RemoteCallbacks};

use crate::msg::Msg;
use crate::progress::{Cancelled, Progress, ProgressEvent};

/// GitHub credentials are allowed only for HTTPS on the exact GitHub authority.
/// Do not normalize userinfo, ports, escapes, whitespace or backslashes into trust.
pub fn token_allowed_for(url: &str) -> bool {
    if url.chars().any(|c| c.is_whitespace() || c.is_control() || c == '\\') {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    scheme.eq_ignore_ascii_case("https") && authority.eq_ignore_ascii_case("github.com")
}

/// Распознанная ссылка на репозиторий.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteRepo {
    /// URL для клонирования (https)
    pub clone_url: String,
    /// owner/repo
    pub display_name: String,
    /// https://github.com/owner/repo — только для GitHub/GitLab/Bitbucket
    pub web_url: Option<String>,
    /// Ветка, если была в ссылке (…/tree/dev)
    pub branch: Option<String>,
}

/// Понимает: `https://github.com/o/r`, `github.com/o/r`, `o/r`, `git@github.com:o/r.git`,
/// ссылки на ветку/файл (`/tree/dev/...`, `/blob/main/...`), а также любой https-URL на .git.
pub fn parse_remote(input: &str) -> Result<RemoteRepo, Msg> {
    let s = input.trim().trim_end_matches('/');
    if s.is_empty() {
        return Err(Msg::new("Вставь ссылку на репозиторий.", "Paste a repository link."));
    }

    // git@github.com:owner/repo.git
    let s = if let Some(rest) = s.strip_prefix("git@") {
        match rest.split_once(':') {
            Some((host, path)) => format!("https://{host}/{path}"),
            None => return Err(Msg::new("Не понимаю эту SSH-ссылку.", "This SSH link is not recognized.")),
        }
    } else {
        s.to_string()
    };

    let with_scheme = if s.starts_with("https://") || s.starts_with("http://") {
        s.clone()
    } else if s.contains('.') && s.contains('/') && !s.starts_with('/') {
        // github.com/owner/repo
        format!("https://{s}")
    } else if s.split('/').count() == 2 && !s.contains(' ') && !s.contains('\\') {
        // owner/repo
        format!("https://github.com/{s}")
    } else {
        return Err(Msg::new(
            "Это не похоже на ссылку на репозиторий. Пример: https://github.com/owner/repo",
            "This does not look like a repository link. Example: https://github.com/owner/repo",
        ));
    };

    if with_scheme.starts_with("http://") {
        return Err(Msg::new(
            "Нужна ссылка https:// — по http репозиторий не клонируем.",
            "An https:// link is required — repositories are not cloned over plain http.",
        ));
    }

    let without_scheme = &with_scheme["https://".len()..];
    let without_query = without_scheme.split(['?', '#']).next().unwrap_or("");
    let mut parts = without_query.split('/').filter(|p| !p.is_empty());
    let host = parts.next().unwrap_or("").to_lowercase();
    let rest: Vec<&str> = parts.collect();

    let known = ["github.com", "gitlab.com", "bitbucket.org"];
    if known.contains(&host.as_str()) {
        if rest.len() < 2 {
            return Err(Msg::new(
                "В ссылке не хватает владельца и названия: https://github.com/owner/repo",
                "The link is missing the owner and name: https://github.com/owner/repo",
            ));
        }
        let owner = rest[0];
        let repo = rest[1].trim_end_matches(".git");
        let valid = |p: &str| !p.is_empty() && p.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c));
        if !valid(owner) || !valid(repo) {
            return Err(Msg::new(
                "В названии репозитория недопустимые символы.",
                "The repository name contains invalid characters.",
            ));
        }
        // …/tree/<branch> (GitHub, GitLab: …/-/tree/<branch>)
        let branch = rest
            .iter()
            .position(|p| *p == "tree")
            .and_then(|i| rest.get(i + 1))
            .map(|b| b.to_string());
        let web = format!("https://{host}/{owner}/{repo}");
        return Ok(RemoteRepo {
            clone_url: format!("{web}.git"),
            display_name: format!("{owner}/{repo}"),
            web_url: Some(web),
            branch,
        });
    }

    if host.is_empty() || rest.is_empty() {
        return Err(Msg::new(
            "Это не похоже на ссылку на репозиторий.",
            "This does not look like a repository link.",
        ));
    }
    let name = rest.last().unwrap().trim_end_matches(".git");
    Ok(RemoteRepo {
        clone_url: with_scheme.split(['?', '#']).next().unwrap_or("").to_string(),
        display_name: format!("{host}/{}", rest.join("/").trim_end_matches(".git")),
        web_url: None,
        branch: None,
    })
    .map(|mut r| {
        if r.display_name.is_empty() {
            r.display_name = name.to_string();
        }
        r
    })
}

/// Временная папка, которая удаляет себя. На Windows файлы git-пакетов только для чтения —
/// перед удалением снимаем этот флаг, иначе remove_dir_all падает.
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    pub fn new(prefix: &str) -> std::io::Result<Self> {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let unique = format!(
            "{prefix}-{}-{nanos:x}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&path)?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = remove_dir_force(&self.path);
    }
}

pub fn remove_dir_force(path: &Path) -> std::io::Result<()> {
    if std::fs::remove_dir_all(path).is_ok() || !path.exists() {
        return Ok(());
    }
    make_writable(path);
    std::fs::remove_dir_all(path)
}

fn make_writable(path: &Path) {
    let Ok(entries) = std::fs::read_dir(path) else { return };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = entry.metadata() {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(&p, perms);
            }
            if meta.is_dir() {
                make_writable(&p);
            }
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CloneOptions {
    /// Сколько последних коммитов скачать (None — вся история)
    pub depth: Option<u32>,
    pub token: Option<String>,
    pub branch: Option<String>,
}

/// Прогресс из потока клонирования: события уходят в канал, отмена — через общий флаг.
struct ChannelProgress {
    tx: mpsc::Sender<ProgressEvent>,
    cancel: Arc<AtomicBool>,
}

impl Progress for ChannelProgress {
    fn event(&self, event: ProgressEvent) {
        let _ = self.tx.send(event);
    }
    fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }
}

/// Клонировать во временную папку так, чтобы «Отмена» срабатывала сразу.
///
/// Пока сервер готовит данные, libgit2 ждёт сеть и не вызывает наши колбэки — отменить
/// изнутри нельзя. Поэтому клонируем в отдельном потоке: по отмене сразу возвращаемся,
/// а поток сам остановится при следующем ответе сервера и удалит временную папку.
pub fn clone_to_temp(
    repo: &RemoteRepo,
    options: &CloneOptions,
    progress: &dyn Progress,
) -> anyhow::Result<(git2::Repository, TempDir)> {
    let temp = TempDir::new("repoguard")?;
    let dest = temp.path().join("repo.git");
    let cancel = Arc::new(AtomicBool::new(false));
    let (event_tx, event_rx) = mpsc::channel::<ProgressEvent>();
    let (result_tx, result_rx) = mpsc::channel::<anyhow::Result<(git2::Repository, TempDir)>>();

    let thread_repo = repo.clone();
    let thread_options = options.clone();
    let thread_cancel = cancel.clone();
    std::thread::Builder::new().name("repoguard-clone".into()).spawn(move || {
        let progress = ChannelProgress { tx: event_tx, cancel: thread_cancel };
        let result = clone_bare(&thread_repo, &dest, &thread_options, &progress).map(|r| (r, temp));
        // Если скан уже отменён, получателя нет: результат просто удалится (репозиторий, затем папка)
        let _ = result_tx.send(result);
    })?;

    loop {
        while let Ok(event) = event_rx.try_recv() {
            progress.event(event);
        }
        if progress.is_cancelled() {
            cancel.store(true, Ordering::Relaxed);
            return Err(Cancelled.into());
        }
        match result_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(result) => {
                while let Ok(event) = event_rx.try_recv() {
                    progress.event(event);
                }
                return result;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => anyhow::bail!("поток клонирования неожиданно завершился"),
        }
    }
}

/// Клонировать репозиторий без рабочей копии (bare) — быстрее и меньше места.
pub fn clone_bare(
    repo: &RemoteRepo,
    dest: &Path,
    options: &CloneOptions,
    progress: &dyn Progress,
) -> anyhow::Result<git2::Repository> {
    let mut callbacks = RemoteCallbacks::new();
    let mut auth_attempts = 0u32;
    let token = options.token.clone();
    callbacks.credentials(move |url, _user, _allowed| {
        // Check libgit2's actual authentication URL, including after redirects.
        if !token_allowed_for(url) {
            return Err(git2::Error::from_str("auth-required-github-only"));
        }
        auth_attempts += 1;
        // libgit2 повторяет запрос бесконечно, если пароль не подошёл — ограничиваем
        match (&token, auth_attempts) {
            (Some(t), 1) => git2::Cred::userpass_plaintext("x-access-token", t),
            _ => Err(git2::Error::from_str("auth-required")),
        }
    });

    // Сообщения сервера («Counting objects…») — ещё одна точка, где можно прервать
    callbacks.sideband_progress(|_| !progress.is_cancelled());

    let mut last_reported = 0usize;
    callbacks.transfer_progress(|stats| {
        let received = stats.received_objects();
        // не засыпаем интерфейс событиями: раз в ~1% или в конце
        let total = stats.total_objects();
        let step = (total / 100).max(1);
        if received >= last_reported + step || received == total {
            last_reported = received;
            progress.event(ProgressEvent::Clone {
                received_objects: received,
                total_objects: total,
                received_bytes: stats.received_bytes(),
            });
        }
        !progress.is_cancelled()
    });

    let mut proxy = ProxyOptions::new();
    proxy.auto();

    let mut fetch = FetchOptions::new();
    fetch.remote_callbacks(callbacks);
    fetch.proxy_options(proxy);
    // Неполный клон (depth) поддерживает только сетевой транспорт; локальные пути (тесты) — целиком
    if let Some(depth) = options.depth.filter(|_| repo.clone_url.starts_with("https://")) {
        fetch.depth(depth.min(i32::MAX as u32) as i32);
    }

    let mut builder = RepoBuilder::new();
    builder.bare(true);
    builder.fetch_options(fetch);
    if let Some(branch) = options.branch.as_deref() {
        builder.branch(branch);
    }

    builder.clone(&repo.clone_url, dest).map_err(|e| {
        if progress.is_cancelled() {
            return anyhow::Error::new(Cancelled);
        }
        anyhow::Error::new(explain_clone_error(
            &e,
            options.token.is_some(),
            token_allowed_for(&repo.clone_url),
            options.branch.as_deref(),
        ))
    })
}

/// Понятное объяснение ошибки клонирования.
fn explain_clone_error(e: &git2::Error, has_token: bool, token_allowed: bool, branch: Option<&str>) -> Msg {
    let msg = e.message().to_lowercase();
    if msg.contains("auth-required") || msg.contains("401") || msg.contains("403") || msg.contains("authentication") {
        if !token_allowed || msg.contains("auth-required-github-only") {
            return Msg::new(
                "Сервер требует авторизацию. GitHub-токен используется только для https://github.com; доступ к приватным репозиториям на других серверах через этот токен не поддерживается.",
                "The server requires authentication. The GitHub token is used only for https://github.com; access to private repositories on other servers using this token is not supported.",
            );
        }
        return if has_token {
            Msg::new(
                "Нет доступа к репозиторию: токен не подходит или у него нет прав на чтение этого репозитория.",
                "No access to the repository: the token is invalid or lacks read access to this repository.",
            )
        } else {
            Msg::new(
                "Репозиторий не найден или он приватный. Проверь ссылку; для приватного репозитория добавь GitHub-токен в настройках.",
                "Repository not found or it is private. Check the link; for a private repository add a GitHub token in Settings.",
            )
        };
    }
    if msg.contains("404") || msg.contains("not found") {
        return Msg::new("Репозиторий не найден. Проверь ссылку.", "Repository not found. Check the link.");
    }
    if let Some(b) = branch {
        if msg.contains("reference") || msg.contains("revspec") || msg.contains(b) {
            return Msg::new(format!("Ветка «{b}» не найдена в репозитории."), format!("Branch “{b}” was not found in the repository."));
        }
    }
    if msg.contains("resolve") || msg.contains("connect") || msg.contains("timed out") || msg.contains("network") {
        return Msg::new(
            "Не удалось подключиться к серверу. Проверь интернет или прокси.",
            "Could not connect to the server. Check your internet connection or proxy.",
        );
    }
    if msg.contains("certificate") || msg.contains("ssl") || msg.contains("tls") {
        return Msg::new(
            "Ошибка защищённого соединения (сертификат). Возможно, мешает антивирус или корпоративный прокси.",
            "Secure connection error (certificate). An antivirus or corporate proxy may be interfering.",
        );
    }
    Msg::new(
        format!("Не удалось скачать репозиторий: {}", e.message()),
        format!("Could not download the repository: {}", e.message()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_scope_accepts_only_https_github() {
        for url in [
            "https://github.com/o/r.git",
            "HTTPS://GitHub.com/o/r",
            "https://github.com",
            "https://github.com/o/r?query=value#fragment",
        ] {
            assert!(token_allowed_for(url), "{url:?}");
        }
    }

    #[test]
    fn token_scope_rejects_untrusted_urls() {
        for url in [
            "http://github.com/o/r",
            "https://gitlab.com/o/r",
            "https://bitbucket.org/o/r",
            "https://git.example.org/o/r.git",
            "https://github.com.evil.org/x",
            "https://evilgithub.com/x",
            "https://github.com@evil.org/x",
            "https://user@evil.org/x",
            "https://github.com:8443/x",
            "https://github.com:443/x",
            "https://user@github.com/o/r",
            "https://user:password@github.com/o/r",
            "https://github.com./o/r",
            "https://api.github.com/o/r",
            "https://%67ithub.com/o/r",
            "https://github.com%40evil.org/x",
            "https://github.com\\@evil.org/x",
            "https://github.com/o\\r",
            "https://github.com\n.evil.org/x",
            "https://github.com/\0",
            " https://github.com/o/r",
            "https://github.com/o/r ",
            "https:///github.com/o/r",
            "https://",
            "github.com/o/r",
            "ssh://git@github.com/o/r",
            "",
        ] {
            assert!(!token_allowed_for(url), "{url:?}");
        }
    }

    #[test]
    fn auth_errors_explain_github_only_scope() {
        for message in ["auth-required", "HTTP 401", "HTTP 403", "authentication failed"] {
            for has_token in [false, true] {
                let error = git2::Error::from_str(message);
                let msg = explain_clone_error(&error, has_token, false, None);
                assert!(msg.ru.contains("только для https://github.com"));
                assert!(msg.en.contains("only for https://github.com"));
            }
        }
    }

    #[test]
    fn redirected_auth_error_explains_github_only_scope() {
        let error = git2::Error::from_str("auth-required-github-only");
        let msg = explain_clone_error(&error, true, true, None);
        assert!(msg.ru.contains("только для https://github.com"));
        assert!(msg.en.contains("only for https://github.com"));
    }

    #[test]
    fn github_auth_errors_keep_existing_guidance() {
        let error = git2::Error::from_str("auth-required");
        let missing = explain_clone_error(&error, false, true, None);
        assert!(missing.ru.contains("добавь GitHub-токен"));
        assert!(missing.en.contains("add a GitHub token in Settings"));
        let invalid = explain_clone_error(&error, true, true, None);
        assert!(invalid.ru.contains("токен не подходит"));
        assert!(invalid.en.contains("the token is invalid or lacks read access"));
    }

    fn ok(input: &str) -> RemoteRepo {
        parse_remote(input).unwrap_or_else(|e| panic!("{input}: {e}"))
    }

    #[test]
    fn github_forms() {
        for input in [
            "https://github.com/rust-lang/regex",
            "https://github.com/rust-lang/regex/",
            "https://github.com/rust-lang/regex.git",
            "github.com/rust-lang/regex",
            "rust-lang/regex",
            "git@github.com:rust-lang/regex.git",
            "  https://github.com/rust-lang/regex?tab=readme  ",
        ] {
            let r = ok(input);
            assert_eq!(r.clone_url, "https://github.com/rust-lang/regex.git", "{input}");
            assert_eq!(r.display_name, "rust-lang/regex");
            assert_eq!(r.web_url.as_deref(), Some("https://github.com/rust-lang/regex"));
        }
    }

    #[test]
    fn branch_from_tree_link() {
        let r = ok("https://github.com/owner/repo/tree/dev/src/lib");
        assert_eq!(r.branch.as_deref(), Some("dev"));
        assert_eq!(ok("https://github.com/owner/repo/blob/main/README.md").branch, None);
    }

    #[test]
    fn other_hosts() {
        let r = ok("https://gitlab.com/group/project");
        assert_eq!(r.clone_url, "https://gitlab.com/group/project.git");
        let r = ok("https://git.example.org/team/app.git");
        assert_eq!(r.clone_url, "https://git.example.org/team/app.git");
        assert_eq!(r.web_url, None);
    }

    #[test]
    fn rejects_garbage() {
        for bad in ["", "hello world", "http://github.com/a/b", "https://github.com/onlyowner", "C:\\Users\\me", "github.com/a b/c"] {
            assert!(parse_remote(bad).is_err(), "должны отклонить: {bad:?}");
        }
    }

    #[test]
    fn temp_dir_removes_readonly_files() {
        let path;
        {
            let dir = TempDir::new("repoguard-test").unwrap();
            path = dir.path().to_path_buf();
            let f = path.join("sub").join("pack.idx");
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, b"x").unwrap();
            let mut p = std::fs::metadata(&f).unwrap().permissions();
            p.set_readonly(true);
            std::fs::set_permissions(&f, p).unwrap();
        }
        assert!(!path.exists());
    }
}
