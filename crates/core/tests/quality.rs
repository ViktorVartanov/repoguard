//! Качество обнаружения: ложные срабатывания, отчёт, пробелы, защита до коммита.
//! Все секреты — фейковые и генерируются во время теста.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, Finding, RuleSet, ScanOptions, ScanReport, ScanRequest, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

fn rnd(seed: u64, alphabet: &str, len: usize) -> String {
    let chars: Vec<char> = alphabet.chars().collect();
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

#[allow(dead_code)]
fn find(path: &str, text: &str) -> Vec<Finding> {
    DETECTOR.scan_text(path, text)
}

#[allow(dead_code)]
fn write(dir: &Path, path: &str, content: &[u8]) {
    let full = dir.join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, content).unwrap();
}

fn scan_with(dir: &Path, options: ScanOptions) -> ScanReport {
    let ignored = HashSet::new();
    let req = ScanRequest { target: Target::Folder(dir.into()), options, token: None, ignored: &ignored, osv_base_url: "" };
    run_scan(&req, &DETECTOR, &Silent).unwrap()
}

#[allow(dead_code)]
fn scan(dir: &Path) -> ScanReport {
    scan_with(dir, ScanOptions { dependencies: false, ..Default::default() })
}

fn commit_bytes(repo: &git2::Repository, files: &[(&Path, &[u8])], message: &str) {
    let root = repo.workdir().unwrap().to_path_buf();
    let mut index = repo.index().unwrap();
    for (path, content) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, content).unwrap();
        index.add_path(path).unwrap();
    }
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let sig = git2::Signature::new("Test Author", "test@example.com", &git2::Time::new(1_700_000_000, 0)).unwrap();
    let parent = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
    let parents: Vec<&git2::Commit> = parent.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parents).unwrap();
}

// ---------------------------------------------------------------- Фаза 1

/// В истории sharkdp/bat есть файл с именем не в UTF-8: проверка не должна падать.
#[cfg(unix)]
#[test]
fn history_with_non_utf8_file_name_does_not_crash() {
    use std::os::unix::ffi::OsStrExt;
    let dir = TempDir::new("rg-q-utf8").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let odd = Path::new(std::ffi::OsStr::from_bytes(b"tests/invalid-utf8-\xff(.rs"));
    let token = format!("ghp_{}", rnd(1, ALNUM, 36));
    commit_bytes(&repo, &[(odd, format!("let t = \"{token}\";\n").as_bytes())], "odd name");
    let r = scan_with(dir.path(), ScanOptions { dependencies: false, ..Default::default() });
    assert!(r.findings.iter().any(|f| f.rule_id == "github-pat" && f.file.starts_with("tests/invalid-utf8-")), "{:#?}", r.findings);
}

// ---------------------------------------------------------------- Фаза 2: ложные срабатывания

const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Фейковый PEM-ключ: заголовок, тело base64 по 64 символа и END.
fn fake_pem(seed: u64) -> String {
    let body: Vec<String> = (0..6).map(|i| rnd(seed * 10 + i, B64, 64)).collect();
    format!("-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n", body.join("\n"))
}

fn rules(findings: &[Finding]) -> Vec<&str> {
    findings.iter().map(|f| f.rule_id.as_str()).collect()
}

#[test]
fn private_key_needs_a_real_body() {
    let key = fake_pem(10);
    assert!(rules(&find("deploy/server.key", &key)).contains(&"private-key"));
    // Маркер формата без тела (как в libssh.so или /usr/share/mime/magic)
    let marker = "-----BEGIN OPENSSH PRIVATE KEY-----\nopenssh-key-v1 bcrypt aes256-ctr none: format marker used by the parser only\n-----END OPENSSH PRIVATE KEY-----\n";
    assert!(!rules(&find("tools/keyfmt.txt", marker)).contains(&"private-key"));
    // Тело с символами вне base64 — не ключ
    let broken = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", rnd(11, "abc_def-ghi", 120));
    assert!(!rules(&find("conf/a.pem", &broken)).contains(&"private-key"));
}

#[test]
fn private_key_in_system_files_and_dummy_names_is_ignored() {
    let key = fake_pem(12);
    for path in ["usr/lib64/libssh.so.4.8.7", "usr/bin/ssh", "usr/share/mime/magic", "share/mime/packages/freedesktop.org.xml",
                 "keys/dummy.pem", "ssl/placeholder.key", "certs/test-key.pem", "certs/fake_server.key"] {
        let f = find(path, &key);
        assert!(!rules(&f).iter().any(|r| r.contains("private-key")), "{path}: {f:#?}");
    }
    // «example» в имени — не признак фейка: в leaky-repo misc-keys/putty-example.ppk настоящий
    assert!(rules(&find("ssl/server.key", &key)).contains(&"private-key"));
    assert!(rules(&find("misc-keys/example-server.key", &key)).contains(&"private-key"));
}

#[test]
fn doc_comment_examples_are_docs() {
    let f = find("lib/request.js", " *    req.auth\n *    // => { username: 'tobi', password: 'hello' }\n");
    assert!(f.iter().all(|x| x.context == "docs"), "{f:#?}");
    let pass = rnd(34, ALNUM, 14);
    let code = find("lib/db.js", &format!("const opts = {{ username: 'admin', password: '{pass}' }};\n"));
    assert!(code.iter().any(|x| x.context.is_empty()), "{code:#?}");
}

#[test]
fn rust_inline_test_modules_are_tests() {
    let pass = rnd(38, ALNUM, 14);
    let text = format!("fn run() {{}}\n\n#[cfg(test)]\nmod tests {{\n    const DB: &str = \"postgres://admin:{pass}@db.local:5432/app\";\n}}\n");
    let f = find("src/db.rs", &text);
    assert!(!f.is_empty() && f.iter().all(|x| x.context == "test"), "{f:#?}");
    // Выше модуля тестов — рабочий код
    let text = format!("const DB: &str = \"postgres://admin:{pass}@db.local:5432/app\";\n#[cfg(test)]\nmod tests {{}}\n");
    assert!(find("src/db.rs", &text).iter().any(|x| x.context.is_empty()));
}

#[test]
fn regex_patterns_are_not_passwords() {
    let f = find("rules/extra.toml", "regex = '''<password>\\s*(\\{[A-Za-z0-9+/]{20,}={0,2}\\})\\s*</password>'''\n");
    assert!(f.is_empty(), "{f:#?}");
    let pass = rnd(39, ALNUM, 14);
    assert!(!find("conf/app.toml", &format!("password = \"{pass}\"\n")).is_empty());
}

#[test]
fn private_key_assigned_to_example_variable_is_ignored() {
    let key = fake_pem(13).replace('\n', "\\n");
    for name in ["EXAMPLE_KEY", "sample_private_key", "fake_key", "test_key"] {
        let text = format!("{name} = \"{key}\"\n");
        assert!(!rules(&find("app/keys.py", &text)).contains(&"private-key"), "{name}");
    }
    let real = format!("SIGNING_KEY = \"{key}\"\n");
    assert!(rules(&find("app/keys.py", &real)).contains(&"private-key"));
}

#[test]
fn base64_encoded_private_key_is_found() {
    let encoded = b64(fake_pem(14).as_bytes());
    let f = find("k8s/secret.yaml", &format!("data:\n  tls.key: {encoded}\n"));
    assert!(f.iter().any(|x| x.rule_id == "private-key" && x.title.contains("base64")), "{f:#?}");
    // Закодированный маркер без тела — не ключ
    let marker = b64(format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----", "x_".repeat(100)).as_bytes());
    assert!(!find("k8s/secret.yaml", &format!("  tls.key: {marker}\n")).iter().any(|x| x.title.contains("base64")));
}

fn b64(data: &[u8]) -> String {
    let t = B64.as_bytes();
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | (*c.get(2).unwrap_or(&0) as u32);
        for i in 0..4 {
            if i <= c.len() { out.push(t[((n >> (18 - 6 * i)) & 63) as usize] as char) } else { out.push('=') }
        }
    }
    out
}

#[test]
fn template_values_are_not_secrets() {
    for text in ["//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n", "//npm.pkg.github.com/:_authToken=<your-token>\n"] {
        let f = find("conf/.npmrc", text);
        assert!(f.is_empty(), "{text}: {f:#?}");
    }
    for text in ["password: {{ db_password }}\n", "api_key = \"xxxxxxxxxxxxxxxx\"\n", "API_KEY=changeme\n", "secret: ${APP_SECRET}\n"] {
        let f = find("conf/settings.yml", text);
        assert!(f.is_empty(), "{text}: {f:#?}");
    }
    let token = format!("npm_{}", rnd(15, ALNUM, 36));
    assert!(rules(&find("conf/.npmrc", &format!("//registry.npmjs.org/:_authToken={token}\n"))).contains(&"npm-access-token"));
}

#[test]
fn allow_comments_hide_a_line() {
    let token = format!("ghp_{}", rnd(16, ALNUM, 36));
    assert!(find("src/a.py", &format!("t = \"{token}\"  # gitleaks:allow\n")).is_empty());
    assert!(find("src/a.py", &format!("t = \"{token}\"  // repoguard:allow\n")).is_empty());
    assert!(rules(&find("src/a.py", &format!("t = \"{token}\"\n"))).contains(&"github-pat"));
}

#[test]
fn gitleaksignore_and_secrets_baseline_are_read_not_scanned() {
    let dir = TempDir::new("rg-q-ignore").unwrap();
    let a = format!("ghp_{}", rnd(17, ALNUM, 36));
    let b = format!("ghp_{}", rnd(18, ALNUM, 36));
    let c = format!("ghp_{}", rnd(19, ALNUM, 36));
    write(dir.path(), "src/a.py", format!("x = 1\nt = \"{a}\"\n").as_bytes());
    write(dir.path(), "src/b.py", format!("t = \"{b}\"\n").as_bytes());
    write(dir.path(), "src/c.py", format!("t = \"{c}\"\n").as_bytes());
    write(dir.path(), ".gitleaksignore", b"src/a.py:github-pat:2\n");
    write(dir.path(), ".secrets.baseline", br#"{"results":{"src/b.py":[{"type":"GitHub Token","line_number":1,"hashed_secret":"0123"}]}}"#);
    let r = scan(dir.path());
    let files: Vec<&str> = r.findings.iter().map(|f| f.file.as_str()).collect();
    assert_eq!(files, ["src/c.py"], "{:#?}", r.findings);
}

#[test]
fn docs_and_examples_are_marked_not_leaks() {
    let generic = format!("api_key = \"{}\"\n", rnd(20, ALNUM, 32));
    let docs = find("docs/config.rst", &generic);
    assert!(!docs.is_empty() && docs.iter().all(|f| f.context == "docs"), "{docs:#?}");
    let example = find("examples/app/settings.py", &generic);
    assert!(!example.is_empty() && example.iter().all(|f| f.context == "example"), "{example:#?}");
    let code = find("app/settings.py", &generic);
    assert!(!code.is_empty() && code.iter().all(|f| f.context.is_empty()));
    // Ключ известного формата в README остаётся утечкой, с пометкой «в документации»
    let token = format!("ghp_{}", rnd(21, ALNUM, 36));
    let readme = find("README.md", &format!("Use `{token}`\n"));
    let pat = readme.iter().find(|f| f.rule_id == "github-pat").expect("pat in README");
    assert!(pat.context.is_empty() && pat.in_docs);
    // Тесты на Python и Ruby — тестовый контекст
    for path in ["app/test_views.py", "app/views_test.py", "app/user_spec.rb", "src/it/java/org/app/LoginIT.java"] {
        let f = find(path, &generic);
        assert!(!f.is_empty() && f.iter().all(|x| x.context == "test"), "{path}: {f:#?}");
    }
}

#[test]
fn url_credentials_on_example_hosts_are_ignored() {
    let pass = rnd(22, ALNUM, 16);
    for url in ["http://tobi:hello@example.com/", "https://user:secret@test/", "https://me:pw@api.example.org/x"] {
        assert!(!rules(&find("lib/request.js", &format!("// {url}\n"))).contains(&"repoguard-url-credentials"), "{url}");
    }
    let real = find("deploy/sync.sh", &format!("curl https://admin:{pass}@files.internal.corp/upload\n"));
    assert!(rules(&real).contains(&"repoguard-url-credentials"), "{real:#?}");
}

#[test]
fn ci_encrypted_values_are_not_entropy_leaks() {
    let enc = rnd(23, B64, 88);
    let f = find("appveyor.yml", &format!("environment:\n  token:\n    secure: {enc}\n"));
    assert!(f.is_empty(), "{f:#?}");
}

#[test]
fn irc_maven_tines_rules() {
    let pass = rnd(24, ALNUM, 14);
    assert!(rules(&find("config", &format!("IRC_PASS={pass}\n"))).contains(&"repoguard-irc-password"));
    assert!(rules(&find(".irssi/config", &format!("  /msg NickServ IDENTIFY {pass}\n"))).contains(&"repoguard-irc-nickserv-identify"));
    assert!(!rules(&find("config", "IRC_PASS=${IRC_PASS}\n")).contains(&"repoguard-irc-password"));
    let enc = format!("{{{}=}}", rnd(25, ALNUM, 43));
    assert!(rules(&find(".m2/settings.xml", &format!("<server><password>{enc}</password></server>\n"))).contains(&"maven-encrypted-password"));
    assert!(rules(&find(".m2/settings-security.xml", &format!("<settingsSecurity><master>{enc}</master></settingsSecurity>\n"))).contains(&"maven-master-password"));
    assert!(!rules(&find(".m2/settings.xml", "<password>${env.PASS}</password>\n")).contains(&"maven-encrypted-password"));
    let hex = "0123456789abcdef";
    let hook = format!("https://quiet-sky-1234.tines.com/webhook/{}/{}", rnd(26, hex, 32), rnd(27, hex, 32));
    assert!(rules(&find("ops/alert.sh", &format!("curl -X POST {hook}\n"))).contains(&"tines-webhook"));
    assert!(!rules(&find("ops/alert.sh", "curl https://quiet-sky-1234.tines.com/webhook/short/abc\n")).contains(&"tines-webhook"));
}

#[test]
fn whole_file_finding_absorbs_generic_lines() {
    let token = format!("ghp_{}", rnd(28, ALNUM, 36));
    // Открытый конфиг (.env): пароли по строкам остаются (номер строки полезен), общие правила и энтропия — нет
    let text = format!("DB_PASSWORD={}\nAPI_KEY={}\nGITHUB_TOKEN={token}\nX={}\n", rnd(29, ALNUM, 20), rnd(30, ALNUM, 32), rnd(35, B64, 60));
    let f = find(".env", &text);
    assert!(f.iter().any(|x| x.line == 0), "{f:#?}");
    assert!(f.iter().any(|x| x.rule_id == "github-pat"), "точный формат остаётся: {f:#?}");
    assert!(f.iter().any(|x| x.rule_id == "repoguard-hardcoded-password" && x.line == 1), "{f:#?}");
    assert!(f.iter().all(|x| !x.rule_id.starts_with("generic") && x.rule_id != "repoguard-high-entropy-string"), "{f:#?}");
    // Зашифрованное хранилище Firefox: только находка на весь файл
    let logins = format!("{{\"logins\": [{{\n  \"encryptedUsername\": \"{}\",\n  \"encryptedPassword\": \"{}\"\n}}]}}\n", rnd(36, B64, 80), rnd(37, B64, 80));
    let f = find(".mozilla/firefox/abc.default/logins.json", &logins);
    assert_eq!(rules(&f), ["repoguard-browser-passwords"], "{f:#?}");
}

#[test]
fn binary_strings_use_only_precise_rules() {
    let token = format!("ghp_{}", rnd(31, ALNUM, 36));
    let mut bin = b"\x7fELF\x02\x01\x01\0\0\0\0\0".to_vec();
    bin.extend(format!("\0password=\"{}\"\0secret_key={}\0", rnd(32, ALNUM, 18), rnd(33, ALNUM, 40)).as_bytes());
    bin.extend(format!("\0{token}\0").as_bytes());
    bin.extend([0u8, 1, 2, 3, 255, 254].repeat(40));
    let f = DETECTOR.scan_binary("bin/tool", &bin);
    let from_bin: Vec<&str> = f.iter().filter(|x| x.from_binary).map(|x| x.rule_id.as_str()).collect();
    assert_eq!(from_bin, ["github-pat"], "{f:#?}");
}

// ---------------------------------------------------------------- Фаза 2: зависимости и оценка

const UV_LOCK: &str = r#"
version = 1
[[package]]
name = "flask"
version = "3.1.0"
source = { editable = "." }
dependencies = [{ name = "werkzeug" }, { name = "click" }]
[package.optional-dependencies]
async = [{ name = "asgiref" }]
[package.dev-dependencies]
dev = [{ name = "pytest" }, { name = "tox" }]

[[package]]
name = "werkzeug"
version = "3.1.3"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "MarkupSafe" }]

[[package]]
name = "markupsafe"
version = "3.0.2"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "click"
version = "8.1.8"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "asgiref"
version = "3.8.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pytest"
version = "8.3.4"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "certifi" }]

[[package]]
name = "certifi"
version = "2024.1.1"
source = { registry = "https://pypi.org/simple" }
"#;

#[test]
fn uv_lock_dev_groups_are_build_scope() {
    let runtime = repoguard_core::deps::parse::uv_runtime_names(UV_LOCK).unwrap();
    for name in ["werkzeug", "markupsafe", "click", "asgiref"] {
        assert!(runtime.contains(name), "{name}: {runtime:?}");
    }
    for name in ["pytest", "certifi", "tox"] {
        assert!(!runtime.contains(name), "{name}: {runtime:?}");
    }
    assert!(repoguard_core::deps::parse::uv_runtime_names("version = 1\n").is_none());
}

const CARGO_LOCK: &str = r#"
version = 4
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["serde", "criterion", "cc"]

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "criterion"
version = "0.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["serde_cbor"]

[[package]]
name = "serde_cbor"
version = "0.11.2"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "cc"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

#[test]
fn cargo_dev_dependencies_are_build_scope() {
    let toml = "[package]\nname = \"app\"\n[dependencies]\nserde = \"1\"\n[dev-dependencies]\ncriterion = \"0.5\"\n[build-dependencies]\ncc = \"1\"\n";
    let runtime = repoguard_core::deps::parse::cargo_runtime_names(CARGO_LOCK, &[toml]).unwrap();
    assert!(runtime.contains("serde") && runtime.contains("cc"), "{runtime:?}");
    assert!(!runtime.contains("criterion") && !runtime.contains("serde-cbor"), "{runtime:?}");
    assert!(repoguard_core::deps::parse::cargo_runtime_names(CARGO_LOCK, &[]).is_none());
    // Cargo.toml — манифест, но пакетов из него не берём (иначе он читался бы как requirements.txt)
    assert!(repoguard_core::deps::is_manifest("Cargo.toml"));
    assert!(repoguard_core::deps::parse::parse("Cargo.toml", toml).is_empty());
}

#[test]
fn fixture_manifests_are_recognised() {
    use repoguard_core::deps::is_fixture_manifest;
    for p in ["tests/syntax-tests/source/Requirements.txt/requirements.txt", "examples/celery/requirements.txt",
              "testdata/go.mod", "src/__fixtures__/package-lock.json"] {
        assert!(is_fixture_manifest(p), "{p}");
    }
    for p in ["requirements.txt", "app/package.json", "contests/Cargo.lock", "e2e/package.json"] {
        assert!(!is_fixture_manifest(p), "{p}");
    }
}

fn vuln(package: &str, severity: &str, scope: &str, informational: bool) -> repoguard_core::VulnFinding {
    serde_json::from_value(serde_json::json!({
        "package": package, "version": "1.0.0", "ecosystem": "crates.io", "file": "Cargo.lock",
        "id": format!("RUSTSEC-0000-{package}"), "aliases": [], "summary": "s", "severity": severity,
        "url": "https://osv.dev", "fingerprint": package, "scope": scope, "informational": informational,
    })).unwrap()
}

#[test]
fn grade_ignores_unmaintained_fixtures_and_caps_low() {
    use repoguard_core::model::grade;
    let unmaintained: Vec<_> = (0..6).map(|i| vuln(&format!("old{i}"), "low", "runtime", true)).collect();
    assert_eq!(grade(&[], &unmaintained), 'A');
    let fixtures = vec![vuln("gitpython", "critical", "fixture", false)];
    assert_eq!(grade(&[], &fixtures), 'A');
    let low: Vec<_> = (0..10).map(|i| vuln(&format!("p{i}"), "low", "runtime", false)).collect();
    assert_eq!(grade(&[], &low), 'B');
    let critical = vec![vuln("bad", "critical", "runtime", false), vuln("worse", "critical", "runtime", false), vuln("x", "high", "runtime", false)];
    assert!(grade(&[], &critical) >= 'D', "{}", grade(&[], &critical));
}

// ---------------------------------------------------------------- Фаза 5: проверка перед коммитом

fn stage(repo: &git2::Repository, path: &str, content: &str) {
    let full = repo.workdir().unwrap().join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(&full, content).unwrap();
    let mut index = repo.index().unwrap();
    index.add_path(Path::new(path)).unwrap();
    index.write().unwrap();
}

#[test]
fn staged_scan_sees_only_added_lines() {
    use repoguard_core::staged::{blocking, scan_staged};
    let dir = TempDir::new("rg-q-staged").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    // Старый секрет уже в истории: хук его не повторяет
    let old = format!("ghp_{}", rnd(40, ALNUM, 36));
    commit_bytes(&repo, &[(Path::new("app/config.py"), format!("OLD = \"{old}\"\n").as_bytes())], "init");
    let new = format!("ghp_{}", rnd(41, ALNUM, 36));
    stage(&repo, "app/config.py", &format!("OLD = \"{old}\"\nDEBUG = True\nNEW = \"{new}\"\n"));
    // Не добавлено в индекс — не проверяется
    std::fs::write(dir.path().join("app/local.py"), format!("T = \"ghp_{}\"\n", rnd(42, ALNUM, 36))).unwrap();
    let started = std::time::Instant::now();
    let f = scan_staged(dir.path(), &DETECTOR).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(1), "{:?}", started.elapsed());
    let places: Vec<(String, usize)> = f.iter().map(|x| (x.file.clone(), x.line)).collect();
    assert_eq!(places, [("app/config.py".to_string(), 3)], "{f:#?}");
    assert_eq!(blocking(&f, repoguard_core::Severity::High).len(), 1);
    assert!(!f[0].masked_secret.contains(&new[8..]), "значение замаскировано");
}

#[test]
fn staged_scan_respects_allow_comment_and_tests() {
    use repoguard_core::staged::{blocking, scan_staged};
    let dir = TempDir::new("rg-q-staged-allow").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    stage(&repo, "src/a.py", &format!("T = \"ghp_{}\"  # repoguard:allow\n", rnd(43, ALNUM, 36)));
    stage(&repo, "tests/test_a.py", &format!("password = \"{}\"\n", rnd(44, ALNUM, 16)));
    let f = scan_staged(dir.path(), &DETECTOR).unwrap();
    assert!(blocking(&f, repoguard_core::Severity::Low).is_empty(), "{f:#?}");
    // Новый .env блокирует целиком
    stage(&repo, ".env", "DEBUG=1\n");
    let f = scan_staged(dir.path(), &DETECTOR).unwrap();
    assert!(f.iter().any(|x| x.file == ".env" && x.line == 0), "{f:#?}");
}

#[test]
fn hook_script_calls_repoguard() {
    let s = repoguard_core::staged::hook_script(r"C:\Tools\repoguard.exe");
    assert!(s.starts_with("#!/bin/sh\n") && s.contains("\"C:/Tools/repoguard.exe\" hook run") && s.contains(repoguard_core::staged::HOOK_MARK));
    let dir = TempDir::new("rg-q-hookdir").unwrap();
    git2::Repository::init(dir.path()).unwrap();
    assert!(repoguard_core::staged::hooks_dir(dir.path()).unwrap().ends_with("hooks"));
}
