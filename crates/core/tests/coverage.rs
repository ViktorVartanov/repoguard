//! Покрытие детекторов: пароли в конфигах, опасные файлы, хэши паролей, облачные ключи,
//! Django SECRET_KEY, энтропия, .env построчно, склейка одинаковых значений.
//!
//! Все секреты — фейковые и генерируются во время теста.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::model::Severity;
use repoguard_core::source::TempDir;
use repoguard_core::{report, run_scan, Detector, Finding, RuleSet, ScanOptions, ScanReport, ScanRequest, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const CRYPT: &str = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";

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

fn find(path: &str, text: &str) -> Vec<Finding> {
    DETECTOR.scan_text(path, text)
}

fn ids(path: &str, text: &str) -> Vec<String> {
    find(path, text).into_iter().map(|f| f.rule_id).collect()
}

#[track_caller]
fn assert_rule(path: &str, text: &str, rule: &str) -> Finding {
    let all = find(path, text);
    let found = all.iter().find(|f| f.rule_id == rule).cloned();
    found.unwrap_or_else(|| panic!("ожидали {rule} в {path}, нашли {:?}\n{text}", all.iter().map(|f| &f.rule_id).collect::<Vec<_>>()))
}

fn scan(dir: &Path) -> ScanReport {
    let ignored = HashSet::new();
    let options = ScanOptions { dependencies: false, ..Default::default() };
    let req = ScanRequest { target: Target::Folder(dir.into()), options, token: None, ignored: &ignored, osv_base_url: "" };
    run_scan(&req, &DETECTOR, &Silent).unwrap()
}

fn write(dir: &Path, path: &str, content: &[u8]) {
    let full = dir.join(path);
    std::fs::create_dir_all(full.parent().unwrap()).unwrap();
    std::fs::write(full, content).unwrap();
}

// ---------------------------------------------------------------- 1. Пароли в конфигах

#[test]
fn passwords_in_config_files_are_found_with_line_numbers() {
    let p = format!("Pw{}", rnd(1, ALNUM, 12));
    let cases = [
        ("wp-config.php", format!("<?php\n// db\ndefine( 'DB_PASSWORD', '{p}' );\n"), 3),
        ("public_html/config.php", format!("<?php\n    $dbuser = 'root';\n    $dbpasswd = '{p}';\n"), 3),
        ("db/robomongo.json", format!("{{\n  \"userName\" : \"mongo\",\n  \"userPassword\" : \"{p}\"\n}}\n"), 3),
        ("web/js/salesforce.js", format!("var conn = new jsforce.Connection();\nconn.login('user@corp.io', '{p}', function(err, res) {{}});\n"), 2),
        ("filezilla/filezilla.xml", format!("<Server>\n  <User>root</User>\n  <Pass>{p}</Pass>\n</Server>\n"), 3),
        ("db/dbeaver-data-sources.xml", format!("<data-sources>\n<connection host=\"localhost\" user=\"app\" password=\"{p}\"/>\n</data-sources>\n"), 2),
        ("ventrilo_srv.ini", format!("[Server]\nAuth=1\nAdminPassword={p}\n"), 3),
        ("config", format!("IRC_SERVER=irc.example.net\nIRC_PASS={p}\n"), 2),
        (".esmtprc", format!("identity bot@corp.io\n  username \"bot\"\n  password = \"{p}\"\n"), 3),
        ("deployment-config.json", format!("{{\n  \"remotePath\": \"/var/www\",\n  \"password\": \"{p}\"\n}}\n"), 3),
        (".ftpconfig", format!("{{\n  \"protocol\": \"sftp\",\n  \"pass\": \"{p}\",\n  \"promptForPass\": false\n}}\n"), 3),
        (".remote-sync.json", format!("{{\n  \"transport\": \"scp\",\n  \"password\": \"{p}\"\n}}\n"), 3),
        (".vscode/sftp.json", format!("{{\n  \"host\": \"srv\",\n  \"password\": \"{p}\"\n}}\n"), 3),
        ("sftp-config.json", format!("{{\n    \"type\": \"sftp\",\n    \"password\": \"{p}\",\n}}\n"), 3),
        ("app/src/main/resources/application.properties", format!("spring.datasource.url=jdbc:mysql://db/app\nspring.datasource.password={p}\n"), 2),
        ("config/database.yml", format!("production:\n  adapter: postgresql\n  password: {p}\n"), 3),
    ];
    for (path, text, line) in &cases {
        // IRC_PASS теперь распознаётся точнее — как пароль IRC
        let rule = if *path == "config" { "repoguard-irc-password" } else { "repoguard-hardcoded-password" };
        let f = assert_rule(path, text, rule);
        assert_eq!(f.line, *line, "{path}");
        assert_eq!(f.severity, Severity::High, "{path}");
        assert!(f.masked_secret.starts_with("Pw") && !f.masked_secret.contains(&p[4..]), "{path}: секрет не замаскирован");
    }
}

#[test]
fn jetbrains_encoded_password_is_found() {
    let encoded = rnd(2, HEX, 64);
    let text = format!("<application>\n  <component name=\"WebServers\">\n    <fileTransfer host=\"example.com\" port=\"21\" password=\"{encoded}\" username=\"root\" />\n  </component>\n</application>\n");
    assert_rule(".idea/WebServers.xml", &text, "repoguard-hardcoded-password");
}

#[test]
fn placeholders_in_configs_are_not_findings() {
    let cases = [
        ("config/database.yml", "production:\n  password: <%= ENV['DB_PASSWORD'] %>\n"),
        ("docker-compose.yml", "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: postgres\n      MYSQL_ROOT_PASSWORD: ${MYSQL_ROOT_PASSWORD}\n"),
        ("app.properties", "spring.datasource.password=${DB_PASSWORD}\n"),
        ("settings.json", "{\"password\": \"\", \"token\": null, \"apiKey\": \"YOUR_API_KEY_HERE\"}"),
        ("config.xml", "<password>changeme</password>\n<token>xxx</token>\n"),
        ("deploy.ini", "[db]\npassword = %DB_PASS%\n"),
        ("src/Login.tsx", "<input type=\"password\" name=\"password\" placeholder=\"Password\" />"),
        ("src/auth.ts", "export function login(password: string) { return api.post('/login', { password }); }"),
        ("src/i18n/en.json", "{\"password\": \"Password\", \"token\": \"Access token\"}"),
        ("config/settings.example.yml", "password: S3cretValue2024\n"),
        // Строки из чистых проектов (Django, FastAPI, Laravel), которые давали ложные срабатывания
        ("django/contrib/auth/views.py", "INTERNAL_RESET_SESSION_TOKEN = \"_password_reset_token\"\n"),
        ("django/template/base.py", "        >>> token = 'variable|default:\"x\"|date:\"Y-m-d\"'\n"),
        ("django/db/backends/oracle/creation.py", "set_password = 'ALTER USER %(user)s IDENTIFIED BY \"%(password)s\"'\n"),
        (".github/workflows/postgis.yml", "  run: initdb --username=\"user\" --auth=scram-sha-256\n"),
        ("docs/ref/settings.txt", "'PASSWORD': 'mypassword2024',\n"),
        ("compose.override.yml", "      - FIRST_SUPERUSER_PASSWORD=${FIRST_SUPERUSER_PASSWORD:?Variable not set}\n"),
        ("deploy/app.ini", "FIRST_SUPERUSER_PASSWORD=changethis\n"),
        ("app/Models/User.php", "'password' => 'hashed',\n"),
        ("backend/app/crud.py", "DUMMY_HASH = \"$argon2id$v=19$m=65536,t=3,p=4$MjQyZWE1MzBjYjJlZTI0Yw$YTU4NGM5ZTZmYjE2NzZlZjY0ZWY3ZGRkY2U2OWFjNjk\"\n"),
        ("django/contrib/auth/tokens.py", "    key_salt = \"django.contrib.auth.tokens.PasswordResetTokenGenerator\"
"),
        ("django/core/signing.py", "BASE62_ALPHABET = \"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz\"\n"),
    ];
    for (path, text) in cases {
        let found = ids(path, text);
        assert!(found.is_empty(), "ложное срабатывание в {path}: {found:?}\n{text}");
    }
}

#[test]
fn precise_rule_wins_over_key_value() {
    let gh = format!("ghp_{}", rnd(3, ALNUM, 36));
    assert_eq!(ids("config.yml", &format!("token: {gh}\n")), ["github-pat"]);
    assert_eq!(ids(".env", &format!("GITHUB_TOKEN={gh}\n")), ["repoguard-env-file", "github-pat"]);
}

// ---------------------------------------------------------------- 2. Опасные файлы

#[test]
fn dangerous_files_are_flagged_as_whole_files() {
    let cases = [
        (".git-credentials", "https://user:tok@github.com\n", "repoguard-git-credentials", Severity::Critical),
        (".netrc", "machine smtp.corp.io login bot password x\n", "repoguard-netrc", Severity::High),
        ("db/.pgpass", "localhost:5432:db:app:x\n", "repoguard-pgpass", Severity::High),
        ("proftpdpasswd", "ftp:x:1:1::/home:/bin/sh\n", "repoguard-ftp-passwd", Severity::High),
        ("web/.htpasswd", "admin:x\n", "repoguard-htpasswd", Severity::High),
        ("etc/shadow", "root:*:17431:0:99999:7:::\n", "repoguard-shadow-file", Severity::Critical),
        (".mozilla/firefox/logins.json", "{\"logins\": []}", "repoguard-browser-passwords", Severity::Critical),
        ("keys/server.ppk", "PuTTY-User-Key-File-2: ssh-rsa\n", "repoguard-private-key-file", Severity::Critical),
        ("jenkins/credentials.xml", "<password>{AQAAABAAAAA}</password>", "repoguard-jenkins-credentials", Severity::High),
        ("cloud/.s3cfg", "[default]\nhost_base = s3.amazonaws.com\n", "repoguard-cloud-credentials", Severity::Critical),
        ("public_html/wp-config.php", "<?php\n", "repoguard-wordpress-config", Severity::High),
        ("api/.env.production", "X=1\n", "repoguard-env-file", Severity::High),
    ];
    for (path, text, rule, severity) in cases {
        let f = assert_rule(path, text, rule);
        assert_eq!((f.line, f.severity), (0, severity), "{path}");
        assert!(f.masked_secret.is_empty());
        assert!(!f.advice.is_empty() && !f.advice_en.is_empty());
    }
    for harmless in ["deploy/id_rsa.pub", ".env.example", "certs/fullchain.pem", ".npmrc"] {
        let found = ids(harmless, "registry=https://registry.npmjs.org/\n");
        assert!(found.iter().all(|i| !i.starts_with("repoguard-")), "{harmless}: {found:?}");
    }
}

#[test]
fn binary_dangerous_files_are_flagged_by_name() {
    let dir = TempDir::new("rg-cov-binary").unwrap();
    let d = dir.path();
    let blob = [0u8, 159, 146, 150, 0, 1, 2, 3, 0];
    write(d, "android/app/release.jks", &blob);
    write(d, "ios/dist.p12", &blob);
    write(d, ".mozilla/firefox/abc.default/key4.db", &blob);
    write(d, "assets/logo.bin", &blob);
    let r = scan(d);
    let mut got: Vec<(&str, &str)> = r.findings.iter().map(|f| (f.file.as_str(), f.rule_id.as_str())).collect();
    got.sort();
    assert_eq!(got, [
        (".mozilla/firefox/abc.default/key4.db", "repoguard-browser-passwords"),
        ("android/app/release.jks", "repoguard-private-key-file"),
        ("ios/dist.p12", "repoguard-private-key-file"),
    ]);
}

#[test]
fn custom_rules_disable_builtin_checks() {
    let only = Detector::rules_only(RuleSet::builtin().unwrap());
    assert!(only.scan_text(".env", "DB_PASSWORD=Kx9mQ2vLp7aa\n").is_empty());
    assert!(only.scan_path("keys/app.p12").is_empty());
}

// ---------------------------------------------------------------- 3. Хэши паролей

#[test]
fn password_hashes_are_found() {
    let hashes = [
        format!("$2y$12${}", rnd(10, CRYPT, 53)),
        format!("$2b$10${}", rnd(11, CRYPT, 53)),
        format!("$6${}${}", rnd(12, CRYPT, 16), rnd(13, CRYPT, 86)),
        format!("$5$rounds=5000${}${}", rnd(14, CRYPT, 16), rnd(15, CRYPT, 43)),
        format!("$1${}${}", rnd(16, CRYPT, 8), rnd(17, CRYPT, 22)),
        format!("$apr1${}${}", rnd(18, CRYPT, 8), rnd(19, CRYPT, 22)),
        format!("$argon2id$v=19$m=65536,t=3,p=4${}${}", rnd(20, ALNUM, 22), rnd(21, ALNUM, 43)),
    ];
    for h in &hashes {
        for (path, text) in [
            ("db/users.sql", format!("INSERT INTO users VALUES (1, 'rogers63', '{h}', 1);\n")),
            ("etc/shadow.bak", format!("root:{h}:17431:0:99999:7:::\n")),
        ] {
            let f = assert_rule(path, &text, "repoguard-password-hash");
            assert_eq!(f.severity, Severity::High);
        }
    }
    // Хэш слова «password» из фабрик Laravel — публичный пример
    assert!(ids("app/Models/User.php", "'password' => '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',").is_empty());
    // «$1$» в регулярке замены — не хэш
    assert!(ids("src/a.js", "s.replace(/(\\d+)/g, '$1$2');").is_empty());
}

// ---------------------------------------------------------------- 4. Django и энтропия

#[test]
fn django_secret_key_is_found() {
    let key = rnd(30, "abcdefghijklmnopqrstuvwxyz0123456789!@#%^&*(-_=+)", 50);
    let f = assert_rule("web/django/settings.py", &format!("import os\n\nSECRET_KEY = '{key}'\nDEBUG = True\n"), "django-secret-key");
    assert_eq!((f.line, f.severity), (3, Severity::High));
    assert_rule("app.py", &format!("app.config['SECRET_KEY'] = \"{key}\"\n"), "django-secret-key");
    assert_rule("settings.py", &format!("SECRET_KEY = os.environ.get('SECRET_KEY', '{key}')\n"), "django-secret-key");
    for safe in [
        "SECRET_KEY = os.environ['DJANGO_SECRET_KEY']\n",
        "SECRET_KEY = os.getenv('SECRET_KEY')\n",
        "SECRET_KEY = 'change-me-in-production-please'\n",
    ] {
        assert!(ids("settings.py", safe).is_empty(), "{safe}: {:?}", ids("settings.py", safe));
    }
}

#[test]
fn high_entropy_strings_are_found_only_when_nothing_else_matches() {
    // Те же строки, что в юнит-тесте entropy.rs (проверены на пороге 4.5)
    let a = rnd(1, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", 64);
    let b = rnd(2, B64, 88);
    let found = find("high-entropy-misc.txt", &format!("HES1:{a}\nHES2:{b}=\n"));
    let lines: Vec<(usize, &str, Severity)> = found.iter().map(|f| (f.line, f.rule_id.as_str(), f.severity)).collect();
    assert_eq!(lines, [(1, "repoguard-high-entropy-string", Severity::Medium), (2, "repoguard-high-entropy-string", Severity::Medium)]);
    // Если на строке уже есть находка — энтропия молчит
    let p = rnd(42, ALNUM, 40);
    assert_eq!(ids("config.yml", &format!("api_secret: {p}\n")), ["repoguard-hardcoded-secret"]);
    // Хэши в lock-файле и коммиты — не секреты
    let sha = rnd(43, HEX, 40);
    assert!(ids("Cargo.lock", &format!("checksum = \"{}\"\n", rnd(44, HEX, 64))).is_empty());
    assert!(ids("deploy.txt", &format!("deployed commit {sha}\n")).is_empty());
}

// ---------------------------------------------------------------- 5. Облачные ключи

#[test]
fn cloud_keys_are_critical_with_specific_advice() {
    let aws = rnd(50, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789/+", 40);
    let f = assert_rule("cloud/.credentials", &format!("[default]\naws_access_key_id = AKIA{}\naws_secret_access_key = {aws}\n", rnd(51, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)), "aws-secret-access-key");
    assert_eq!((f.line, f.severity), (3, Severity::Critical));
    assert!(f.advice.contains("AWS IAM"));

    let s3 = assert_rule("cloud/.s3cfg", &format!("[default]\naccess_key = AKIA{}\nsecret_key = {aws} # s3\n", rnd(52, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16)), "aws-s3cfg-secret-key");
    assert_eq!(s3.severity, Severity::Critical);

    let gcp = format!(
        "{{\n  \"type\": \"service_account\",\n  \"project_id\": \"demo\",\n  \"private_key_id\": \"{}\",\n  \"client_email\": \"x@demo.iam.gserviceaccount.com\"\n}}\n",
        rnd(53, HEX, 40)
    );
    let g = assert_rule("deploy/gcp-key.json", &gcp, "gcp-service-account-key");
    assert_eq!(g.severity, Severity::Critical);
    assert!(g.advice.contains("Service Accounts"));

    let azure = format!("STORAGE=DefaultEndpointsProtocol=https;AccountName=myapp;AccountKey={}==;EndpointSuffix=core.windows.net\n", rnd(54, B64, 86));
    assert_eq!(assert_rule("appsettings.env", &azure, "azure-storage-connection-string").severity, Severity::Critical);

    let tug = assert_rule("cloud/.tugboat", &format!("---\nauthentication:\n  client_key: {}\n  api_key: {}\n", rnd(55, HEX, 32), rnd(56, HEX, 32)), "digitalocean-tugboat-api-key");
    assert_eq!((tug.line, tug.severity), (4, Severity::Critical));
    assert_rule(".env.production", &format!("DIGITALOCEAN_TOKEN={}\n", rnd(57, HEX, 64)), "digitalocean-legacy-token");

    let heroku = assert_rule("cloud/heroku.json", &format!("{{\n  \"heroku\": {{\n    \"HEROKU_API_KEY\": \"{}\"\n  }}\n}}\n", rnd(58, HEX, 32)), "heroku-api-key-legacy");
    assert_eq!(heroku.severity, Severity::Critical);
    assert!(heroku.advice.contains("Heroku"));

    // Пара без имён полей: client("AKIA…", "секрет")
    let pair = format!("db = aws_lib.connect(\"AKIA{}\", \"{aws}\")
", rnd(59, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16));
    assert_eq!(assert_rule("bucket_s3.py", &pair, "aws-secret-access-key-paired").severity, Severity::Critical);

    // Публичные примеры из документации — не ключи
    assert!(ids("cloud/creds.ini", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n").is_empty());
    let azurite = "UseDevelopment=DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==;\n";
    assert!(ids("local.settings.env", azurite).is_empty(), "{:?}", ids("local.settings.env", azurite));
}

// ---------------------------------------------------------------- 6. .env построчно

#[test]
fn env_file_is_flagged_and_parsed_line_by_line() {
    let app_key = format!("base64:{}=", rnd(60, B64, 43));
    let db = format!("Db{}", rnd(61, ALNUM, 10));
    let redis = format!("Rd{}!", rnd(62, ALNUM, 8));
    let text = format!("APP_ENV=local\nAPP_KEY={app_key}\n\nDB_HOST=localhost\nDB_USERNAME=root\nDB_PASSWORD={db}\nREDIS_PASSWORD={redis}\nMAIL_PASSWORD=null\n");
    let found = find("web/var/www/.env", &text);
    let got: Vec<(&str, usize)> = found.iter().map(|f| (f.rule_id.as_str(), f.line)).collect();
    assert_eq!(got, [
        ("repoguard-env-file", 0),
        ("repoguard-hardcoded-secret", 2),
        ("repoguard-hardcoded-password", 6),
        ("repoguard-hardcoded-password", 7),
    ]);
}

// ---------------------------------------------------------------- 7. Склейка одинаковых значений

#[test]
fn same_value_in_several_places_is_one_finding() {
    let dir = TempDir::new("rg-cov-dupes").unwrap();
    let d = dir.path();
    let auth = rnd(70, B64, 64);
    let block = |indent: &str| format!("{indent}\"https://index.docker.io/v1/\": {{\n{indent}  \"auth\": \"{auth}\"\n{indent}}},\n{indent}\"https://hub.docker.com/\": {{\n{indent}  \"auth\": \"{auth}\"\n{indent}}}\n");
    write(d, ".docker/.dockercfg", format!("{{\n{}}}\n", block("  ")).as_bytes());
    write(d, ".docker/config.json", format!("{{\n  \"auths\": {{\n{}  }}\n}}\n", block("    ")).as_bytes());
    let r = scan(d);
    let values: Vec<_> = r.findings.iter().filter(|f| f.line > 0).collect();
    assert_eq!(values.len(), 1, "{:#?}", r.findings);
    let f = values[0];
    assert_eq!(f.rule_id, "docker-registry-auth");
    assert_eq!(f.other_locations.len(), 3, "{:?}", f.other_locations);
    // Файлы целиком остаются отдельными находками
    assert_eq!(r.findings.iter().filter(|f| f.rule_id == "repoguard-docker-auth-file").count(), 2);

    // Ни в одном формате отчёта нет полного значения
    for (fmt, text) in [("json", report::to_json(&r)), ("sarif", report::to_sarif(&r)), ("html", report::to_html(&r, report::Lang::Ru))] {
        assert!(!text.contains(&auth[4..]), "значение утекло в {fmt}");
    }
    assert!(report::to_html(&r, report::Lang::Ru).contains("то же значение ещё в:"));
}

// ---------------------------------------------------------------- 8. Живые конфиги и форматы файлов

/// Строки найденных значений: (правило, строка).
fn lines(path: &str, text: &str) -> Vec<(String, usize)> {
    find(path, text).into_iter().filter(|f| f.line > 0).map(|f| (f.rule_id, f.line)).collect()
}

#[test]
fn credential_stores_report_the_line_even_for_weak_passwords() {
    // В хранилищах паролей значение настоящее, даже если оно слабое
    let cases: [(&str, &str, usize); 7] = [
        (".netrc", "machine imap.corp.io login bot password pass123\nmachine smtp.corp.io login bot password admin\n", 2),
        ("db/.pgpass", "#hostname:port:database:username:password\nlocalhost:5432:app:root:password\n", 1),
        (".esmtprc", "identity bot@corp.io\n  username \"bot\"\n  password \"letmein\"\n", 1),
        ("filezilla/filezilla.xml", "<Server>\n  <User>root</User>\n  <Pass>ExamplePass1</Pass>\n</Server>\n", 1),
        (".bash_profile", "export RDS_PASSWORD='dummypass'\nexport HEROKU_API_KEY='sample-key-value'\nexport PATH=$PATH:/opt/bin\n", 2),
        ("db/dbeaver-data-sources.xml", "<connection host=\"localhost\" user=\"user\" password=\"user\"/>\n", 1),
        (".mozilla/firefox/logins.json", &format!("{{\"logins\": [{{\n  \"encryptedUsername\": \"{}\",\n  \"encryptedPassword\": \"{}\"\n}}]}}\n", rnd(80, B64, 80), rnd(81, B64, 80)), 0),
    ];
    for (path, text, expected) in cases {
        let got = lines(path, text);
        assert_eq!(got.len(), expected, "{path}: {got:?}");
    }
    // Ссылки на переменные и пустые значения не находим и там
    assert!(lines(".bash_profile", "export DB_PASSWORD=$PGPASSWORD\nexport API_TOKEN=\"${TOKEN}\"\nexport SECRET_KEY=\n").is_empty());
    assert!(lines(".netrc", "machine x login y password\n").is_empty());
    // Комментарии со словом password в живых конфигах — не пароль
    assert!(lines(".bash_profile", "# password for the db is in vault\nexport PATH=$PATH:/opt\n").is_empty());
    assert!(lines(".netrc", "# password stored elsewhere\nmachine x login y password s3cr3tpw\n").len() == 1);
    assert!(lines("public_html/wp-config.php", "<?php\n/** The password used by the database user */\n").is_empty());
}

#[test]
fn wordpress_salts_with_spaces_are_found() {
    let salt = |seed| rnd(seed, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !#%()*+,-.:;<=>?@[]^_{|}~", 64);
    let text = format!(
        "<?php\ndefine('AUTH_KEY', '{}');\ndefine('LOGGED_IN_KEY', '{}');\ndefine('NONCE_KEY', '{}');\ndefine('AUTH_SALT', '{}');\n",
        salt(90), salt(91), salt(92), salt(93)
    );
    let got = lines("site/wp-config.php", &text);
    assert_eq!(got.iter().map(|(_, l)| *l).collect::<Vec<_>>(), [2, 3, 4, 5], "{got:?}");
}

#[test]
fn file_format_rules() {
    let tok = rnd(100, ALNUM, 24);
    let f = assert_rule(".git-credentials", &format!("https://dev@corp.io:{tok}@github.com\n"), "repoguard-url-credentials");
    assert_eq!((f.line, f.severity), (1, Severity::High));
    assert_rule("ci/deploy.sh", &format!("git push https://bot:{tok}@gitlab.com/org/app.git\n"), "repoguard-url-credentials");
    for safe in [
        "git clone https://user:password@github.com/org/repo.git\n",
        "url = https://${GIT_USER}:${GIT_TOKEN}@github.com/org/repo\n",
        "see http://localhost:8080/path and git@github.com:org/repo.git\n",
    ] {
        assert!(ids("ci/deploy.sh", safe).is_empty(), "{safe}: {:?}", ids("ci/deploy.sh", safe));
    }
    assert!(ids("README.md", &format!("https://dev:{tok}@github.com\n")).iter().all(|i| i != "repoguard-url-credentials"));

    let key = assert_rule("config/master.key", &rnd(101, HEX, 32), "rails-master-key");
    assert_eq!((key.line, key.severity), (1, Severity::Critical));

    let ppk = format!(
        "PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\nPublic-Lines: 1\n{}\nPrivate-Lines: 2\n{}\n{}\nPrivate-MAC: {}\n",
        rnd(102, B64, 64), rnd(103, B64, 64), rnd(104, B64, 20), rnd(105, HEX, 40)
    );
    assert_eq!(assert_rule("keys/server.ppk", &ppk, "putty-private-key").line, 6);
}

#[test]
fn ignoring_one_place_keeps_the_other_places() {
    let dir = TempDir::new("rg-cov-ignore-dupes").unwrap();
    let d = dir.path();
    let token = format!("ghp_{}", rnd(110, ALNUM, 36));
    write(d, "a/config.yml", format!("token: {token}\n").as_bytes());
    write(d, "b/config.yml", format!("token: {token}\n").as_bytes());
    let first = scan(d);
    let gh: Vec<_> = first.findings.iter().filter(|f| f.rule_id == "github-pat").collect();
    assert_eq!(gh.len(), 1);
    assert_eq!(gh[0].other_locations.len(), 1);

    // Пометили первое место как ложное срабатывание — второе остаётся отдельной находкой
    let ignored: HashSet<String> = [gh[0].fingerprint.clone()].into();
    let options = ScanOptions { dependencies: false, ..Default::default() };
    let req = ScanRequest { target: Target::Folder(d.into()), options, token: None, ignored: &ignored, osv_base_url: "" };
    let second = run_scan(&req, &DETECTOR, &Silent).unwrap();
    let rest: Vec<_> = second.findings.iter().filter(|f| f.rule_id == "github-pat").collect();
    assert_eq!(rest.len(), 1, "{:#?}", second.findings);
    assert_ne!(rest[0].file, gh[0].file);
    assert!(rest[0].other_locations.is_empty());
}
