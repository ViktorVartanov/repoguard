//! Замечания после проверки OWASP/wrongsecrets: блок «Что сделать сначала», вся история,
//! KeePass, версии и тестовые векторы, SealedSecret, Maven/Gradle, тестовые папки, бинарники.
//!
//! Все секреты — фейковые и генерируются во время теста.

use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use repoguard_core::deps::parse;
use repoguard_core::files::Manifest;
use repoguard_core::model::{DependencyScope, Severity};
use repoguard_core::report::{self, Lang};
use repoguard_core::source::TempDir;
use repoguard_core::{run_scan, Detector, Finding, RuleSet, ScanOptions, ScanReport, ScanRequest, Silent, Target};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const B64: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const UPPER: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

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

fn rules(path: &str, text: &str) -> Vec<String> {
    find(path, text).into_iter().map(|f| f.rule_id).collect()
}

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

fn scan(dir: &Path) -> ScanReport {
    scan_with(dir, ScanOptions { dependencies: false, ..Default::default() })
}

fn commit(repo: &git2::Repository, files: &[(&str, &str)], message: &str) {
    let root = repo.workdir().unwrap().to_path_buf();
    let mut index = repo.index().unwrap();
    for (path, content) in files {
        let full = root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(&full, content).unwrap();
        index.add_path(Path::new(path)).unwrap();
    }
    index.write().unwrap();
    let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
    let sig = git2::Signature::new("Test Author", "test@example.com", &git2::Time::new(1_700_000_000, 0)).unwrap();
    let parent = repo.head().ok().and_then(|h| h.peel_to_commit().ok());
    let parents: Vec<&git2::Commit> = parent.iter().collect();
    repo.commit(Some("HEAD"), &sig, &sig, message, &tree, &parents).unwrap();
}

fn aws_key(seed: u64) -> String {
    format!("AKIA{}", rnd(seed, UPPER, 16))
}

// ---------------------------------------------------------------- 2. Вся история по умолчанию

#[test]
fn full_history_is_the_default_and_old_secrets_say_before_depth() {
    assert_eq!(ScanOptions::default().max_commits, repoguard_core::engine::FULL_HISTORY);

    let dir = TempDir::new("rg-ws-depth").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let token = format!("ghp_{}", rnd(201, ALNUM, 36));
    commit(&repo, &[("config.yml", &format!("token: {token}\n"))], "old secret");
    for i in 0..3 {
        commit(&repo, &[(&format!("notes/{i}.txt"), "hello\n")], "more");
    }

    // Вся история: у секрета есть коммит
    let full = scan(dir.path());
    let f = full.findings.iter().find(|f| f.rule_id == "github-pat").expect("токен");
    assert!(f.commit.is_some());
    assert!(!full.stats.history_truncated);

    // Глубина 2: коммит неизвестен, но отчёт объясняет почему, а не ставит «—»
    let short = scan_with(dir.path(), ScanOptions { dependencies: false, max_commits: 2, ..Default::default() });
    let f = short.findings.iter().find(|f| f.rule_id == "github-pat").expect("токен");
    assert!(f.commit.is_none());
    assert!(short.stats.history_truncated);
    let html = report::to_html(&short, Lang::Ru);
    assert!(html.contains("внесено раньше проверенной глубины (проверено коммитов: 2)"), "нет пояснения в HTML");
    assert!(report::to_html(&short, Lang::En).contains("added before the scanned depth (2 commits checked)"));
}

// ---------------------------------------------------------------- 3. KeePass и строка 0

#[test]
fn keepass_database_is_a_whole_file_finding_without_line_or_value() {
    let dir = TempDir::new("rg-ws-kdbx").unwrap();
    // Сигнатура KeePass 2.x + случайные байты с нулями
    let mut kdbx = vec![0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00];
    kdbx.extend(rnd(301, B64, 200).bytes());
    write(dir.path(), "src/test/resources/alibabacreds.kdbx", &kdbx);
    let r = scan(dir.path());
    let f = r.findings.iter().find(|f| f.file.ends_with(".kdbx")).expect("kdbx найден");
    assert_eq!(f.rule_id, "repoguard-keepass-database");
    assert_eq!(f.title, "KeePass database");
    assert_eq!((f.line, f.masked_secret.as_str()), (0, ""));
    // Хранилище в папке test — не прячем в «тестовые» и не ниже «Среднего»
    assert_eq!(f.context, "");
    assert!(f.severity >= Severity::Medium);

    for html in [report::to_html(&r, Lang::Ru), report::to_html(&r, Lang::En)] {
        assert!(!html.contains("alibabacreds.kdbx:0"), "строка 0 в HTML");
        assert!(!html.contains("<code></code>"), "пустой <code> в HTML");
    }
    assert!(!r.summary.actions.iter().any(|a| a.text.contains(".kdbx:0")));
}

// ---------------------------------------------------------------- 4. Номера версий

#[test]
fn version_numbers_and_image_tags_are_not_secrets() {
    let negatives = [
        ("Dockerfile.web", "FROM jeroenwillemsen/wrongsecrets:1.15.1RC1-no-vault\n"),
        ("k8s/secret-challenge-vault-deployment.yml", "      containers:\n        - image: jeroenwillemsen/wrongsecrets:1.15.1RC1-k8s-vault\n"),
        ("fly.toml", "[build]\n  image = \"docker.io/jeroenwillemsen/wrongsecrets:1.15.0\"\n"),
        ("okteto/k8s/deployment.yml", "        - image: wrongsecrets:v1.15.0-RC1\n"),
        ("app.yml", "secrets_version: 1.15.0RC1\n"),
        ("app.yml", "keycloak_version: \"26.0.7\"\n"),
        ("deploy.yml", "image: ghcr.io/org/app-secrets@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"),
    ];
    for (path, text) in negatives {
        let found = rules(path, text);
        assert!(!found.iter().any(|r| r == "generic-api-key" || r.starts_with("repoguard-hardcoded")), "{path}: {found:?}\n{text}");
    }
    // Настоящий токен рядом с версией по-прежнему находится
    let token = rnd(401, ALNUM, 32);
    let found = rules("app.yml", &format!("version: 1.15.0\napi_secret: {token}\n"));
    assert!(found.iter().any(|r| r == "generic-api-key" || r == "repoguard-hardcoded-secret"), "{found:?}");
    // Значение «похоже на версию», но имя поля явно про пароль или токен — фильтр версий его не трогает
    use repoguard_core::detect::is_version_reference;
    assert!(!is_version_reference("1.15.0", "db_password: 1.15.0", ""));
    assert!(!is_version_reference("2.0.1", "auth_token = 2.0.1", ""));
    assert!(is_version_reference("1.15.0", "app_version: 1.15.0", ""));
    assert!(is_version_reference("1.15.1RC1-no-vault", "wrongsecrets:1.15.1RC1-no-vault", "FROM jeroenwillemsen/wrongsecrets:1.15.1RC1-no-vault"));
    assert!(!is_version_reference(&rnd(402, ALNUM, 32), "api_secret: x", ""));
}

// ---------------------------------------------------------------- 5. Тестовые векторы

#[test]
fn documented_test_vectors_are_not_secrets() {
    let aes = "/*\n  key:\n    2b7e151628aed2a6abf7158809cf4f3c\n\n  resulting cipher\n    3ad77bb40d7a3660a89ecaf32466ef97\n*/\nstatic const uint8_t key[] = \"2b7e151628aed2a6abf7158809cf4f3c\";\n";
    assert!(find("src/main/resources/executables/decrypt/lib/aes.c", aes).is_empty(), "{:?}", rules("aes.c", aes));
    let aws = concat!("aws_access_key_id = AK", "IAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/", "K7MDENG/bPxRfiCYEXAMPLEKEY\n");
    assert!(find("docs/aws.ini", aws).is_empty(), "{:?}", rules("docs/aws.ini", aws));
    let jwt = "token = \"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\"\n";
    assert!(find("src/auth.js", jwt).is_empty(), "{:?}", rules("src/auth.js", jwt));
    // Похожий, но другой ключ — находка
    let other = format!("api_key = \"{}\"\n", rnd(501, ALNUM, 32));
    assert!(!find("src/crypto.py", &other).is_empty());
}

// ---------------------------------------------------------------- 6. SealedSecret

#[test]
fn sealed_secrets_are_low_and_never_generic() {
    let v1 = format!("AgAR{}", rnd(601, B64, 300));
    let v2 = format!("AgBy{}", rnd(602, B64, 300));
    let json = format!(r#"{{
  "kind": "SealedSecret",
  "apiVersion": "bitnami.com/v1alpha1",
  "metadata": {{ "name": "challenge48", "namespace": "default" }},
  "spec": {{
    "encryptedData": {{
      "secret": "{v1}",
      "api_token": "{v2}"
    }}
  }}
}}
"#);
    let yaml = format!("apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata:\n  name: db\nspec:\n  encryptedData:\n    password: {v1}\n    secret_key: {v2}\n");
    for (path, text) in [("k8s/sealed-challenge48.json", json.as_str()), ("k8s/sealed.yml", yaml.as_str())] {
        let found = find(path, text);
        assert!(!found.is_empty(), "{path}: значения видны как sealed");
        for f in &found {
            assert_eq!(f.rule_id, "repoguard-sealed-secret", "{path}: {:?}", found.iter().map(|f| &f.rule_id).collect::<Vec<_>>());
            assert_eq!(f.severity, Severity::Low);
            assert_eq!(f.title, "Sealed secret (encrypted)");
            assert!(f.advice.contains("Sealed Secrets"));
        }
    }
    // Тот же ключ в обычном Secret — по-прежнему находка
    let plain = format!("apiVersion: v1\nkind: Secret\nstringData:\n  secret_key: {}\n", rnd(603, ALNUM, 32));
    assert!(find("k8s/secret.yml", &plain).iter().any(|f| f.rule_id != "repoguard-sealed-secret" && f.severity >= Severity::Medium));
}

// ---------------------------------------------------------------- 7. Maven и Gradle

#[test]
fn maven_pom_uses_properties_and_dependency_management() {
    let pom = r#"<?xml version="1.0"?>
<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.2.0</version>
  </parent>
  <groupId>org.owasp</groupId>
  <artifactId>wrongsecrets</artifactId>
  <version>1.15.1RC1-SNAPSHOT</version>
  <properties>
    <lombok.version>1.18.30</lombok.version>
    <jackson.version>2.9.8</jackson.version>
  </properties>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.bouncycastle</groupId>
        <artifactId>bcprov-jdk18on</artifactId>
        <version>1.70</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <!-- <dependency><groupId>x</groupId><artifactId>commented</artifactId><version>1.0</version></dependency> -->
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-databind</artifactId>
      <version>${jackson.version}</version>
    </dependency>
    <dependency>
      <groupId>org.bouncycastle</groupId>
      <artifactId>bcprov-jdk18on</artifactId>
    </dependency>
    <dependency>
      <groupId>org.projectlombok</groupId>
      <artifactId>lombok</artifactId>
      <version>${lombok.version}</version>
      <scope>provided</scope>
    </dependency>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
      <version>4.12</version>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
  </dependencies>
  <build>
    <plugins>
      <plugin><groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId><version>3.11.0</version></plugin>
    </plugins>
  </build>
</project>
"#;
    assert!(parse::is_manifest("pom.xml"));
    let pkgs = parse::parse("pom.xml", pom);
    let get = |name: &str| pkgs.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("{name}: {pkgs:#?}"));
    assert_eq!(get("com.fasterxml.jackson.core:jackson-databind").version, "2.9.8");
    assert_eq!(get("com.fasterxml.jackson.core:jackson-databind").ecosystem, "Maven");
    assert_eq!(get("com.fasterxml.jackson.core:jackson-databind").scope, DependencyScope::Runtime);
    assert_eq!(get("org.bouncycastle:bcprov-jdk18on").version, "1.70", "версия из dependencyManagement");
    assert_eq!(get("org.projectlombok:lombok").scope, DependencyScope::Dev, "provided");
    assert_eq!(get("junit:junit").scope, DependencyScope::Dev, "test");
    assert!(!pkgs.iter().any(|p| p.name.contains("commented") || p.name.contains("maven-compiler-plugin")));
    assert_eq!(pkgs.len(), 4);
    // Версию spring-boot-starter-web задаёт родительский POM: не угадываем, а пишем в замечании
    let (_, unresolved) = parse::maven_pom(pom);
    assert_eq!(unresolved, 1);
    let notes = repoguard_core::deps::coverage_warnings(&[Manifest { path: "pom.xml".into(), content: pom.into() }]);
    let note = notes.iter().find(|n| n.kind == "dependencyCoverage").expect("замечание о покрытии Maven");
    assert!(note.ru.contains("только прямые") && note.ru.contains("1 зависимость без явной версии"), "{}", note.ru);
}

#[test]
fn gradle_build_lockfile_and_catalog() {
    let groovy = "ext {\n  jacksonVersion = '2.9.8'\n}\ndependencies {\n  implementation 'org.apache.commons:commons-text:1.9'\n  implementation \"com.fasterxml.jackson.core:jackson-databind:$jacksonVersion\"\n  testImplementation 'junit:junit:4.12'\n  compileOnly group: 'org.projectlombok', name: 'lombok', version: '1.18.30'\n  implementation 'org.springframework.boot:spring-boot-starter-web'\n  implementation \"io.netty:netty-all:4.1.+\"\n}\n";
    let pkgs = parse::parse("build.gradle", groovy);
    let get = |name: &str| pkgs.iter().find(|p| p.name == name).unwrap_or_else(|| panic!("{name}: {pkgs:#?}"));
    assert_eq!(get("org.apache.commons:commons-text").version, "1.9");
    assert_eq!(get("com.fasterxml.jackson.core:jackson-databind").version, "2.9.8");
    assert_eq!(get("junit:junit").scope, DependencyScope::Dev);
    assert_eq!(get("org.projectlombok:lombok").scope, DependencyScope::Dev);
    assert!(!pkgs.iter().any(|p| p.name.contains("netty") || p.name.contains("starter-web")));

    let kts = "dependencies {\n    implementation(\"org.yaml:snakeyaml:1.33\")\n    testImplementation(\"org.mockito:mockito-core:5.0.0\")\n}\n";
    let pkgs = parse::parse("app/build.gradle.kts", kts);
    assert_eq!(pkgs.len(), 2, "{pkgs:#?}");
    assert!(pkgs.iter().any(|p| p.name == "org.yaml:snakeyaml" && p.scope == DependencyScope::Runtime));

    let lock = "# This is a Gradle generated file\norg.yaml:snakeyaml:1.33=compileClasspath,runtimeClasspath\norg.hamcrest:hamcrest:2.2=testCompileClasspath,testRuntimeClasspath\nempty=annotationProcessor\n";
    let pkgs = parse::parse("gradle.lockfile", lock);
    assert_eq!(pkgs.len(), 2);
    assert!(pkgs.iter().any(|p| p.name == "org.hamcrest:hamcrest" && p.scope == DependencyScope::Dev));

    let catalog = "[versions]\nguava = \"31.0-jre\"\n[libraries]\nguava = { module = \"com.google.guava:guava\", version.ref = \"guava\" }\nlog4j = \"org.apache.logging.log4j:log4j-core:2.14.1\"\n";
    let pkgs = parse::parse("gradle/libs.versions.toml", catalog);
    assert!(pkgs.iter().any(|p| p.name == "com.google.guava:guava" && p.version == "31.0-jre"), "{pkgs:#?}");
    assert!(pkgs.iter().any(|p| p.name == "org.apache.logging.log4j:log4j-core" && p.version == "2.14.1"));
}

#[test]
fn report_lists_found_and_unsupported_ecosystems() {
    let m = |path: &str, content: &str| Manifest { path: path.into(), content: content.into() };
    let manifests = [
        m("package-lock.json", r#"{"lockfileVersion":3,"packages":{}}"#),
        m("pom.xml", "<project></project>"),
        m("aws/go.mod", "module x\n"),
        m("mobile/pubspec.lock", "packages:\n"),
        m("build.sbt", "libraryDependencies += \"a\" % \"b\" % \"1\"\n"),
    ];
    let note = repoguard_core::deps::ecosystems_note(&manifests).expect("замечание");
    assert_eq!(note.kind, "dependencyEcosystems");
    for part in ["npm (1 файл)", "Java (Maven) (1 файл)", "Go (1 файл)", "Dart (pub) — mobile/pubspec.lock", "Scala (sbt) — build.sbt"] {
        assert!(note.ru.contains(part), "{part}: {}", note.ru);
    }
    for name in ["pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile", "requirements.txt", "poetry.lock", "go.mod", "Cargo.lock", "app.csproj", "packages.lock.json", "composer.lock"] {
        assert_eq!(parse::manifest_ecosystem(name).map(|e| e.1), Some(true), "{name}");
    }
}

// ---------------------------------------------------------------- 8. Зависимости в тестовых папках

#[test]
fn dependencies_in_test_folders_are_build_and_test_scope() {
    let lock = r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"serialize-javascript":"6.0.0"}},"node_modules/serialize-javascript":{"version":"6.0.0"}}}"#;
    let m = |path: &str| Manifest { path: path.into(), content: lock.into() };
    // Папки test/, tests/ — фикстуры (отдельный блок, на оценку не влияют); e2e/ — зависимости для тестов
    for (path, scope) in [("src/test/K8s-tests/package-lock.json", DependencyScope::Fixture), ("src/test/e2e/package-lock.json", DependencyScope::Fixture),
                          ("e2e/package-lock.json", DependencyScope::Dev), ("tests/package-lock.json", DependencyScope::Fixture)] {
        let pkgs = repoguard_core::deps::collect_packages(&[m(path)]);
        assert!(pkgs.keys().all(|p| p.scope == scope), "{path}: {pkgs:#?}");
    }
    let pkgs = repoguard_core::deps::collect_packages(&[m("package-lock.json")]);
    assert!(pkgs.keys().any(|p| p.name == "serialize-javascript" && p.scope != DependencyScope::Dev));
}

// ---------------------------------------------------------------- 9. Ключи в папке test

#[test]
fn key_files_in_test_folders_stay_visible() {
    let body = rnd(901, B64, 64 * 12).as_bytes().chunks(64).map(|c| String::from_utf8_lossy(c).to_string()).collect::<Vec<_>>().join("\n");
    let pem = format!("-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n");
    for path in ["src/test/resources/RSAprivatekey.pem", "tests/keys/deploy.key"] {
        let found = find(path, &pem);
        let key = found.iter().find(|f| f.rule_id.contains("private-key")).unwrap_or_else(|| panic!("{path}: {found:?}"));
        assert_eq!(key.context, "", "{path}: не прячем в тестовые");
        assert!(key.severity >= Severity::Medium, "{path}");
    }
    // Значение в коде тестов — по-прежнему «скорее фейк»
    let token = format!("ghp_{}", rnd(902, ALNUM, 36));
    let f = find("src/test/java/org/owasp/ChallengeTest.java", &format!("String token = \"{token}\";\n"));
    let gh = f.iter().find(|f| f.rule_id == "github-pat").expect("токен в тесте");
    assert_eq!((gh.context.as_str(), gh.severity), ("test", Severity::Low));
}

// ---------------------------------------------------------------- 10. Бинарные файлы

#[test]
fn secrets_inside_binaries_are_found_and_tagged() {
    let dir = TempDir::new("rg-ws-bin").unwrap();
    let aws = aws_key(1001);
    let gh = format!("ghp_{}", rnd(1002, ALNUM, 36));
    let mut elf = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec();
    elf.extend(std::iter::repeat_n(0u8, 300));
    elf.extend_from_slice(b"Welcome to the binary which hides a secret.\0");
    elf.extend_from_slice(format!("\x01\x02{aws}\0").as_bytes());
    // UTF-16LE (строки Windows)
    for c in gh.bytes() {
        elf.push(c);
        elf.push(0);
    }
    elf.extend(std::iter::repeat_n(0xffu8, 64));
    write(dir.path(), "src/main/resources/executables/wrongsecrets-c-linux", &elf);
    // Большой бинарник — в замечаниях, не молча
    let mut big = vec![0u8; repoguard_core::binary::MAX_BINARY_BYTES as usize + 1024];
    big[..4].copy_from_slice(b"\x7fELF");
    write(dir.path(), "src/main/resources/executables/wrongsecrets-swift-linux-musl", &big);

    let r = scan(dir.path());
    let bin: Vec<_> = r.findings.iter().filter(|f| f.from_binary).collect();
    assert!(bin.iter().any(|f| f.rule_id == "aws-access-token"), "{:#?}", r.findings);
    assert!(bin.iter().any(|f| f.rule_id == "github-pat"), "UTF-16: {:#?}", r.findings);
    assert!(bin.iter().all(|f| f.file.ends_with("wrongsecrets-c-linux") && f.rule_id != "repoguard-high-entropy-string"));
    let note = r.warnings.iter().find(|w| w.kind == "largeBinaries").expect("замечание о большом бинарнике");
    assert!(note.ru.contains("wrongsecrets-swift-linux-musl"), "{}", note.ru);

    let html = report::to_html(&r, Lang::Ru);
    assert!(html.contains("из бинарного файла"));
    assert!(!html.contains(&aws[4..]), "значение не утекает в отчёт");
    assert!(!report::to_json(&r).contains(&aws[4..]));
}

#[test]
fn sealed_secret_updated_in_history_stays_sealed() {
    let dir = TempDir::new("rg-ws-sealed-hist").unwrap();
    let repo = git2::Repository::init(dir.path()).unwrap();
    let sealed = |v: &str| format!("{{\n  \"kind\": \"SealedSecret\",\n  \"apiVersion\": \"bitnami.com/v1alpha1\",\n  \"spec\": {{\n    \"encryptedData\": {{\n      \"secret\": \"{v}\"\n    }}\n  }}\n}}\n");
    commit(&repo, &[("k8s/sealed.json", &sealed(&format!("AgAR{}", rnd(611, B64, 300))))], "add sealed");
    // Второй коммит меняет только строку со значением: в диффе нет «kind: SealedSecret»
    commit(&repo, &[("k8s/sealed.json", &sealed(&format!("AgBy{}", rnd(612, B64, 300))))], "rotate sealed");
    let r = scan(dir.path());
    let found: Vec<_> = r.findings.iter().filter(|f| f.file == "k8s/sealed.json").collect();
    assert!(!found.is_empty());
    assert!(found.iter().all(|f| f.rule_id == "repoguard-sealed-secret" && f.severity == Severity::Low), "{:#?}", found.iter().map(|f| (&f.rule_id, f.severity, &f.location)).collect::<Vec<_>>());
}
