//! Поиск секретов в тексте. Не знает про файлы и git: на вход путь + содержимое,
//! на выход находки. Поэтому один детектор работает и для папок, и для истории коммитов.

use regex::bytes::{Captures, Match};

use crate::advice::{advice, rule_title, severity_for};
use crate::model::{Finding, Location, Severity};
use crate::rules::{Candidate, Rule, RuleSet};
use crate::util::{fingerprint, mask, shannon_entropy};

pub struct Detector {
    pub rules: RuleSet,
    /// Встроенные проверки RepoGuard поверх правил: опасные файлы, «имя = значение», энтропия.
    /// Выключены, когда пользователь передал свой файл правил «вместо встроенных».
    pub heuristics: bool,
}

/// Строки длиннее — почти всегда минифицированный код или base64-картинки; секреты там ищем,
/// но строку для allowlist'а `line` обрезаем, чтобы не гонять регулярки по мегабайтам.
const MAX_LINE_FOR_ALLOWLIST: usize = 4096;

impl Detector {
    pub fn new(rules: RuleSet) -> Self {
        Self { rules, heuristics: true }
    }

    /// Только переданные правила, без встроенных проверок RepoGuard.
    pub fn rules_only(rules: RuleSet) -> Self {
        Self { rules, heuristics: false }
    }

    /// Бинарный файл: содержимое не читаем, проверяем только имя (.p12, .jks, key4.db).
    pub fn scan_path(&self, path: &str) -> Vec<Finding> {
        if !self.heuristics {
            return Vec::new();
        }
        crate::dangerous::find(path, None).map(|d| self.file_finding(d, path)).into_iter().collect()
    }

    /// Бинарный файл: имя по списку опасных файлов + печатные строки через те же правила.
    /// Энтропию не считаем: в машинном коде случайных строк слишком много.
    pub fn scan_binary(&self, path: &str, bytes: &[u8]) -> Vec<Finding> {
        if !self.heuristics || bytes.len() as u64 > crate::binary::MAX_BINARY_BYTES {
            return self.scan_path(path);
        }
        let text = crate::binary::strings(bytes);
        let mut found: Vec<Finding> = self.scan_text(path, &text).into_iter()
            // В выводе strings только точные форматы ключей: ни энтропии, ни общих правил
            .filter(|f| f.line > 0 && !is_weak(&f.rule_id))
            .collect();
        for f in &mut found {
            f.from_binary = true;
        }
        let mut out = self.scan_path(path);
        out.extend(found);
        out
    }

    /// Проверить содержимое одного файла. `path` — относительный путь с `/`.
    pub fn scan_text(&self, path: &str, content: &str) -> Vec<Finding> {
        // .gitleaksignore, .secrets.baseline: отпечатки и хэши для других сканеров — читаем их, а не ищем в них
        if crate::repoignore::is_scanner_file(path) {
            return Vec::new();
        }
        let bytes = content.as_bytes();
        let mut findings = Vec::new();
        let lower = content.to_ascii_lowercase();
        let starts = line_starts(bytes);

        // Опасный файл по имени (список в rules/dangerous-files.toml)
        let dangerous = if self.heuristics { crate::dangerous::find(path, Some(content)) } else { None };
        // dummy.pem, example.key — заведомо ненастоящий ключ
        // server.pem, где только сертификат (BEGIN CERTIFICATE), — публичные данные, а не ключ
        let only_certificate = content.contains("-----BEGIN CERTIFICATE") && !content.contains("PRIVATE KEY");
        if let Some(d) = dangerous.filter(|d| !(is_key_material(&d.id, path) && (is_dummy_file_name(path) || is_key_format_file(path)))
            && !(d.id == "repoguard-private-key-file" && only_certificate)) {
            findings.push(self.file_finding(d, path));
        }

        for rule in &self.rules.rules {
            if let Some(path_re) = &rule.path {
                if !path_re.is_match(path.as_bytes()) {
                    continue;
                }
                // Правило только по имени файла: сам факт, что такой файл в репозитории, — находка
                if rule.regex.is_none() {
                    // Файл уже помечен по списку опасных файлов (pkcs12-file из gitleaks дублировал бы его)
                    if dangerous.is_some() {
                        continue;
                    }
                    if !self.allowed(rule, &Candidate { path, secret: "", matched: "", line: "" }) {
                        findings.push(self.make_finding(rule, path, 0, 0, path, None));
                    }
                    continue;
                }
            }

            let Some(regex) = &rule.regex else { continue };

            // Быстрый фильтр: если ни одного ключевого слова нет в файле — регулярку не запускаем
            if !rule.keywords.is_empty() && !rule.keywords.iter().any(|k| lower.contains(k.as_str())) {
                continue;
            }

            for caps in regex.captures_iter(bytes) {
                let whole = caps.get(0).expect("group 0 всегда есть");
                let Some(secret) = pick_secret(rule, &caps) else { continue };
                let secret_text = String::from_utf8_lossy(secret.as_bytes());
                let secret_text = secret_text.trim();
                if secret_text.is_empty() || ((rule.id.starts_with("generic") || rule.id.starts_with("curl-")) && is_placeholder(secret_text)) {
                    continue;
                }
                // ${NPM_TOKEN}, <token>, {{ secret }}, %API_KEY% — подстановка, а не значение
                if is_template_value(secret_text) {
                    continue;
                }
                // Регулярное выражение вместо значения (файлы правил, валидаторы): `<password>\s*(\{…\})`
                if is_weak(&rule.id) && is_regex_pattern(secret_text) {
                    continue;
                }

                let entropy = shannon_entropy(secret_text);
                if let Some(min) = rule.entropy {
                    if entropy < min {
                        continue;
                    }
                }

                let (line_no, line_range, col) = locate(bytes, &starts, secret.start());
                let line_bytes = &bytes[line_range.0..line_range.1.min(line_range.0 + MAX_LINE_FOR_ALLOWLIST)];
                let line_text = String::from_utf8_lossy(line_bytes);
                let matched_text = String::from_utf8_lossy(whole.as_bytes());
                let candidate = Candidate {
                    path,
                    secret: secret_text,
                    matched: &matched_text,
                    line: &line_text,
                };
                if self.allowed(rule, &candidate) {
                    continue;
                }
                // Тег образа и номер версии (`wrongsecrets:1.15.1RC1-no-vault`) — не секрет
                if is_generic(&rule.id) && is_version_reference(secret_text, &matched_text, &line_text) {
                    continue;
                }
                // `exampleCert = '…'`, `fake_token: …`, `placeholder = …` — пример, а не ключ
                let first = matched_text.lines().next().unwrap_or("");
                let prefix = if first.is_empty() { "" } else { line_text.find(first).map_or("", |i| &line_text[..i]) };
                if is_example_assignment(prefix, rule.id.contains("private-key")) {
                    continue;
                }
                if rule.id == "private-key" {
                    // Приватный ключ — это заголовок, тело base64 и END. Маркер формата в библиотеке
                    // (libssh.so, /usr/share/mime/magic) или тело-заглушка — не ключ
                    if !is_real_private_key(&matched_text) {
                        continue;
                    }
                }
                if (rule.id.contains("private-key") || is_key_material(&rule.id, path)) && (is_dummy_file_name(path) || is_key_format_file(path)) {
                    continue;
                }
                // postgres://postgres:postgres@localhost — база на своём компьютере или в CI со стандартным паролем
                if rule.id == "repoguard-db-connection-string" && is_local_default_db_url(&matched_text) {
                    continue;
                }

                let mut finding = self.make_finding(rule, path, line_no, col, secret_text, Some(entropy));
                if rule.id == "jwt" {
                    match crate::misconfig::jwt_role(secret_text).as_deref() {
                        // Публичный ключ Supabase: его и положено отдавать браузеру
                        Some("anon") => continue,
                        // Демо-ключ локального Supabase: одинаковый у всех, ничего не открывает
                        Some("service_role") if crate::misconfig::is_supabase_demo_jwt(secret_text) => continue,
                        _ if crate::misconfig::jwt_issuer(secret_text).is_some_and(|i| i.contains("stackrox")) => {
                            // Токен StackRox выпускает только stackrox.io; «stackrox» на другом хосте — не он
                            if !crate::misconfig::jwt_issuer(secret_text).is_some_and(|i| i.starts_with("https://stackrox.io/")) {
                                continue;
                            }
                            finding.rule_id = "stackrox-api-token".into();
                            finding.title = "StackRox API token".into();
                            finding.severity = Severity::High;
                            finding.fingerprint = fingerprint(&finding.rule_id, path, secret_text);
                        }
                        Some("service_role") => {
                            finding.rule_id = "supabase-service-role-key".into();
                            finding.title = "Supabase service_role key".into();
                            finding.severity = if is_test_path(path) { crate::model::Severity::Medium } else { crate::model::Severity::Critical };
                            let (ru, en) = advice(&finding.rule_id);
                            finding.advice = ru;
                            finding.advice_en = en;
                            finding.fingerprint = fingerprint(&finding.rule_id, path, secret_text);
                        }
                        _ => {}
                    }
                }
                findings.push(finding);
            }
        }

        if self.heuristics {
            // «Имя = значение»: пароль в конфиге, токен в .env. Точное правило сервиса
            // (GitHub, AWS…) на том же месте важнее — оно знает, что это за ключ.
            let precise: Vec<(usize, usize, String)> = findings.iter().filter(|f| f.line > 0 && !is_generic(&f.rule_id))
                .map(|f| (f.line, f.column, f.masked_secret.clone())).collect();
            for hit in crate::keyvalue::scan(path, content) {
                if hit.rule != crate::keyvalue::PASSWORD && is_version_reference(&hit.value, &hit.name, "") {
                    continue;
                }
                // Шаблон регулярного выражения (файлы правил, валидаторы) или подстановка — не значение
                if is_regex_pattern(&hit.value) || is_template_value(&hit.value) {
                    continue;
                }
                let (line, _, column) = locate(bytes, &starts, hit.start);
                let masked = mask(&hit.value);
                if precise.iter().any(|(l, c, m)| *l == line && (*c == column || *m == masked)) {
                    continue;
                }
                let (title, description) = match hit.rule {
                    crate::keyvalue::PASSWORD => ("Hardcoded password", "Password written directly in a config or code. Anyone with access to the repository can use it."),
                    _ => ("Hardcoded secret", "Token, API key or auth key written directly in a config or code."),
                };
                let entropy = shannon_entropy(&hit.value);
                findings.push(self.build_finding(hit.rule, title.into(), description, severity_for(hit.rule), path, line, column, &hit.value, Some(entropy)));
            }
        }

        // A precise service match owns the same token, even if curl/generic starts earlier.
        let precise: Vec<_> = findings.iter().filter(|f| !is_generic(&f.rule_id))
            .map(|f| (f.line, f.column, f.masked_secret.clone())).collect();
        findings.retain(|f| !is_generic(&f.rule_id)
            || !precise.iter().any(|(line, column, value)| *line == f.line && *column == f.column && *value == f.masked_secret));

        if self.heuristics {
            // Случайная строка без известного формата — только там, где ничего другого не нашли
            for (offset, token) in crate::entropy::scan(path, content) {
                let (line, _, column) = locate(bytes, &starts, offset);
                if findings.iter().any(|f| f.line == line) {
                    continue;
                }
                let entropy = shannon_entropy(&token);
                findings.push(self.build_finding(
                    crate::entropy::RULE,
                    "High-entropy string".into(),
                    "A random-looking string that may be a key or token. Check it manually.",
                    severity_for(crate::entropy::RULE),
                    path, line, column, &token, Some(entropy),
                ));
            }
        }
        if self.heuristics && is_sealed_secret(content) {
            self.mark_sealed(path, &mut findings);
        }
        if self.heuristics {
            // Приватный ключ, закодированный в base64 целиком (секреты Kubernetes, переменные CI)
            for (offset, encoded) in crate::util::base64_private_keys(content) {
                let (line, _, column) = locate(bytes, &starts, offset);
                if findings.iter().any(|f| f.line == line && f.rule_id.contains("private-key")) || is_dummy_file_name(path) || is_key_format_file(path) {
                    continue;
                }
                findings.retain(|f| f.line != line || !is_weak(&f.rule_id));
                findings.push(self.build_finding("private-key", "Private key (base64)".into(),
                    "Private key encoded in base64. Decoding it gives the full key.", severity_for("private-key"), path, line, column, &encoded, None));
            }
            // Файл уже показан целиком: построчные находки общего типа (generic, энтропия) — те же
            // секреты, только шумнее. В зашифрованном хранилище (logins.json) и построчные пароли
            // ничего не добавляют. Конкретные форматы ключей и пароли в открытых конфигах (.env, .netrc) остаются.
            if let Some(whole) = findings.iter().find(|f| f.line == 0).map(|f| f.rule_id.clone()) {
                let opaque = whole == "repoguard-browser-passwords";
                findings.retain(|f| f.line == 0 || !(is_generic(&f.rule_id) || f.rule_id == crate::entropy::RULE || (opaque && is_weak(&f.rule_id))));
            }
            // `secure: …` в .travis.yml / appveyor.yml — значение, зашифрованное самим CI
            findings.retain(|f| f.line == 0 || !is_weak(&f.rule_id) || !line_of(content, &starts, f.line).trim_start().trim_start_matches("- ").starts_with("secure:"));
            // Пример в doc-комментарии кода (`// => { password: 'hello' }`, ` * api_key: …`) — документация, не утечка
            if is_c_style_source(path) {
                for f in findings.iter_mut().filter(|f| f.line > 0 && f.context.is_empty() && is_weak(&f.rule_id)) {
                    let text = line_of(content, &starts, f.line).trim_start();
                    if text.starts_with("//") || text.starts_with("/*") || text.starts_with("* ") || text == "*" {
                        f.context = "docs".into();
                    }
                }
            }
        }
        // Встроенные тесты Rust: фейковые ключи в `#[cfg(test)] mod tests` — тестовые данные
        let tests_from = rust_test_module_line(path, content);
        if tests_from > 0 {
            for f in findings.iter_mut().filter(|f| f.line > tests_from && f.context.is_empty()) {
                f.context = "test".into();
                f.severity = if ["aws", "gcp", "azure"].iter().any(|s| f.rule_id.contains(s)) { Severity::Medium } else { Severity::Low };
            }
        }
        // Пометка «не секрет» на строке: `# gitleaks:allow`, `// repoguard:allow`
        if content.contains("gitleaks:allow") || content.contains("repoguard:allow") {
            findings.retain(|f| {
                let line = line_of(content, &starts, f.line);
                f.line == 0 || !(line.contains("gitleaks:allow") || line.contains("repoguard:allow"))
            });
        }
        findings
    }

    /// Bitnami SealedSecret: значения в encryptedData зашифрованы ключом контроллера в кластере,
    /// хранить их в git — нормально. Показываем одной строкой «Низкий» вместо «Generic secret».
    pub(crate) fn mark_sealed(&self, path: &str, findings: &mut Vec<Finding>) {
        let mut seen_lines = std::collections::HashSet::new();
        findings.retain_mut(|f| {
            let weak = is_generic(&f.rule_id) || f.rule_id.starts_with("repoguard-hardcoded") || f.rule_id == crate::entropy::RULE;
            if f.line == 0 || !weak {
                return true;
            }
            if !seen_lines.insert(f.line) {
                return false;
            }
            let masked = f.masked_secret.clone();
            let (line, column, fp) = (f.line, f.column, f.fingerprint.clone());
            *f = self.build_finding(SEALED_RULE, rule_title(SEALED_RULE), "Value encrypted by the Sealed Secrets controller (kind: SealedSecret). Only the controller's private key in the cluster can decrypt it.",
                Severity::Low, path, line, column, "", None);
            f.masked_secret = masked;
            f.fingerprint = fp.replacen(fp.split(':').next().unwrap_or(""), SEALED_RULE, 1);
            f.severity = Severity::Low;
            true
        });
    }

    fn allowed(&self, rule: &Rule, c: &Candidate) -> bool {
        rule.allowlists.iter().any(|a| a.allows(c)) || self.rules.global.iter().any(|a| a.allows(c)) || crate::util::is_known_public(c.secret)
    }

    fn make_finding(
        &self,
        rule: &Rule,
        path: &str,
        line: usize,
        column: usize,
        secret: &str,
        entropy: Option<f64>,
    ) -> Finding {
        self.build_finding(&rule.id, rule_title(&rule.id), &rule.description, rule.severity, path, line, column, secret, entropy)
    }

    /// Файл целиком (по списку опасных файлов). Отпечаток — как у прежних правил по пути:
    /// rule_id + путь, чтобы игнор-лист продолжал работать.
    fn file_finding(&self, d: &crate::dangerous::DangerousFile, path: &str) -> Finding {
        let mut f = self.build_finding(&d.id, d.title.clone(), &d.description, d.severity, path, 0, 0, path, None);
        f.advice = d.advice_ru.clone();
        f.advice_en = d.advice_en.clone();
        f
    }

    #[allow(clippy::too_many_arguments)]
    fn build_finding(
        &self,
        rule_id: &str,
        title: String,
        description: &str,
        severity: Severity,
        path: &str,
        line: usize,
        column: usize,
        secret: &str,
        entropy: Option<f64>,
    ) -> Finding {
        let (advice_ru, advice_en) = advice(rule_id);
        // Документация: «Generic secret» и случайные строки там — примеры конфигов (SECRET_KEY во
        // flask/docs/config.rst). Ключ известного формата (AKIA…, ghp_…) остаётся утечкой с пометкой.
        let docs = is_docs_path(path);
        // Хэш пароля и ключ подписи Django/JWT в документации — пример из учебника, а не доступ к сервису
        let docs_sample = docs && (is_weak(rule_id) || ["repoguard-password-hash", "django-secret-key"].contains(&rule_id));
        let sample_kind = if is_test_path(path) { "test" } else if is_example_path(path) { "example" } else if docs_sample { "docs" } else { "" };
        let test = !sample_kind.is_empty();
        // Ключи и хранилища паролей в папке test — часто настоящие (задание, стенд), а не фейк:
        // не прячем их в блок тестов и не опускаем ниже «Среднего»
        let key = test && !docs_sample && is_key_material(rule_id, path);
        Finding {
            kind: String::new(),
            in_docs: docs && !docs_sample,
            context: if test && !key { sample_kind.into() } else { String::new() },
            reachable_from: Vec::new(),
            previous_paths: Vec::new(),
            git_status: crate::model::GitStatus::None,
            other_locations: Vec::new(),
            rule_id: rule_id.to_string(),
            title,
            description: description.to_string(),
            advice: advice_ru,
            advice_en,
            severity: if key {
                if severity == Severity::Critical { Severity::High } else { severity.max(Severity::Medium) }
            } else if test {
                if ["aws", "gcp", "azure"].iter().any(|s| rule_id.contains(s)) {
                    Severity::Medium
                } else { Severity::Low }
            } else { severity },
            file: path.to_string(),
            line,
            column,
            masked_secret: if line == 0 { String::new() } else { mask(secret) },
            entropy: entropy.map(|e| (e * 100.0).round() / 100.0).unwrap_or(0.0),
            fingerprint: fingerprint(rule_id, path, secret),
            location: Location::Current,
            commit: None,
            web_link: None,
            from_binary: false,
        }
    }
}

/// Номер версии, тег или digest образа вместо секрета: `1.15.0`, `v1.15.0-RC1`, `1.15.1RC1-no-vault`,
/// `image: org/app:1.2`, `sha256:…`. Если имя поля явно про пароль или токен — это всё-таки значение секрета.
pub fn is_version_reference(value: &str, matched: &str, line: &str) -> bool {
    static VERSION: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[vV]?\d{1,4}(?:\.\d{1,6}){1,3}(?:[-+_.]?[0-9A-Za-z]{1,12}){0,4}$").expect("version")
    });
    let value = value.trim().trim_matches(['"', '\'']);
    // Имя поля: часть совпадения до разделителя
    let name = matched.split([':', '=', '>']).next().unwrap_or(matched).trim().trim_matches(['"', '\'', ' ']);
    let words = crate::keyvalue::words(name.rsplit(['/', '@', ' ', '\t']).next().unwrap_or(name));
    let explicit = words.iter().any(|w| ["password", "passwd", "pwd", "passphrase", "token", "secret", "apikey", "pass"].contains(&w.as_str()))
        || words.windows(2).any(|w| (w[0] == "api" || w[0] == "secret" || w[0] == "private" || w[0] == "access") && w[1] == "key");
    let image = name.contains('/') || name.contains('@') || line.contains("image:") || line.contains("image =") || line.trim_start().starts_with("FROM ");
    let digest = line.contains(&format!("sha256:{value}")) || line.contains(&format!("sha512:{value}"));
    if digest {
        return true;
    }
    if !VERSION.is_match(value) {
        return false;
    }
    image || !explicit
}

pub const SEALED_RULE: &str = "repoguard-sealed-secret";

/// Манифест Bitnami SealedSecret (YAML или JSON).
pub fn is_sealed_secret(content: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?m)^\s*"?kind"?\s*:\s*"?SealedSecret\b"#).expect("sealed")
    });
    content.contains("encryptedData") && RE.is_match(content)
}

/// Неточные правила: уступают место точному правилу сервиса на той же позиции.
fn is_generic(rule_id: &str) -> bool {
    rule_id.starts_with("generic") || rule_id.starts_with("curl-")
}

pub fn is_test_path(path: &str) -> bool {
    let path = path.replace('\\', "/").to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    path.split('/').any(|s| ["test", "tests", "__tests__", "spec", "fixtures", "testdata", "mocks", "__mocks__", "factories", "seeders", "seeds", "e2e"].contains(&s))
        || name.contains(".test.") || name.contains(".spec.") || name.ends_with("_test.go") || name == "conftest.py"
        || (name.starts_with("test_") && name.ends_with(".py")) || name.ends_with("_test.py") || name.ends_with("_tests.py")
        || name.ends_with("_spec.rb") || name.ends_with("_test.rb")
        // Maven: интеграционные тесты (maven-failsafe) в src/it/
        || path.contains("src/it/")
}

/// Примеры и демо: `examples/`, `samples/`, `demo/`.
pub fn is_example_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    path.split('/').rev().skip(1).any(|s| ["example", "examples", "sample", "samples", "demo", "demos", "_examples"].contains(&s))
        // .env.example, config.sample.json, settings.template.py, app.env.dist
        || [".example", ".sample", ".template", ".dist"].iter().any(|s| name.ends_with(s) || name.contains(&format!("{s}.")))
}

/// Строка подключения к базе на этом компьютере (или в CI) со стандартным паролем:
/// `postgres://postgres:postgres@localhost:5432/db`, `mysql://root:root@127.0.0.1/app`.
pub fn is_local_default_db_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else { return false };
    let Some((auth, host)) = rest.split_once('@') else { return false };
    let Some((user, pass)) = auth.split_once(':') else { return false };
    let host = host.split(['/', '?']).next().unwrap_or("");
    let host = host.rsplit_once(':').map(|(h, _)| h).unwrap_or(host).trim_matches(['[', ']']).to_ascii_lowercase();
    let local = ["localhost", "127.0.0.1", "0.0.0.0", "::1"].contains(&host.as_str());
    let pass_l = pass.to_ascii_lowercase();
    let default = pass == user
        || ["postgres", "root", "mysql", "admin", "test", "testing", "example", "secret", "dev", "local", "pass", "password",
            "mongo", "redis", "guest", "rabbitmq", "docker", "app"].contains(&pass_l.as_str());
    local && default
}

/// Документация: `docs/`, `*.md`, `*.rst`, `*.adoc`.
pub fn is_docs_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or(&path);
    path.split('/').rev().skip(1).any(|s| ["docs", "doc", "documentation", "docs_src", "docs-src", "doc_src"].contains(&s))
        || [".md", ".markdown", ".rst", ".adoc", ".asciidoc"].iter().any(|e| name.ends_with(e))
}

/// Находка общего вида: «имя = значение», generic, энтропия. Её место может занять точное правило
/// или находка на весь файл.
pub fn is_weak(rule_id: &str) -> bool {
    is_generic(rule_id) || rule_id.starts_with("repoguard-hardcoded") || rule_id == crate::entropy::RULE
}

/// Подстановка вместо значения: `${NPM_TOKEN}`, `$API_KEY`, `<token>`, `{{ secret }}`, `%KEY%`, `xxx`, `changeme`.
pub fn is_template_value(value: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^(?:\$\{[^}]+\}|\$[a-z_][a-z0-9_]*|<[^<>]+>|\{\{[^}]*\}\}|%[a-z_][a-z0-9_]*%|x{3,}|changeme|change_me|placeholder)$").expect("template")
    });
    RE.is_match(value.trim().trim_matches(['"', '\'']))
}

/// Значение — шаблон регулярного выражения: `\s*`, `\d+`, `(?:`, `[A-Za-z0-9]{20,}`.
pub fn is_regex_pattern(value: &str) -> bool {
    ["\\s", "\\d", "\\w", "\\b", "(?:", "(?i", "]{", "]+", "]*", ",}"].iter().filter(|m| value.contains(*m)).count() >= 1
        && (value.contains('\\') || value.contains("(?") || value.contains("]{"))
}

/// Модуль тестов Rust (`#[cfg(test)] mod tests`): по соглашению (и по clippy) он в конце файла,
/// так что всё ниже этой строки — тестовые данные. Возвращает номер строки (с 1) или 0.
fn rust_test_module_line(path: &str, content: &str) -> usize {
    if !path.ends_with(".rs") {
        return 0;
    }
    let mut prev_cfg = false;
    for (i, line) in content.lines().enumerate() {
        let t = line.trim();
        if prev_cfg && t.starts_with("mod ") {
            return i;
        }
        prev_cfg = t == "#[cfg(test)]";
    }
    0
}

/// Имя файла говорит, что ключ ненастоящий: dummy.key, example.pem, sample_key, fake-cert.pem, test-key.pem.
pub fn is_dummy_file_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let stem = name.split('.').next().unwrap_or(&name);
    ["dummy", "fake", "mock", "placeholder"].iter().any(|w| stem.contains(w))
        || ["test-key", "test_key", "testkey", "test-cert", "test_cert"].iter().any(|w| stem.contains(w))
}

/// Исходный код с комментариями `//` и `/* */`.
fn is_c_style_source(path: &str) -> bool {
    let ext = path.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    ["js", "mjs", "cjs", "jsx", "ts", "tsx", "java", "kt", "go", "rs", "c", "h", "cc", "cpp", "hpp", "cs", "swift", "scala", "dart"].contains(&ext.as_str())
}

/// Программы и данные, где «-----BEGIN … PRIVATE KEY-----» — описание формата, а не ключ:
/// ssh, sshd, libssh.so, libgnutls.so, libcrypto.so, /usr/share/mime/magic, mime.cache, freedesktop.org.xml.
pub fn is_key_format_file(path: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)^(?:ssh|sshd|ssh-add|ssh-agent|ssh-keygen|ssh-keysign|ssh-pkcs11-helper|ssh-keyscan|lib(?:ssh|ssh2|gnutls|crypto|ssl|nss3|mbedtls|wolfssl)[^/]*\.(?:so(?:\.[0-9]+)*|dylib|dll)|magic|magic\.mgc|mime\.cache|freedesktop\.org\.xml)$").expect("key format files")
    });
    RE.is_match(path.rsplit('/').next().unwrap_or(path))
}

/// Значение присвоено переменной с «примерным» именем: `exampleCert = '…'`, `fake_token: …`.
/// Для приватных ключей учитываем и `test…` (`testSomeKindOfKey = …`).
pub fn is_example_assignment(prefix: &str, private_key: bool) -> bool {
    let p = prefix.trim_end();
    if !p.contains(['=', ':']) {
        return false;
    }
    let trimmed = p.trim_end_matches(['=', ':', '\'', '"', '`', '(', ' ', '\t', '>']).trim_end();
    let name: String = trimmed.chars().rev().take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.').collect::<Vec<_>>().into_iter().rev().collect();
    if name.is_empty() {
        return false;
    }
    let words = crate::keyvalue::words(&name);
    words.iter().any(|w| ["example", "sample", "placeholder", "dummy"].contains(&w.as_str()))
        || (private_key && words.iter().any(|w| ["test", "fake", "mock"].contains(&w.as_str())))
}

/// Блок PEM — настоящий приватный ключ: после заголовка идёт тело base64 нужной длины и END.
/// В библиотеках (libssh.so, /usr/share/mime/magic) маркер BEGIN — часть формата, без тела.
pub fn is_real_private_key(block: &str) -> bool {
    let text = block.replace("\\r", "").replace("\\n", "\n");
    let Some(begin) = text.find("-----BEGIN") else { return false };
    let after = &text[begin + 10..];
    let Some(header_end) = after.find("-----") else { return false };
    let body_start = &after[header_end + 5..];
    let Some(end) = body_start.find("-----END") else { return false };
    let mut body = String::new();
    for line in body_start[..end].lines() {
        // Заголовки зашифрованного PEM (Proc-Type, DEK-Info) и склейка строк в коде
        let line = line.trim().trim_matches(['"', '\'', '`', '+', ',', ';', '\\', ' ']);
        if line.is_empty() || line.contains(':') {
            continue;
        }
        body.push_str(line);
    }
    body.len() >= 64 && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || b == b'=')
}

/// Текст строки `line` (с 1) без перевода строки.
fn line_of<'a>(content: &'a str, starts: &[usize], line: usize) -> &'a str {
    if line == 0 || line > starts.len() {
        return "";
    }
    let start = starts[line - 1];
    let end = starts.get(line).map(|e| e - 1).unwrap_or(content.len());
    content.get(start..end).unwrap_or("").trim_end_matches('\r')
}

/// Приватный ключ или файл-хранилище (KeePass, PKCS#12, Java keystore, PEM-ключ).
pub fn is_key_material(rule_id: &str, path: &str) -> bool {
    let ext = path.rsplit('/').next().unwrap_or(path).rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    rule_id.contains("private-key")
        || ["repoguard-keepass-database", "repoguard-browser-passwords", "pkcs12-file"].contains(&rule_id)
        || ["kdbx", "kdb", "pem", "key", "p12", "pfx", "jks", "keystore", "ppk"].contains(&ext.as_str())
}

pub fn is_placeholder(value: &str) -> bool {
    let s = value.trim().to_ascii_lowercase();
    s.starts_with('<') || s.starts_with("your_") || s.starts_with("your-") || s.starts_with("xxx")
        || (s.starts_with('[') && s.ends_with(']'))
        || s.contains("example") || s == "changeme" || s.starts_with('$')
        || s.starts_with("{{") || (s.starts_with('%') && s.ends_with('%'))
        || s.starts_with("process.env.") || s.chars().next().is_some_and(|c| s.chars().all(|x| x == c))
}

/// Какая часть совпадения — сам секрет (как в gitleaks):
/// secretGroup из правила → иначе первая непустая группа → иначе всё совпадение.
fn pick_secret<'h>(rule: &Rule, caps: &Captures<'h>) -> Option<Match<'h>> {
    if let Some(n) = rule.secret_group {
        return caps.get(n);
    }
    (1..caps.len())
        .filter_map(|i| caps.get(i))
        .find(|m| !m.as_bytes().is_empty())
        .or_else(|| caps.get(0))
}

fn line_starts(bytes: &[u8]) -> Vec<usize> {
    std::iter::once(0)
        .chain(bytes.iter().enumerate().filter(|(_, &b)| b == b'\n').map(|(i, _)| i + 1))
        .collect()
}

/// (номер строки с 1, байтовый диапазон строки без \r\n, колонка в символах с 1).
fn locate(bytes: &[u8], starts: &[usize], offset: usize) -> (usize, (usize, usize), usize) {
    let idx = match starts.binary_search(&offset) {
        Ok(i) => i,
        Err(i) => i - 1,
    };
    let start = starts[idx];
    let mut end = starts.get(idx + 1).map(|e| e - 1).unwrap_or(bytes.len());
    if end > start && bytes[end - 1] == b'\r' {
        end -= 1;
    }
    // Колонка в символах: считаем байты, которые не являются продолжением UTF-8 символа
    let col = bytes[start..offset].iter().filter(|&&b| (b & 0xC0) != 0x80).count() + 1;
    (idx + 1, (start, end), col)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::LazyLock;

    static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

    fn detector() -> &'static Detector {
        &DETECTOR
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn builtin_rules_compile() {
        let rules = RuleSet::builtin().unwrap();
        assert!(rules.rules.len() > 200, "загружено только {}", rules.rules.len());
    }

    #[test]
    fn finds_aws_key_with_position() {
        let f = detector().scan_text("src/a.js", concat!("// config\nconst k = \"AK", "IAZ7Q3VN5LKWD2XHPT\";\n"));
        let aws: Vec<_> = f.iter().filter(|f| f.rule_id == "aws-access-token").collect();
        assert_eq!(aws.len(), 1, "{:?}", ids(&f));
        assert_eq!((aws[0].line, aws[0].column), (2, 12));
        assert_eq!(aws[0].masked_secret, "AKIA••••••••");
    }

    #[test]
    fn ignores_documented_example_key() {
        let f = detector().scan_text("a.js", "const k = \"AKIAIOSFODNN7EXAMPLE\";");
        assert!(!ids(&f).contains(&"aws-access-token"));
    }

    #[test]
    fn env_file_is_flagged_by_path() {
        let f = detector().scan_text(".env", "DEBUG=true\n");
        assert!(ids(&f).contains(&"repoguard-env-file"));
        assert!(!ids(&detector().scan_text(".env.example", "X=1")).contains(&"repoguard-env-file"));
    }

    #[test]
    fn local_default_db_urls_and_certificates_are_not_leaks() {
        let d = detector();
        for line in ["DATABASE_URL: postgres://postgres:postgres@localhost:5432/postgres", "DATABASE_URL=\"mysql://root:root@localhost:3306/app\""] {
            assert!(!ids(&d.scan_text(".github/workflows/ci.yml", line)).contains(&"repoguard-db-connection-string"), "{line}");
        }
        // Настоящий сервер или сложный пароль — утечка
        assert!(ids(&d.scan_text("a.py", "DB = 'postgres://app:Kx9mQ2vLp7@localhost/app'")).contains(&"repoguard-db-connection-string"));
        assert!(ids(&d.scan_text("a.py", "DB = 'postgres://postgres:postgres@db.prod.example.net/app'")).contains(&"repoguard-db-connection-string"));
        // .pem с сертификатом — не ключ; с ключом — ключ
        let cert = "-----BEGIN CERTIFICATE-----\nMIICujCCAaKgAwIBAgIJAMbXnKZ\n-----END CERTIFICATE-----\n";
        assert!(!ids(&d.scan_text("testdata/ssl.pem", cert)).contains(&"repoguard-private-key-file"));
        assert!(ids(&d.scan_text("certs/server.pem", "-----BEGIN PRIVATE KEY-----\n")).contains(&"repoguard-private-key-file"));
        assert!(is_example_path(".env.example") && is_example_path("config/settings.sample.json") && !is_example_path("src/examples.ts"));
    }

    #[test]
    fn db_url_password_found_placeholder_ignored() {
        let d = detector();
        let real = d.scan_text("a.py", "DB = 'postgres://admin:Kx9mQ2vLp7@db.local:5432/app'");
        assert!(ids(&real).contains(&"repoguard-db-connection-string"), "{:?}", ids(&real));
        let fake = d.scan_text("a.py", "DB = 'postgres://user:password@localhost/app'");
        assert!(!ids(&fake).contains(&"repoguard-db-connection-string"));
    }
}
