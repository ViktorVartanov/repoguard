//! Проверка детектора на реалистичных секретах популярных сервисов.
//!
//! Секреты генерируются случайно во время теста — в репозитории нет ни одной строки,
//! похожей на настоящий ключ (иначе GitHub push protection заблокирует push).

use std::sync::LazyLock;

use repoguard_core::{Detector, RuleSet};

static DETECTOR: LazyLock<Detector> = LazyLock::new(|| Detector::new(RuleSet::builtin().unwrap()));

/// Простой детерминированный генератор (xorshift), чтобы не тянуть крейт rand.
struct Gen(u64);

impl Gen {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn from(&mut self, alphabet: &str, n: usize) -> String {
        let chars: Vec<char> = alphabet.chars().collect();
        (0..n).map(|_| chars[(self.next() % chars.len() as u64) as usize]).collect()
    }
}

const UPPER_B32: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const LOWER_NUM: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const HEX: &str = "0123456789abcdef";
const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const DIGITS: &str = "0123456789";

fn ids_for(path: &str, text: &str) -> Vec<String> {
    DETECTOR.scan_text(path, text).into_iter().map(|f| f.rule_id).collect()
}

fn assert_detected(path: &str, text: &str, expected_rule: &str) {
    let ids = ids_for(path, text);
    assert!(
        ids.iter().any(|id| id == expected_rule),
        "ожидали {expected_rule} в {path}, нашли {ids:?}\nтекст: {text}"
    );
}

#[test]
fn popular_services_are_detected() {
    let mut g = Gen(0x9E37_79B9_7F4A_7C15);
    let cases: Vec<(String, &str)> = vec![
        (format!("aws_key = \"AKIA{}\"", g.from(UPPER_B32, 16)), "aws-access-token"),
        (format!("token: ghp_{}", g.from(ALNUM, 36)), "github-pat"),
        (format!("GITHUB_TOKEN=github_pat_{}", g.from("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_", 82)), "github-fine-grained-pat"),
        (format!("gitlab = \"glpat-{}\"", g.from(ALNUM, 20)), "gitlab-pat"),
        (format!("STRIPE_KEY=sk_live_{}", g.from(ALNUM, 30)), "stripe-access-token"),
        (format!("key: \"AIza{}\"", g.from(ALNUM, 35)), "gcp-api-key"),
        (
            format!("OPENAI_API_KEY=sk-proj-{}T3BlbkFJ{}", g.from(ALNUM, 74), g.from(ALNUM, 74)),
            "openai-api-key",
        ),
        (
            format!("ANTHROPIC_API_KEY=sk-ant-api03-{}AA", g.from(ALNUM, 93)),
            "anthropic-api-key",
        ),
        (format!("slack: xoxb-{}-{}-{}", g.from(DIGITS, 12), g.from(DIGITS, 12), g.from(ALNUM, 24)), "slack-bot-token"),
        (format!("SENDGRID=SG.{}", g.from(ALNUM, 66)), "sendgrid-api-token"),
        (format!("//registry.npmjs.org/:_authToken=npm_{}", g.from(LOWER_NUM, 36)), "npm-access-token"),
        (format!("twilio_key = \"SK{}\"", g.from(HEX, 32)), "twilio-api-key"),
        (format!("HF_TOKEN=hf_{}", g.from(LOWER, 34)), "huggingface-access-token"),
        (format!("discord_token = \"{}\"", g.from(HEX, 64)), "discord-api-token"),
        (
            format!("TELEGRAM_BOT_TOKEN={}:AA{}", g.from(DIGITS, 10), g.from(ALNUM, 33)),
            "telegram-bot-api-token",
        ),
        (
            format!(
                "-----BEGIN RSA PRIVATE KEY-----\n{}\n{}\n-----END RSA PRIVATE KEY-----",
                g.from(ALNUM, 64),
                g.from(ALNUM, 64)
            ),
            "private-key",
        ),
        (
            format!("api_secret = \"{}\"", g.from(ALNUM, 32)),
            "repoguard-hardcoded-secret",
        ),
    ];

    for (text, rule) in &cases {
        assert_detected("src/config.txt", text, rule);
    }
}

#[test]
fn known_false_positives_are_ignored() {
    let samples = [
        ("a.js", "const k = \"AKIAIOSFODNN7EXAMPLE\";"),          // пример из документации AWS
        ("a.js", "aws_key = \"AKIAXXXXXXXXXXXXXXXX\""),          // низкая энтропия
        ("a.py", "password = \"${DB_PASSWORD}\""),               // переменная окружения
        ("a.yml", "token: {{ secrets.GITHUB_TOKEN }}"),          // шаблон
        ("a.md", "Set API_KEY=your_api_key_here in .env"),      // инструкция
        ("a.js", "const apiKey = process.env.API_KEY;"),         // код, а не значение
        ("a.ts", "import { apiKey, secretToken } from './config'"),
        ("a.go", "// token = abcdefghijklmnopqrstuvwxyz"),       // стоп-слово gitleaks
    ];
    for (path, text) in samples {
        let ids = ids_for(path, text);
        assert!(ids.is_empty(), "ложное срабатывание в {path}: {ids:?}\nтекст: {text}");
    }
}

#[test]
fn line_and_column_are_correct_with_unicode_and_crlf() {
    let mut g = Gen(42);
    let key = format!("ghp_{}", g.from(ALNUM, 36));
    let text = format!("// Привет, мир\r\n\tconst токен = \"{key}\";\r\n");
    let findings = DETECTOR.scan_text("a.js", &text);
    let f = findings.iter().find(|f| f.rule_id == "github-pat").expect("не нашли токен");
    assert_eq!(f.line, 2);
    // "\tconst токен = \"" — 16 символов, значит секрет начинается с 17-го
    assert_eq!(f.column, 17);
    assert!(f.masked_secret.starts_with("ghp_"));
    assert!(!f.masked_secret.contains(&key[4..]), "секрет не замаскирован");
}

#[test]
fn path_rules_flag_committed_secret_files() {
    assert!(ids_for(".env", "A=1").contains(&"repoguard-env-file".to_string()));
    assert!(ids_for("backend/.env.production", "A=1").contains(&"repoguard-env-file".to_string()));
    assert!(ids_for("deploy/id_rsa", "x").contains(&"repoguard-private-key-file".to_string()));
    assert!(ids_for("certs/server.pem", "x").contains(&"repoguard-private-key-file".to_string()));
    for harmless in [".env.example", ".envrc.sample", "src/environment.ts", "keys/README.md", "app/cert/cert.pem", "certs/fullchain.pem"] {
        let ids = ids_for(harmless, "A=1");
        assert!(
            !ids.iter().any(|i| i.starts_with("repoguard-env") || i.starts_with("repoguard-private")),
            "{harmless}: {ids:?}"
        );
    }
}

#[test]
fn fingerprint_is_stable_and_secret_free() {
    let mut g = Gen(7);
    let key = format!("glpat-{}", g.from(ALNUM, 20));
    let a = DETECTOR.scan_text("x.txt", &format!("t={key}"));
    let b = DETECTOR.scan_text("x.txt", &format!("\n\nother line\nt={key}"));
    let fa = &a.iter().find(|f| f.rule_id == "gitlab-pat").unwrap().fingerprint;
    let fb = &b.iter().find(|f| f.rule_id == "gitlab-pat").unwrap().fingerprint;
    assert_eq!(fa, fb, "отпечаток не должен зависеть от номера строки");
    assert!(!fa.contains(&key[6..]), "в отпечатке не должно быть секрета");
}

#[test]
fn huge_minified_line_does_not_hang() {
    let mut g = Gen(99);
    let blob = g.from(ALNUM, 1_500_000);
    let started = std::time::Instant::now();
    let _ = DETECTOR.scan_text("bundle.min.js", &format!("var a=\"{blob}\";"));
    assert!(started.elapsed().as_secs() < 10, "слишком долго: {:?}", started.elapsed());
}
