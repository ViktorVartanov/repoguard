//! Уровень опасности и понятный совет по id правила.
//! В gitleaks нет уровней — это наша надстройка.

use crate::model::Severity;

pub fn mark_untracked(f: &mut crate::model::Finding) {
    // Ошибка настройки опасна независимо от того, в git файл или нет
    if !f.is_secret() { return; }
    f.severity = if !f.context.is_empty() { f.severity } else { match f.severity {
        Severity::Critical => Severity::High,
        Severity::High => Severity::Medium,
        Severity::Medium | Severity::Low => Severity::Low,
    }};
    f.advice = "Файл ещё не в git — добавь в .gitignore. Если секрет уже передавался другим, отзови его.".into();
    f.advice_en = "File not yet in git — add it to .gitignore. Revoke the secret if it has already been shared.".into();
}

/// Мажорная версия меняется: django 2.x → 4.x, guzzle 6 → 7, flask 0.12 → 3.
pub fn is_major_upgrade(from: &str, to: &str) -> bool {
    let major = |v: &str| v.trim_start_matches('v').split(['.', '-', '+']).next().unwrap_or("").to_string();
    major(from) != major(to)
}

/// Команда обновления для экосистемы. Данные реестра недоверенные: только безопасные аргументы.
pub fn upgrade_command(ecosystem: &str, package: &str, fix: &str) -> Option<String> {
    let safe = |s: &str| !s.starts_with('-') && !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "@/._+-".contains(c));
    if !safe(package) || !safe(fix) { return None; }
    let (p, fix) = (package, fix);
    let cmd = match ecosystem {
        "npm" => format!("npm i {p}@{fix}"),
        "PyPI" => format!("pip install \"{p}>={fix}\""),
        "Go" => format!("go get {p}@v{}", fix.trim_start_matches('v')),
        "crates.io" => format!("cargo update -p {p} --precise {fix}"),
        "NuGet" => format!("dotnet add package {p} --version {fix}"),
        "Packagist" => format!("composer require {p}:^{fix}"),
        "RubyGems" => format!("bundle update {p}"),
        "Maven" => return None,
        _ => return None,
    };
    Some(cmd)
}

pub fn dependency_advice(v: &crate::model::VulnFinding) -> (String, String) {
    let Some(fix) = &v.fixed_in else {
        return ("Исправленной версии, закрывающей все уязвимости, нет. Обнови до последней или замени пакет.".into(),
            "No version fixes every advisory yet. Upgrade to the latest or replace the package.".into());
    };
    let command = upgrade_command(&v.ecosystem, &v.package, fix).map(|c| format!(": {c}")).unwrap_or_default();
    let major = is_major_upgrade(&v.version, fix);
    let ru = if major { " — мажорное обновление, проверь список изменений" } else { "" };
    let en = if major { " — major upgrade, review the changelog" } else { "" };
    (format!("Обновить до {fix}{ru}{command}"), format!("Upgrade to {fix}{en}{command}"))
}

/// Сервисы, ключ от которых даёт деньги, инфраструктуру или полный доступ к коду.
const CRITICAL: &[&str] = &[
    "openai", "private-key", "aws", "gcp", "azure", "stripe", "github", "gitlab", "bitbucket",
    "digitalocean", "heroku", "cloudflare", "paypal", "square", "shopify", "hashicorp",
    "vault", "kubernetes", "doppler", "npm-access-token", "pypi", "rubygems", "nuget",
    "repoguard-private-key-file", "supabase", "rails-master-key",
];

const MEDIUM: &[&str] = &["generic-api-key", "jwt", "repoguard-database-dump", "repoguard-high-entropy"];

pub fn severity_for(rule_id: &str) -> Severity {
    let id = rule_id.to_lowercase();
    if MEDIUM.iter().any(|k| id.starts_with(k)) {
        Severity::Medium
    } else if CRITICAL.iter().any(|k| id.contains(k)) {
        Severity::Critical
    } else {
        Severity::High
    }
}

/// Читаемое название правила: `github-fine-grained-pat` → «GitHub Fine Grained PAT».
pub fn rule_title(rule_id: &str) -> String {
    let custom: &[(&str, &str)] = &[
        ("repoguard-env-file", ".env file in repository"),
        ("repoguard-private-key-file", "Private key file"),
        ("repoguard-database-dump", "Database dump"),
        ("repoguard-db-connection-string", "Database password in URL"),
        ("generic-api-key", "Generic secret"),
        ("private-key", "Private key"),
        ("jwt", "JSON Web Token"),
        ("repoguard-hardcoded-password", "Hardcoded password"),
        ("repoguard-hardcoded-secret", "Hardcoded secret"),
        ("repoguard-high-entropy-string", "High-entropy string"),
        ("repoguard-password-hash", "Password hash"),
        ("django-secret-key", "Django/Flask SECRET_KEY"),
        ("aws-secret-access-key", "AWS secret access key"),
        ("aws-secret-access-key-paired", "AWS secret access key"),
        ("aws-s3cfg-secret-key", "AWS secret key (s3cmd)"),
        ("gcp-service-account-key", "Google Cloud service account key"),
        ("azure-storage-connection-string", "Azure Storage connection string"),
        ("azure-shared-access-key", "Azure Service Bus shared access key"),
        ("digitalocean-legacy-token", "DigitalOcean API token"),
        ("digitalocean-tugboat-api-key", "DigitalOcean API key (tugboat)"),
        ("heroku-api-key-legacy", "Heroku API key"),
        ("docker-registry-auth", "Docker registry login"),
        ("repoguard-url-credentials", "Password in URL"),
        ("rails-master-key", "Rails master key"),
        ("putty-private-key", "PuTTY private key"),
        ("repoguard-irc-password", "IRC password"),
        ("repoguard-irc-nickserv-identify", "IRC NickServ password"),
        ("tines-webhook", "Tines webhook URL"),
        ("maven-encrypted-password", "Maven encrypted password"),
        ("maven-master-password", "Maven master password"),
        ("stackrox-api-token", "StackRox API token"),
        ("repoguard-sealed-secret", "Sealed secret (encrypted)"),
        ("repoguard-keepass-database", "KeePass database"),
    ];
    if let Some((_, t)) = custom.iter().find(|(id, _)| *id == rule_id) {
        return t.to_string();
    }
    const WORDS: &[(&str, &str)] = &[
        ("aws", "AWS"), ("gcp", "GCP"), ("api", "API"), ("pat", "PAT"), ("jwt", "JWT"), ("npm", "npm"),
        ("github", "GitHub"), ("gitlab", "GitLab"), ("openai", "OpenAI"), ("pypi", "PyPI"), ("sendgrid", "SendGrid"),
        ("hubspot", "HubSpot"), ("digitalocean", "DigitalOcean"), ("mailgun", "Mailgun"), ("mailchimp", "Mailchimp"),
        ("huggingface", "Hugging Face"), ("paypal", "PayPal"), ("linkedin", "LinkedIn"), ("youtube", "YouTube"),
        ("id", "ID"), ("oauth", "OAuth"), ("ssh", "SSH"), ("url", "URL"), ("sdk", "SDK"), ("cli", "CLI"),
        ("1password", "1Password"), ("nuget", "NuGet"), ("rubygems", "RubyGems"), ("heroku", "Heroku"),
    ];
    rule_id
        .split('-')
        .filter(|w| !w.is_empty())
        .map(|w| match WORDS.iter().find(|(k, _)| *k == w) {
            Some((_, nice)) => nice.to_string(),
            None => {
                let mut c = w.chars();
                c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Совет: что делать прямо сейчас. Возвращает (русский, английский).
pub fn advice(rule_id: &str) -> (String, String) {
    let id = rule_id.to_lowercase();
    let specific: &[(&str, &str, &str)] = &[
        ("sealed-secret", "Это зашифрованное значение Sealed Secrets: его можно хранить в git, пока закрытый ключ контроллера в кластере не скомпрометирован. Если ключ контроллера утёк — перевыпусти его (kubeseal --re-encrypt) и смени исходные секреты.",
                          "This is a Sealed Secrets encrypted value: it is fine in git as long as the controller's private key in the cluster is not compromised. If that key leaked, rotate it (kubeseal --re-encrypt) and change the original secrets."),
        ("url-credentials", "Смени пароль или отзови токен из этого URL (для GitHub — Settings → Developer settings → Tokens), а в remote и конфигах используй адрес без логина и пароля: git credential helper или переменные окружения.",
                            "Change the password or revoke the token from this URL (GitHub: Settings → Developer settings → Tokens) and use URLs without credentials: a git credential helper or environment variables."),
        ("rails-master-key", "Сгенерируй новый ключ (bin/rails credentials:edit после удаления master.key), перешифруй credentials и смени все секреты, что были в credentials.yml.enc. Ключ передавай через RAILS_MASTER_KEY, а файл добавь в .gitignore.",
                             "Generate a new key (bin/rails credentials:edit after removing master.key), re-encrypt credentials and rotate every secret stored in credentials.yml.enc. Pass the key via RAILS_MASTER_KEY and add the file to .gitignore."),
        ("hardcoded-password", "Смени этот пароль там, где он используется (БД, сервер, сервис), и храни новый в переменной окружения или менеджере секретов, а не в файле проекта.",
                               "Change this password wherever it is used (database, server, service) and keep the new one in an environment variable or a secret manager, not in a project file."),
        ("hardcoded-secret", "Отзови или перевыпусти этот ключ в сервисе, которому он принадлежит, и храни новый в переменной окружения или менеджере секретов.",
                             "Revoke or rotate this key in the service it belongs to and keep the new one in an environment variable or a secret manager."),
        ("high-entropy", "Проверь вручную: если это ключ, токен или пароль — отзови его в сервисе и вынеси в переменную окружения. Если это не секрет — отметь как ложное срабатывание.",
                         "Check it manually: if it is a key, token or password, revoke it and move it to an environment variable. If it is not a secret, mark it as a false positive."),
        ("password-hash", "Хэши паролей подбираются офлайн, особенно простые пароли. Попроси владельцев аккаунтов сменить пароли и не храни дампы и файлы с хэшами в репозитории.",
                          "Password hashes can be cracked offline, especially weak passwords. Ask the account owners to change their passwords and keep dumps and hash files out of the repository."),
        ("django-secret-key", "Сгенерируй новый SECRET_KEY (python -c \"from django.core.management.utils import get_random_secret_key as g; print(g())\") и читай его из переменной окружения. Старые сессии и ссылки сброса пароля перестанут работать.",
                              "Generate a new SECRET_KEY (python -c \"from django.core.management.utils import get_random_secret_key as g; print(g())\") and read it from an environment variable. Old sessions and password reset links will stop working."),
        ("gcp-service-account", "Удали ключ сервисного аккаунта в Google Cloud Console → IAM → Service Accounts → Keys и создай новый (или перейди на Workload Identity без ключей).",
                                "Delete the service account key in Google Cloud Console → IAM → Service Accounts → Keys and create a new one (or switch to keyless Workload Identity)."),
        ("azure", "Перевыпусти ключ доступа в Azure Portal (Storage account → Access keys → Rotate key, Service Bus → Shared access policies) и обнови приложения.",
                  "Rotate the access key in the Azure Portal (Storage account → Access keys → Rotate key, Service Bus → Shared access policies) and update your apps."),
        ("digitalocean", "Удали токен в DigitalOcean → API → Tokens и создай новый с минимальными правами.",
                         "Delete the token in DigitalOcean → API → Tokens and create a new one with minimal scopes."),
        ("heroku", "Перевыпусти ключ: Heroku → Account settings → API Key → Regenerate (или heroku authorizations:revoke).",
                   "Regenerate the key: Heroku → Account settings → API Key → Regenerate (or heroku authorizations:revoke)."),
        ("docker", "Выполни docker logout и смени пароль или токен в Docker Hub → Account Settings → Security.",
                   "Run docker logout and change the password or token in Docker Hub → Account Settings → Security."),
        ("aws", "Деактивируй ключ в AWS IAM → Users → Security credentials и создай новый.",
                "Deactivate the key in AWS IAM → Users → Security credentials and create a new one."),
        ("stripe", "Перевыпусти ключ в Stripe Dashboard → Developers → API keys: с ним можно проводить платежи.",
                   "Roll the key in Stripe Dashboard → Developers → API keys: it can be used to make payments."),
        ("github", "Отзови токен в GitHub → Settings → Developer settings → Tokens и создай новый с минимальными правами.",
                   "Revoke the token in GitHub → Settings → Developer settings → Tokens and create a new one with minimal scopes."),
        ("gitlab", "Отзови токен в GitLab → Preferences → Access Tokens.",
                   "Revoke the token in GitLab → Preferences → Access Tokens."),
        ("openai", "Удали ключ на platform.openai.com/api-keys. Ключ храни только на сервере.",
                   "Delete the key at platform.openai.com/api-keys. Keep keys on the server only."),
        ("anthropic", "Удали ключ в console.anthropic.com → API Keys. Ключ храни только на сервере.",
                      "Delete the key in console.anthropic.com → API Keys. Keep keys on the server only."),
        ("gcp", "Отключи ключ в Google Cloud Console → APIs & Services → Credentials и ограничь новый ключ.",
                "Disable the key in Google Cloud Console → APIs & Services → Credentials and restrict the new one."),
        ("telegram", "Перевыпусти токен у @BotFather командой /revoke.",
                     "Regenerate the token with @BotFather using /revoke."),
        ("slack", "Отзови токен в настройках приложения на api.slack.com/apps.",
                  "Revoke the token in your app settings at api.slack.com/apps."),
        ("discord", "Сбрось токен бота в Discord Developer Portal → Bot → Reset Token.",
                    "Reset the bot token in Discord Developer Portal → Bot → Reset Token."),
        ("private-key", "Считай ключ скомпрометированным: выпусти новую пару и удали старый публичный ключ с серверов.",
                        "Treat the key as compromised: generate a new key pair and remove the old public key from servers."),
        ("env-file", "Удали .env из репозитория, добавь его в .gitignore и смени все ключи, которые в нём были.",
                     "Remove .env from the repository, add it to .gitignore and rotate every key it contained."),
        ("database-dump", "Удали дамп из репозитория и истории: в нём могут быть данные пользователей.",
                          "Remove the dump from the repository and its history: it may contain user data."),
        ("db-connection-string", "Смени пароль пользователя БД и вынеси строку подключения в переменную окружения DATABASE_URL.",
                                 "Change the database user's password and move the connection string to a DATABASE_URL environment variable."),
        ("supabase-service-role", "Ключ service_role обходит все правила доступа (RLS) и даёт полный доступ к базе. Перевыпусти его в Supabase → Project Settings → API и используй только на сервере.",
                                  "The service_role key bypasses every access rule (RLS) and gives full database access. Rotate it in Supabase → Project Settings → API and use it on the server only."),
        ("supabase", "Перевыпусти ключ в Supabase → Project Settings → API и используй его только на сервере.",
                     "Rotate the key in Supabase → Project Settings → API and use it on the server only."),
        ("jwt", "Проверь, действующий ли это токен. Если да — смени секрет подписи, чтобы он перестал работать.",
                "Check whether the token is still valid. If so, rotate the signing secret to invalidate it."),
    ];
    if id.contains("sealed-secret") {
        let (_, ru, en) = specific[0];
        return (ru.to_string(), en.to_string());
    }
    for (key, ru, en) in specific {
        if id.contains(key) {
            return (
                format!("{ru} Затем удали секрет из кода и истории git."),
                format!("{en} Then remove the secret from the code and git history."),
            );
        }
    }
    (
        "Отзови или перевыпусти этот секрет в сервисе, которому он принадлежит, вынеси его в переменную окружения и удали из истории git.".into(),
        "Revoke or rotate this secret in the service it belongs to, move it to an environment variable and remove it from git history.".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles() {
        assert_eq!(rule_title("github-fine-grained-pat"), "GitHub Fine Grained PAT");
        assert_eq!(rule_title("aws-access-token"), "AWS Access Token");
        assert_eq!(rule_title("repoguard-env-file"), ".env file in repository");
    }

    #[test]
    fn levels() {
        assert_eq!(severity_for("aws-access-token"), Severity::Critical);
        assert_eq!(severity_for("generic-api-key"), Severity::Medium);
        assert_eq!(severity_for("telegram-bot-api-token"), Severity::High);
        assert_eq!(severity_for("repoguard-hardcoded-password"), Severity::High);
        assert_eq!(severity_for("repoguard-high-entropy-string"), Severity::Medium);
        assert_eq!(severity_for("repoguard-password-hash"), Severity::High);
        for cloud in ["aws-secret-access-key", "aws-s3cfg-secret-key", "gcp-service-account-key", "azure-storage-connection-string",
            "digitalocean-tugboat-api-key", "heroku-api-key-legacy"] {
            assert_eq!(severity_for(cloud), Severity::Critical, "{cloud}");
        }
        assert!(advice("gcp-service-account-key").0.contains("Service Accounts"));
        assert!(advice("heroku-api-key-legacy").0.contains("Heroku"));
    }
}
