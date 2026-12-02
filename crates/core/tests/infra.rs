//! Dockerfile, docker-compose, Kubernetes, Terraform и GitHub Actions: позитивные и негативные примеры.

use repoguard_core::infra::scan_file;
use repoguard_core::Severity;

fn rules(path: &str, text: &str) -> Vec<String> {
    scan_file(path, text).into_iter().map(|f| f.rule_id.trim_start_matches("repoguard-").to_string()).collect()
}

fn has(path: &str, text: &str, rule: &str) {
    let found = rules(path, text);
    assert!(found.iter().any(|r| r == rule), "{rule} не найдено в {path}: {found:?}\n{text}");
}

fn lacks(path: &str, text: &str, rule: &str) {
    let found = rules(path, text);
    assert!(!found.iter().any(|r| r == rule), "лишнее {rule} в {path}: {found:?}\n{text}");
}

#[test]
fn dockerfile_root_and_tags() {
    let root = "FROM node:20-alpine\nWORKDIR /app\nCOPY . .\nCMD [\"node\", \"index.js\"]\n";
    has("Dockerfile", root, "docker-root");
    lacks("Dockerfile", root, "docker-latest");
    has("Dockerfile", "FROM node:20\nUSER root\nCMD node app.js\n", "docker-root");
    lacks("Dockerfile", "FROM node:20-alpine\nRUN adduser -D app\nUSER app\nCMD node app.js\n", "docker-root");
    lacks("Dockerfile", "FROM node:12-alpine\nENV USER node\nUSER $USER\n", "docker-root");
    lacks("Dockerfile", "FROM gcr.io/distroless/nodejs20-debian12:nonroot\nCOPY . /app\n", "docker-root");
    lacks(".devcontainer/Dockerfile", root, "docker-root");
    // Многоэтапная сборка: важен только последний этап
    lacks("api/Dockerfile", "FROM rust:1.80 AS build\nRUN cargo build\nFROM debian:12-slim\nCOPY --from=build /app /app\nUSER 1000\n", "docker-root");

    has("Dockerfile", "FROM python\nUSER app\n", "docker-latest");
    has("docker/web.dockerfile", "FROM nginx:latest\nUSER nginx\n", "docker-latest");
    lacks("Dockerfile", "FROM rust:1.80 AS build\nFROM build\nUSER app\n", "docker-latest");
    lacks("Dockerfile", "ARG BASE=node:20\nFROM $BASE\nUSER app\n", "docker-latest");
    lacks("Dockerfile", "FROM node@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nUSER app\n", "docker-latest");
}

#[test]
fn dockerfile_secrets_and_pipes() {
    let value = format!("sk_live_{}", "9f8e7d6c5b4a3f2e1d0c");
    let f = scan_file("Dockerfile", &format!("FROM node:20\nENV STRIPE_SECRET_KEY={value}\nUSER app\n"));
    let secret = f.iter().find(|f| f.rule_id == "repoguard-docker-secret-env").expect("секрет в ENV");
    assert_eq!(secret.severity, Severity::High);
    assert!(!secret.masked_secret.contains(&value), "значение маскируется: {}", secret.masked_secret);
    has("Dockerfile", "FROM node:20\nARG DB_PASSWORD=hunter2hunter2\nUSER app\n", "docker-secret-env");

    lacks("Dockerfile", "FROM node:20\nARG NPM_TOKEN\nENV API_KEY=${API_KEY}\nENV NODE_ENV=production\nUSER app\n", "docker-secret-env");
    lacks("Dockerfile", "FROM node:20\nENV PASSWORD_MIN_LENGTH 12\nUSER app\n", "docker-secret-env");

    has("Dockerfile", "FROM debian:12\nRUN curl -fsSL https://get.example.com/install.sh | bash\nUSER app\n", "docker-curl-pipe");
    lacks("Dockerfile", "FROM debian:12\nRUN curl -fsSLo install.sh https://get.example.com/install.sh && sha256sum -c sums && sh install.sh\nUSER app\n", "docker-curl-pipe");
}

#[test]
fn compose() {
    has("docker-compose.yml", "services:\n  db:\n    image: mongo:7\n    ports:\n      - \"27017:27017\"\n", "compose-db-exposed");
    has("compose.yaml", "services:\n  db:\n    image: postgres:16\n    ports:\n      - 5432:5432\n", "compose-db-exposed");
    lacks("docker-compose.yml", "services:\n  db:\n    image: postgres:16\n    ports:\n      - \"127.0.0.1:5432:5432\"\n  web:\n    ports:\n      - \"3000:3000\"\n", "compose-db-exposed");
    has("docker-compose.yml", "services:\n  agent:\n    image: x:1\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n", "container-privileged");
    has("docker-compose.yml", "services:\n  app:\n    image: x:1\n    privileged: true\n", "container-privileged");
    lacks("docker-compose.yml", "services:\n  app:\n    image: x:1\n    read_only: true\n", "container-privileged");
}

#[test]
fn kubernetes() {
    let pod = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            privileged: true\n            runAsUser: 0\n";
    has("k8s/deploy.yaml", pod, "container-privileged");
    has("k8s/deploy.yaml", pod, "container-root");
    let safe = "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n    spec:\n      containers:\n        - name: app\n          securityContext:\n            runAsNonRoot: true\n            allowPrivilegeEscalation: false\n";
    lacks("k8s/deploy.yaml", safe, "container-privileged");
    lacks("k8s/deploy.yaml", safe, "container-root");
    // Не манифест рабочей нагрузки
    lacks("k8s/policy.yaml", "apiVersion: policy/v1\nkind: PodSecurityPolicy\nspec:\n  privileged: true\n", "container-privileged");
}

#[test]
fn terraform() {
    let ssh = "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n";
    has("infra/main.tf", ssh, "tf-open-ingress");
    let all = "resource \"aws_security_group\" \"x\" {\n  ingress {\n    from_port   = 0\n    to_port     = 65535\n    protocol    = \"-1\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n";
    has("infra/main.tf", all, "tf-open-ingress");
    let web = "resource \"aws_security_group\" \"web\" {\n  ingress {\n    from_port   = 443\n    to_port     = 443\n    protocol    = \"tcp\"\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n";
    lacks("infra/main.tf", web, "tf-open-ingress");
    let office = "resource \"aws_security_group\" \"ssh\" {\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = \"tcp\"\n    cidr_blocks = [\"203.0.113.10/32\"]\n  }\n}\n";
    lacks("infra/main.tf", office, "tf-open-ingress");

    has("infra/s3.tf", "resource \"aws_s3_bucket_acl\" \"b\" {\n  acl = \"public-read\"\n}\n", "tf-public-storage");
    has("infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  publicly_accessible = true\n  storage_encrypted   = false\n}\n", "tf-public-storage");
    has("infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  storage_encrypted = false\n}\n", "tf-unencrypted");
    lacks("infra/db.tf", "resource \"aws_db_instance\" \"db\" {\n  publicly_accessible = false\n  storage_encrypted   = true\n  acl = \"private\"\n}\n", "tf-public-storage");
}

#[test]
fn gcp_firewall_port_range() {
    let tf = "resource \"google_compute_firewall\" \"allow_all\" {\n  name          = \"fw\"\n  source_ranges = [\"0.0.0.0/0\"]\n  allow {\n    protocol = \"tcp\"\n    ports    = [\"0-65535\"]\n  }\n}\n";
    // Пустые строки перед блоком не сдвигают номер строки
    let f = repoguard_core::infra::scan_file("terraform/gcp/networks.tf", &format!("

{tf}"));
    assert!(f.iter().any(|f| f.rule_id == "repoguard-tf-open-ingress" && f.line == 3), "{f:?}");
    // Отдельное правило AWS тоже разбирается
    let rule = "resource \"aws_security_group_rule\" \"ssh\" {\n  type        = \"ingress\"\n  from_port   = 22\n  to_port     = 22\n  protocol    = \"tcp\"\n  cidr_blocks = [\"0.0.0.0/0\"]\n}\n";
    assert!(repoguard_core::infra::scan_file("main.tf", rule).iter().any(|f| f.rule_id == "repoguard-tf-open-ingress"));
    assert!(repoguard_core::infra::scan_file("main.tf", &rule.replace("ingress", "egress")).is_empty());
    let web = tf.replace("0-65535", "443");
    let f = repoguard_core::infra::scan_file("terraform/gcp/networks.tf", &web);
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn github_actions() {
    let target = "on:\n  pull_request_target:\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm test\n";
    has(".github/workflows/ci.yml", target, "gha-pr-target-checkout");
    lacks(".github/workflows/label.yml", "on: pull_request_target\njobs:\n  l:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/labeler@v5\n", "gha-pr-target-checkout");
    lacks(".github/workflows/ci.yml", "on: pull_request\njobs:\n  t:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n", "gha-pr-target-checkout");

    let inject = "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n          echo \"Title: ${{ github.event.issue.title }}\"\n";
    has(".github/workflows/triage.yml", inject, "gha-script-injection");
    has(".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - run: git checkout ${{ github.head_ref }}\n", "gha-script-injection");
    // Через env — безопасно; в with: — не команда оболочки
    let safe = "on: issues\njobs:\n  t:\n    steps:\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n      - uses: some/action@v1\n        with:\n          text: ${{ github.event.issue.body }}\n";
    lacks(".github/workflows/triage.yml", safe, "gha-script-injection");

    has(".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - uses: someone/deploy-action@main\n", "gha-unpinned-action");
    lacks(".github/workflows/ci.yml", "jobs:\n  t:\n    steps:\n      - uses: someone/deploy-action@v2\n      - uses: actions/upload-artifact@master\n      - uses: dtolnay/rust-toolchain@master\n      - uses: other/x@8f4b7f84864484a7bf31766abe9204da3cbe65b3\n", "gha-unpinned-action");

    has(".github/workflows/ci.yml", "permissions: write-all\njobs: {}\n", "gha-write-all");
    lacks(".github/workflows/ci.yml", "# drop write-all permissions\npermissions:\n  contents: read\n", "gha-write-all");
    // Не workflow — не проверяем
    lacks("docs/example.yml", target, "gha-pr-target-checkout");
}

#[test]
fn tests_and_examples_are_low() {
    let f = scan_file("tests/fixtures/Dockerfile", "FROM python\nCMD python app.py\n");
    assert!(!f.is_empty());
    assert!(f.iter().all(|f| f.severity == Severity::Low && f.context == "test"), "{f:?}");
}

#[test]
fn titles_and_actions() {
    let f = &scan_file("Dockerfile", "FROM node:20\nCMD node app.js\n")[0];
    assert_eq!(f.kind, "config");
    assert_eq!(repoguard_core::misconfig::title_ru(&f.rule_id), Some("Контейнер работает от root"));
    let (ru, en) = repoguard_core::misconfig::action_text(f);
    assert!(ru.contains("Dockerfile:1"), "{ru}");
    assert!(en.contains("USER"), "{en}");
}
