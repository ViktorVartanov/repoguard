//! Правила по мотивам bandit и gosec: архивы без проверки путей, права 0777, SSH без проверки
//! ключа сервера, старые версии TLS. Для каждого — где должно сработать и безопасный вариант.

use repoguard_core::sast::scan_file;
use repoguard_core::Severity;

fn rules(path: &str, code: &str) -> Vec<String> {
    scan_file(path, code).into_iter().map(|f| f.rule_id.trim_start_matches("repoguard-sast-").to_string()).collect()
}

fn has(path: &str, code: &str, rule: &str) {
    let found = rules(path, code);
    assert!(found.iter().any(|r| r == rule), "{rule} не найдено в {path}: {found:?}\n{code}");
}

fn lacks(path: &str, code: &str, rule: &str) {
    let found = rules(path, code);
    assert!(!found.iter().any(|r| r == rule), "ложное {rule} в {path}: {found:?}\n{code}");
}

#[test]
fn archive_traversal() {
    has("app/upload.py", "with tarfile.open(path) as tar:\n    tar.extractall(dest)\n", "archive-traversal");
    has("app/upload.py", "tarfile.open(path).extractall(dest)\n", "archive-traversal");
    has("pkg/unzip.go", "for _, f := range r.File {\n\tpath := filepath.Join(dest, f.Name)\n\tout, _ := os.Create(path)\n}\n", "archive-traversal");
    has("src/Unzip.java", "File out = new File(destDir, zipEntry.getName());\n", "archive-traversal");
    // Python 3.12+: фильтр отбрасывает опасные пути; zipfile сам очищает имена
    lacks("app/upload.py", "with tarfile.open(path) as tar:\n    tar.extractall(dest, filter=\"data\")\n", "archive-traversal");
    lacks("app/upload.py", "with zipfile.ZipFile(path) as z:\n    z.extractall(dest)\n", "archive-traversal");
    lacks("pkg/unzip.go", "if !filepath.IsLocal(f.Name) { continue }; path := filepath.Join(dest, f.Name)\n", "archive-traversal");
    lacks("pkg/paths.go", "path := filepath.Join(dir, \"config.yml\")\n", "archive-traversal");
    // Без проверки ниже по коду — только «проверь»
    let f = scan_file("pkg/unzip.go", "path := filepath.Join(dest, f.Name)\n");
    assert!(f.iter().all(|f| f.severity == Severity::Low), "{f:?}");
}

#[test]
fn world_writable() {
    has("deploy.py", "os.chmod(\"/srv/app/uploads\", 0o777)\n", "world-writable");
    has("main.go", "os.WriteFile(\"config.json\", data, 0666)\n", "world-writable");
    has("main.go", "os.MkdirAll(dir, 0777)\n", "world-writable");
    has("scripts/setup.js", "fs.chmodSync(file, 0o777);\n", "world-writable");
    has("scripts/setup.js", "fs.mkdirSync(dir, { recursive: true, mode: 0o777 });\n", "world-writable");
    has("install.php", "<?php\nchmod($dir, 0777);\n", "world-writable");
    lacks("deploy.py", "os.chmod(\"/srv/app/key.pem\", 0o600)\n", "world-writable");
    lacks("main.go", "os.WriteFile(\"config.json\", data, 0644)\n", "world-writable");
    lacks("main.go", "os.MkdirAll(dir, 0755)\n", "world-writable");
    lacks("scripts/setup.js", "fs.mkdirSync(dir, { recursive: true });\n", "world-writable");
}

#[test]
fn ssh_host_key_disabled() {
    has("ops/deploy.py", "client = paramiko.SSHClient()\nclient.set_missing_host_key_policy(paramiko.AutoAddPolicy())\n", "ssh-host-key-disabled");
    has("ops/deploy.py", "client.set_missing_host_key_policy(WarningPolicy())\n", "ssh-host-key-disabled");
    has("cmd/deploy.go", "cfg := &ssh.ClientConfig{User: u, HostKeyCallback: ssh.InsecureIgnoreHostKey()}\n", "ssh-host-key-disabled");
    has("src/Deploy.java", "session.setConfig(\"StrictHostKeyChecking\", \"no\");\n", "ssh-host-key-disabled");
    lacks("ops/deploy.py", "client.load_system_host_keys()\nclient.set_missing_host_key_policy(paramiko.RejectPolicy())\n", "ssh-host-key-disabled");
    lacks("cmd/deploy.go", "cb, _ := knownhosts.New(path)\ncfg := &ssh.ClientConfig{User: u, HostKeyCallback: cb}\n", "ssh-host-key-disabled");
    lacks("src/Deploy.java", "session.setConfig(\"StrictHostKeyChecking\", \"yes\");\n", "ssh-host-key-disabled");
}

#[test]
fn weak_tls() {
    has("client.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n", "weak-tls");
    has("server.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS10}\n", "weak-tls");
    has("server.js", "https.createServer({ key, cert, minVersion: 'TLSv1' }, app);\n", "weak-tls");
    has("server.js", "const opts = { secureProtocol: 'TLSv1_method' };\n", "weak-tls");
    has("Client.java", "SSLContext ctx = SSLContext.getInstance(\"TLSv1\");\n", "weak-tls");
    lacks("client.py", "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n", "weak-tls");
    lacks("server.go", "cfg := &tls.Config{MinVersion: tls.VersionTLS12}\n", "weak-tls");
    lacks("server.js", "https.createServer({ key, cert, minVersion: 'TLSv1.2' }, app);\n", "weak-tls");
    lacks("Client.java", "SSLContext ctx = SSLContext.getInstance(\"TLSv1.3\");\n", "weak-tls");
}
