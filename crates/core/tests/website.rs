//! Проверка сайта против локального тестового сервера (127.0.0.1): никаких запросов в интернет.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

use repoguard_core::website::{check_cors, check_headers, check_probe, check_site, script_urls, Resp, PROBES};
use repoguard_core::Severity;

fn resp(status: u16, headers: &[(&str, &str)], body: &str) -> Resp {
    Resp { status, headers: headers.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(), body: body.as_bytes().to_vec() }
}

/// Сервер, похожий на типичный сайт с ошибками: .env наружу, cookie без флагов, CORS отражает Origin.
fn serve() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    // Фейковые значения собираются во время теста
    let env = format!("DB_PASSWORD={}\nAPI_KEY={}\n", "fake".repeat(3), "0".repeat(16));
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            let path = first.split_whitespace().nth(1).unwrap_or("/").to_string();
            let mut origin = None;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line.trim().is_empty() {
                    break;
                }
                if let Some(v) = line.strip_prefix("origin: ").or_else(|| line.strip_prefix("Origin: ")) {
                    origin = Some(v.trim().to_string());
                }
            }
            let spa = "<!doctype html><html><head><title>App</title></head><body><div id=root></div><script src=\"/app.js\"></script></body></html>";
            let (status, ctype, body, extra) = match path.as_str() {
                "/" => {
                    let mut extra = "Set-Cookie: session=abc123; Path=/\r\nServer: nginx/1.18.0\r\n".to_string();
                    if let Some(o) = origin {
                        extra.push_str(&format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Credentials: true\r\n"));
                    }
                    (200, "text/html", spa.to_string(), extra)
                }
                "/.env" => (200, "text/plain", env.clone(), String::new()),
                // SPA отдаёт главную на любой адрес — это не утечка .git
                "/.git/HEAD" | "/.git/config" => (200, "text/html", spa.to_string(), String::new()),
                "/app.js" => (200, "application/javascript", "console.log(1)".to_string(), String::new()),
                "/app.js.map" => (200, "application/json", r#"{"version":3,"sources":["src/a.ts"],"mappings":"AAAA"}"#.to_string(), String::new()),
                _ => (404, "text/plain", "not found".to_string(), String::new()),
            };
            let reply = format!("HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len());
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    format!("http://{addr}")
}

#[test]
fn local_site_end_to_end() {
    let url = serve();
    let r = check_site(&url).expect("проверка сайта");
    let ids: Vec<&str> = r.issues.iter().map(|i| i.id.as_str()).collect();
    for want in ["site-no-https", "site-exposed-env", "site-cookie-flags", "site-cors-reflect", "site-sourcemaps", "site-no-csp", "site-version-leak"] {
        assert!(ids.contains(&want), "нет {want}: {ids:?}");
    }
    assert!(!ids.contains(&"site-exposed-git"), "главная SPA на /.git/HEAD — не утечка: {ids:?}");
    let env = r.issues.iter().find(|i| i.id == "site-exposed-env").unwrap();
    assert_eq!(env.severity, Severity::Critical);
    assert!(env.evidence.contains("DB_PASSWORD="), "{}", env.evidence);
    assert!(!env.evidence.contains(&"fake".repeat(3)), "значения из .env маскируются: {}", env.evidence);
    assert_eq!(r.issues[0].severity, Severity::Critical, "самое опасное — первым");
    assert!(r.requests <= 25, "не больше 25 запросов: {}", r.requests);
}

#[test]
fn good_headers_pass() {
    let mut passed = Vec::new();
    let ok = resp(200, &[
        ("content-type", "text/html; charset=utf-8"),
        ("strict-transport-security", "max-age=63072000; includeSubDomains"),
        ("content-security-policy", "default-src 'self'; frame-ancestors 'none'"),
        ("x-content-type-options", "nosniff"),
        ("set-cookie", "session=x; Path=/; Secure; HttpOnly; SameSite=Lax"),
        ("set-cookie", "theme=dark; Path=/"),
        ("server", "nginx"),
    ], "<html></html>");
    let issues = check_headers(true, &ok, &mut passed);
    assert!(issues.is_empty(), "{issues:?}");
    assert!(passed.len() >= 4, "{passed:?}");

    let bad = resp(200, &[("content-type", "text/html"), ("strict-transport-security", "max-age=300"),
        ("content-security-policy", "script-src 'self' 'unsafe-inline'"), ("x-powered-by", "Express 4.17.1"),
        ("set-cookie", "connect.sid=s%3Aabc; Path=/; HttpOnly")], "<html></html>");
    let ids: Vec<String> = check_headers(true, &bad, &mut Vec::new()).into_iter().map(|i| i.id).collect();
    for want in ["site-hsts-short", "site-csp-unsafe-inline", "site-version-leak", "site-no-nosniff", "site-cookie-flags"] {
        assert!(ids.iter().any(|i| i == want), "нет {want}: {ids:?}");
    }
}

#[test]
fn cors() {
    let evil = "https://evil.example";
    assert!(check_cors(&resp(200, &[("access-control-allow-origin", evil), ("access-control-allow-credentials", "true")], ""), evil).is_some());
    assert!(check_cors(&resp(200, &[("access-control-allow-origin", "*")], ""), evil).is_none(), "* без cookie — публичный API");
    assert!(check_cors(&resp(200, &[("access-control-allow-origin", "https://app.example")], ""), evil).is_none());
}

#[test]
fn probes_check_content_not_status() {
    let env = PROBES.iter().find(|p| p.path == "/.env").unwrap();
    let git = PROBES.iter().find(|p| p.path == "/.git/HEAD").unwrap();
    let dump = PROBES.iter().find(|p| p.path == "/backup.sql").unwrap();
    let spa = resp(200, &[("content-type", "text/html")], "<!DOCTYPE html><html><head></head><body>App</body></html>");
    assert!(check_probe(env, "u", &spa).is_none());
    assert!(check_probe(git, "u", &spa).is_none());
    assert!(check_probe(dump, "u", &spa).is_none());
    assert!(check_probe(env, "u", &resp(404, &[], "A=1\nB=2\n")).is_none());
    assert!(check_probe(git, "u", &resp(200, &[], "ref: refs/heads/main\n")).is_some());
    assert!(check_probe(dump, "u", &resp(200, &[], "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n")).is_some());
    // Одна строка KEY=VALUE — ещё не .env (например, robots или текстовая страница)
    assert!(check_probe(env, "u", &resp(200, &[], "OK=1\n")).is_none());
}

#[test]
fn script_links() {
    let html = r#"<script src="/static/app.js?v=3"></script><script src="https://cdn.other.com/lib.js"></script><script src="main.js"></script>"#;
    let urls = script_urls(html, "https://my.site/app/index.html");
    assert_eq!(urls, ["https://my.site/static/app.js", "https://my.site/app/main.js"]);
}
