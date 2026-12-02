//! MCP-сервер: протокол JSON-RPC по stdio, инструменты и маскировка секретов.

use repoguard_core::mcp::{serve, Server};
use serde_json::{json, Value};

fn call(server: &mut Server, id: u64, method: &str, params: Value) -> Value {
    server.handle(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })).expect("ответ")
}

fn tool(server: &mut Server, name: &str, args: Value) -> Value {
    let r = call(server, 9, "tools/call", json!({ "name": name, "arguments": args }));
    let result = &r["result"];
    assert_eq!(result["isError"], false, "{name}: {}", result["content"][0]["text"]);
    result["structuredContent"].clone()
}

#[test]
fn handshake_and_tool_list() {
    let mut s = Server::new();
    let init = call(&mut s, 1, "initialize", json!({ "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } }));
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "repoguard");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    // уведомление — без ответа
    assert!(s.handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })).is_none());

    let list = call(&mut s, 2, "tools/list", json!({}));
    let names: Vec<&str> = list["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for n in ["scan_project", "list_findings", "explain_finding", "list_dependencies", "get_sbom", "compare_scans", "load_report", "check_site"] {
        assert!(names.contains(&n), "нет {n}: {names:?}");
    }
    for t in list["result"]["tools"].as_array().unwrap() {
        assert_eq!(t["inputSchema"]["type"], "object", "{}", t["name"]);
    }

    let unknown = call(&mut s, 3, "resources/list", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);
    // ошибка инструмента — результат с isError, а не сбой протокола
    let bad = call(&mut s, 4, "tools/call", json!({ "name": "list_findings", "arguments": {} }));
    assert_eq!(bad["result"]["isError"], true);
}

#[test]
fn scan_list_explain_compare() {
    let dir = std::env::temp_dir().join(format!("rg-mcp-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("routes")).unwrap();
    // фейковый ключ собирается во время теста
    let key = format!("AKIA{}", "Q7Z2M4N6P3R5T7V2");
    let code = format!(
        "const express = require('express');\nconst app = express();\nconst AWS_KEY = '{key}';\n\napp.get('/calc', (req, res) => {{\n  const out = eval(req.query.expr);\n  res.send(String(out));\n}});\n"
    );
    std::fs::write(dir.join("routes/calc.js"), &code).unwrap();

    let mut s = Server::new();
    let first = tool(&mut s, "scan_project", json!({ "path": dir.to_string_lossy(), "dependencies": false }));
    let first_id = first["report_id"].as_str().unwrap().to_string();
    assert!(first["overview"]["counts"]["code"].as_u64().unwrap() >= 1, "{first}");
    assert!(first["overview"]["counts"]["secrets"].as_u64().unwrap() >= 1, "{first}");

    let code_list = tool(&mut s, "list_findings", json!({ "kind": "code" }));
    let inj = code_list["findings"].as_array().unwrap().iter()
        .find(|f| f["rule"] == "repoguard-sast-code-injection").expect("eval найден").clone();
    assert_eq!(inj["file"], "routes/calc.js");
    assert_eq!(inj["line"], 6);

    let explained = tool(&mut s, "explain_finding", json!({ "fingerprint": inj["fingerprint"] }));
    assert_eq!(explained["cwe"], "CWE-94");
    let ctx = explained["code_context"].as_array().expect("код вокруг строки");
    assert!(ctx.iter().any(|l| l["finding"] == true && l["text"].as_str().unwrap().contains("eval(req.query.expr)")));

    // секрет нигде не уходит наружу целиком
    let all = tool(&mut s, "list_findings", json!({}));
    let secret = all["findings"].as_array().unwrap().iter().find(|f| f["kind"] == "secret").expect("секрет").clone();
    let explained_secret = tool(&mut s, "explain_finding", json!({ "fingerprint": secret["fingerprint"] }));
    for text in [first.to_string(), all.to_string(), explained.to_string(), explained_secret.to_string()] {
        assert!(!text.contains(&key), "значение секрета ушло наружу: {text}");
    }

    // исправили eval — сравнение показывает исправленную находку
    std::fs::write(dir.join("routes/calc.js"), code.replace("eval(req.query.expr)", "Number(req.query.expr)")).unwrap();
    let second = tool(&mut s, "scan_project", json!({ "path": dir.to_string_lossy(), "dependencies": false }));
    let diff = tool(&mut s, "compare_scans", json!({ "old_report_id": first_id, "new_report_id": second["report_id"] }));
    assert!(diff["fixed_findings"].as_array().unwrap().iter().any(|f| f["rule"] == "repoguard-sast-code-injection"), "{diff}");
    assert!(diff["new_findings"].as_array().unwrap().is_empty(), "{diff}");

    let sbom = tool(&mut s, "get_sbom", json!({}));
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdio_transport() {
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        "not json\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, "\n",
    );
    let mut out = Vec::new();
    serve(input.as_bytes(), &mut out).unwrap();
    let lines: Vec<Value> = String::from_utf8(out).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["error"]["code"], -32700);
    assert_eq!(lines[2]["id"], 2);
    assert!(lines[2]["result"].is_object());
}
