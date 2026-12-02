//! Правила Checkmarx KICS (Apache-2.0) для Terraform, Kubernetes, Dockerfile и docker-compose.
//!
//! Правила написаны на Rego; выполняет их движок regorus (MIT). Файлы проекта переводятся в тот же
//! JSON, что строит KICS, номер строки ищется так же, как в KICS. Сами правила лежат в
//! `rules/kics/` (лицензия и список изменений — там же) и встраиваются в программу при сборке.

pub mod docker;
pub mod hcl;
pub mod lines;
pub mod yaml;

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::{json, Value};

/// Описание правила из `metadata.json`.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Meta {
    pub id: String,
    pub query_name: String,
    pub severity: String,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub description_text: String,
    #[serde(default)]
    pub description_url: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub cwe: String,
}

#[derive(Debug, Clone)]
pub struct Query {
    /// Путь правила внутри набора KICS: `terraform/aws/db_instance_storage_not_encrypted`.
    pub path: String,
    pub meta: Meta,
    pub rego: String,
}

/// Одна находка правила.
#[derive(Debug, Clone)]
pub struct Hit {
    pub query: usize,
    pub file: String,
    pub line: usize,
    pub search_key: String,
    pub actual: String,
    pub expected: String,
}

/// Файл, переведённый в документ KICS. `json` содержит `_kics_lines` (для поиска строки);
/// правилам документ передаётся без них, как в KICS.
#[derive(Debug, Clone)]
pub struct Doc {
    /// Уникален для каждого документа (в одном YAML-файле их может быть несколько).
    pub id: String,
    pub path: String,
    pub json: Value,
    pub text: String,
    pub docker: bool,
}

fn strip_lines(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.remove("_kics_lines");
            o.values_mut().for_each(strip_lines);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_lines),
        _ => {}
    }
}

/// Движок с загруженными библиотеками и правилами одной платформы.
pub struct Kics {
    engine: regorus::Engine,
    pub queries: Vec<Query>,
    /// Индексы правил, которые regorus не смог разобрать.
    pub broken: Vec<(usize, String)>,
    /// Ошибки выполнения правил (для проверки набора правил).
    pub errors: Vec<(usize, String)>,
}

impl Kics {
    /// `libraries` — (имя, текст) библиотек `assets/libraries/*.rego`, `common_json` — `common.json`.
    pub fn new(libraries: &[(String, String)], common_json: &str, queries: Vec<Query>, check: bool) -> anyhow::Result<Self> {
        let mut engine = regorus::Engine::new();
        engine.set_rego_v0(true);
        // Как OPA: неверный тип аргумента встроенной функции — «нет значения», а не ошибка
        engine.set_strict_builtin_errors(false);
        // В библиотеке KICS списки шифров записаны строками по 8 КБ
        engine.set_policy_length_config(regorus::PolicyLengthConfig {
            max_col: std::num::NonZeroU32::new(65_536).expect("nonzero"),
            ..Default::default()
        });
        for (name, rego) in libraries {
            engine.add_policy(format!("lib/{name}"), rego.clone())?;
        }
        engine.add_data_json(common_json)?;
        add_legacy_builtins(&mut engine)?;
        let mut broken = Vec::new();
        // Ошибка в одном правиле (переменная без значения) ломает выполнение всех остальных:
        // при `check` каждое правило сначала пробуется отдельно на пустом входе.
        let empty = regorus::Value::from_json_str(r#"{"document":[]}"#)?;
        for (i, q) in queries.iter().enumerate() {
            let rego = q.rego.replacen("package Cx", &format!("package q{i}"), 1);
            let path = format!("{}/query.rego", q.path);
            if check {
                let mut trial = engine.clone();
                let ok = trial.add_policy(path.clone(), rego.clone()).and_then(|_| {
                    trial.set_input(empty.clone());
                    trial.eval_rule(format!("data.q{i}.CxPolicy"))
                });
                if let Err(e) = ok {
                    broken.push((i, e.to_string()));
                    continue;
                }
            }
            if let Err(e) = engine.add_policy(path, rego) {
                broken.push((i, e.to_string()));
            }
        }
        Ok(Self { engine, queries, broken, errors: Vec::new() })
    }

    /// Выполнить правила `which` на документах (путь файла, JSON-документ KICS).
    pub fn run(&mut self, docs: &[Doc], which: &[usize]) -> Vec<Hit> {
        let input = json!({
            "document": docs.iter().map(|d| {
                let mut j = d.json.clone();
                strip_lines(&mut j);
                if let Some(o) = j.as_object_mut() {
                    o.insert("id".into(), Value::String(d.id.clone()));
                    o.insert("file".into(), Value::String(d.path.clone()));
                }
                j
            }).collect::<Vec<_>>()
        });
        let Ok(input) = regorus::Value::from_json_str(&input.to_string()) else { return Vec::new() };
        self.engine.set_input(input);
        let by_id: BTreeMap<&str, &Doc> = docs.iter().map(|d| (d.id.as_str(), d)).collect();
        let mut hits = Vec::new();
        for &qi in which {
            if self.broken.iter().any(|(b, _)| *b == qi) {
                continue;
            }
            let v = match self.engine.eval_rule(format!("data.q{qi}.CxPolicy")) {
                Ok(v) => v,
                Err(e) => {
                    self.errors.push((qi, e.to_string()));
                    continue;
                }
            };
            let Ok(text) = v.to_json_str() else { continue };
            let Ok(Value::Array(results)) = serde_json::from_str::<Value>(&text) else { continue };
            for r in results {
                let doc = r["documentId"].as_str().and_then(|id| by_id.get(id)).copied();
                let file = doc.map(|d| d.path.clone()).unwrap_or_default();
                let search_key = r["searchKey"].as_str().unwrap_or("").to_string();
                let line = {
                    let path: Vec<String> = r["searchLine"]
                        .as_array()
                        .map(|a| a.iter().map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).collect())
                        .unwrap_or_default();
                    doc.and_then(|d| lines::by_search_line(&d.json, &path))
                        .or_else(|| {
                            doc.and_then(|d| {
                                if d.docker {
                                    docker::line_by_search_key(&d.text, &search_key)
                                } else {
                                    lines::by_search_key(&d.text, &search_key)
                                }
                            })
                        })
                        .unwrap_or(0)
                };
                hits.push(Hit {
                    query: qi,
                    file,
                    line,
                    search_key,
                    actual: r["keyActualValue"].as_str().unwrap_or("").to_string(),
                    expected: r["keyExpectedValue"].as_str().unwrap_or("").to_string(),
                });
            }
        }
        hits.sort_by(|a, b| (a.query, &a.file, a.line).cmp(&(b.query, &b.file, b.line)));
        hits.dedup_by(|a, b| a.query == b.query && a.file == b.file && a.line == b.line);
        hits
    }
}

/// Устаревшие встроенные функции OPA, которыми ещё пользуются правила KICS.
fn add_legacy_builtins(engine: &mut regorus::Engine) -> anyhow::Result<()> {
    use regorus::Value as V;
    fn items(v: &V) -> Vec<V> {
        match v {
            V::Array(a) => a.iter().cloned().collect(),
            V::Set(s) => s.iter().cloned().collect(),
            _ => Vec::new(),
        }
    }
    engine.add_extension("any".into(), 1, Box::new(|a: Vec<V>| Ok(V::Bool(items(&a[0]).contains(&V::Bool(true))))))?;
    engine.add_extension("all".into(), 1, Box::new(|a: Vec<V>| Ok(V::Bool(items(&a[0]).iter().all(|x| *x == V::Bool(true))))))?;
    engine.add_extension(
        "re_match".into(),
        2,
        Box::new(|a: Vec<V>| {
            let (V::String(p), V::String(s)) = (&a[0], &a[1]) else { return Ok(V::Undefined) };
            Ok(regex::Regex::new(p).map(|r| V::Bool(r.is_match(s))).unwrap_or(V::Undefined))
        }),
    )?;
    engine.add_extension(
        "plus".into(),
        2,
        Box::new(|a: Vec<V>| {
            Ok(match (a[0].as_f64(), a[1].as_f64()) {
                (Ok(x), Ok(y)) => V::from(x + y),
                _ => V::Undefined,
            })
        }),
    )?;
    engine.add_extension(
        "minus".into(),
        2,
        Box::new(|a: Vec<V>| {
            Ok(match (&a[0], &a[1]) {
                (V::Set(x), V::Set(y)) => {
                    let mut r = V::new_set();
                    let out = r.as_set_mut()?;
                    for v in x.iter() {
                        if !y.contains(v) {
                            out.insert(v.clone());
                        }
                    }
                    r
                }
                (V::Number(_), V::Number(_)) => match (a[0].as_f64(), a[1].as_f64()) {
                    (Ok(x), Ok(y)) => V::from(x - y),
                    _ => V::Undefined,
                },
                _ => V::Undefined,
            })
        }),
    )?;
    Ok(())
}

/// Документы KICS для набора .tf-файлов (переменные — по папкам).
pub fn terraform_documents(files: &[(String, String)]) -> Vec<Doc> {
    let mut by_dir: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for (p, t) in files {
        let dir = p.rsplit_once('/').map_or("", |(d, _)| d);
        by_dir.entry(dir).or_default().push((p.as_str(), t.as_str()));
    }
    let mut docs = Vec::new();
    for group in by_dir.values() {
        let vars = hcl::collect_vars(group);
        for (path, src) in group {
            if !path.ends_with(".tf") {
                continue;
            }
            if let Some(json) = hcl::to_document(src, &vars) {
                docs.push(Doc { id: path.to_string(), path: path.to_string(), json, text: src.to_string(), docker: false });
            }
        }
    }
    docs
}

/// Документы KICS для YAML- и JSON-файлов (Kubernetes, docker-compose, CloudFormation, Ansible…).
pub fn yaml_documents(files: &[(String, String)]) -> Vec<Doc> {
    let mut docs = Vec::new();
    for (path, src) in files {
        for (i, json) in yaml::documents(src).into_iter().enumerate() {
            docs.push(Doc { id: format!("{path}#{i}"), path: path.clone(), json, text: src.clone(), docker: false });
        }
    }
    docs
}

/// Документы KICS для Dockerfile.
pub fn docker_documents(files: &[(String, String)]) -> Vec<Doc> {
    files
        .iter()
        .filter_map(|(path, src)| {
            let json = docker::document(src)?;
            Some(Doc { id: path.clone(), path: path.clone(), json, text: src.clone(), docker: true })
        })
        .collect()
}
