//! Сверка с KICS: каждое правило запускается на своих тестовых файлах из репозитория KICS
//! (`test/positive*`, `test/negative*`) и должно дать ровно те строки, что в
//! `positive_expected_result.json`. Запуск: `KICS_DIR=/путь/к/kics cargo test --test kics_fidelity -- --ignored --nocapture`.
//! `KICS_OUT=файл` — записать список прошедших правил.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use repoguard_core::kics::{self, Kics, Meta, Query};

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

fn query_dirs(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(root) else { return };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.join("query.rego").exists() && p.join("metadata.json").exists() {
                out.push(p);
            } else {
                query_dirs(&p, out);
            }
        }
    }
}

/// Файлы одного теста: файл `positive1.tf` или папка `positive1/` с файлами.
fn fixture_files(p: &Path) -> Vec<(String, String)> {
    if p.is_file() {
        return vec![(p.file_name().unwrap().to_string_lossy().into_owned(), read(p))];
    }
    let mut v = Vec::new();
    let mut stack = vec![p.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
            let q = e.path();
            if q.is_dir() {
                stack.push(q);
            } else {
                let rel = q.strip_prefix(p).unwrap().to_string_lossy().replace('\\', "/");
                v.push((rel, read(&q)));
            }
        }
    }
    v
}

#[test]
#[ignore]
fn kics_queries_match_their_own_tests() {
    let Ok(dir) = std::env::var("KICS_DIR") else { return };
    let root = PathBuf::from(dir);
    let platform = std::env::var("KICS_PLATFORM").unwrap_or_else(|_| "terraform".into());
    let libs: Vec<(String, String)> = std::fs::read_dir(root.join("assets/libraries")).unwrap().flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "rego"))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), read(&e.path())))
        .collect();
    let common = read(&root.join("assets/libraries/common.json"));
    let mut dirs = Vec::new();
    query_dirs(&root.join("assets/queries").join(&platform), &mut dirs);
    dirs.sort();
    let queries: Vec<Query> = dirs.iter().map(|d| Query {
        path: d.strip_prefix(root.join("assets/queries")).unwrap().to_string_lossy().replace('\\', "/"),
        meta: serde_json::from_str::<Meta>(&read(&d.join("metadata.json"))).expect("metadata"),
        rego: read(&d.join("query.rego")),
    }).collect();
    let t0 = std::time::Instant::now();
    let mut k = Kics::new(&libs, &common, queries.clone(), true).unwrap();
    eprintln!("загружено {} правил за {:?}, не разобрано {}", queries.len(), t0.elapsed(), k.broken.len());
    for (i, e) in k.broken.iter().take(10) {
        eprintln!("  не разобрано {}: {}", queries[*i].path, e.lines().next().unwrap_or(""));
    }
    let mut passed = Vec::new();
    let mut reasons: std::collections::BTreeMap<String, usize> = Default::default();
    let t1 = std::time::Instant::now();
    for (qi, d) in dirs.iter().enumerate() {
        if k.broken.iter().any(|(b, _)| *b == qi) {
            continue;
        }
        let test = d.join("test");
        let expected: Vec<serde_json::Value> = serde_json::from_str(&read(&test.join("positive_expected_result.json"))).unwrap_or_default();
        // Без fileName — единственный positive-файл теста
        let positives: Vec<String> = std::fs::read_dir(&test).into_iter().flatten().flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("positive") && !n.ends_with("expected_result.json"))
            .collect();
        let default_name = if positives.len() == 1 { positives[0].clone() } else { "positive.tf".into() };
        let want: BTreeSet<(String, usize)> = expected.iter().filter_map(|e| {
            let f = e["fileName"].as_str().map_or(default_name.clone(), |f| f.rsplit('/').next().unwrap_or(f).to_string());
            Some((f, e["line"].as_u64()? as usize))
        }).collect();
        let mut got = BTreeSet::new();
        let mut ok = true;
        for e in std::fs::read_dir(&test).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let positive = name.starts_with("positive");
            if !(positive || name.starts_with("negative")) || name.ends_with(".json") && name.contains("expected") {
                continue;
            }
            let files = fixture_files(&e.path());
            let docs = match platform.as_str() {
                "terraform" => kics::terraform_documents(&files),
                "dockerfile" => kics::docker_documents(&files),
                _ => kics::yaml_documents(&files),
            };
            for h in k.run(&docs, &[qi]) {
                let f = h.file.rsplit('/').next().unwrap_or(&h.file).to_string();
                if positive {
                    got.insert((f, h.line));
                } else {
                    ok = false;
                    *reasons.entry("находка в negative".into()).or_default() += 1;
                }
            }
        }
        // В части тестов KICS имя файла не указано: тогда сравниваются только строки
        let lines_only = expected.iter().any(|e| e["fileName"].is_null()) && positives.len() > 1;
        let (got, want) = if lines_only {
            let strip = |s: &BTreeSet<(String, usize)>| s.iter().map(|(_, l)| (String::new(), *l)).collect::<BTreeSet<_>>();
            (strip(&got), strip(&want))
        } else {
            (got, want)
        };
        if got != want {
            ok = false;
            let missing = want.difference(&got).count();
            let extra = got.difference(&want).count();
            let r = if got.is_empty() { "ничего не найдено" } else if extra > 0 && missing > 0 { "не те строки" } else if missing > 0 { "найдено не всё" } else { "лишние строки" };
            *reasons.entry(r.into()).or_default() += 1;
            if std::env::var("KICS_VERBOSE").is_ok() {
                eprintln!("✗ {} ждали {:?} получили {:?}", queries[qi].path, want, got);
            }
        }
        if ok {
            passed.push(queries[qi].path.clone());
        }
    }
    let mut errs: std::collections::BTreeMap<String, usize> = Default::default();
    for (_, e) in &k.errors {
        let first = e.lines().find(|l| l.contains("error")).unwrap_or(e.lines().next().unwrap_or("")).to_string();
        *errs.entry(first).or_default() += 1;
    }
    let mut errs: Vec<_> = errs.into_iter().collect();
    errs.sort_by_key(|e| std::cmp::Reverse(e.1));
    if let Some((_, e)) = k.errors.first() {
        eprintln!("пример ошибки:
{e}");
    }
    for (e, n) in errs.iter().take(15) {
        eprintln!("ошибка ×{n}: {e}");
    }
    eprintln!("прошли {}/{} за {:?}; причины: {:?}", passed.len(), dirs.len(), t1.elapsed(), reasons);
    if let Ok(out) = std::env::var("KICS_OUT") {
        std::fs::write(out, passed.join("\n")).unwrap();
    }
}

/// Какое правило печатает «could not schedule all statements»: каждое — в отдельном движке.
#[test]
#[ignore]
fn kics_each_query_alone() {
    let Ok(dir) = std::env::var("KICS_DIR") else { return };
    let root = PathBuf::from(dir);
    let platform = std::env::var("KICS_PLATFORM").unwrap_or_else(|_| "terraform".into());
    let libs: Vec<(String, String)> = std::fs::read_dir(root.join("assets/libraries")).unwrap().flatten()
        .filter(|e| e.path().extension().is_some_and(|x| x == "rego"))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), read(&e.path())))
        .collect();
    let common = read(&root.join("assets/libraries/common.json"));
    let mut dirs = Vec::new();
    query_dirs(&root.join("assets/queries").join(&platform), &mut dirs);
    dirs.sort();
    for d in &dirs {
        let q = Query {
            path: d.strip_prefix(root.join("assets/queries")).unwrap().to_string_lossy().replace('\\', "/"),
            meta: serde_json::from_str::<Meta>(&read(&d.join("metadata.json"))).expect("metadata"),
            rego: read(&d.join("query.rego")),
        };
        eprintln!("Q {}", q.path);
        let Ok(mut k) = Kics::new(&libs, &common, vec![q], true) else { continue };
        if let Ok(docs_dir) = std::env::var("KICS_DOCS") {
            let files: Vec<(String, String)> = fixture_files(Path::new(&docs_dir)).into_iter().filter(|(p, _)| p.ends_with(".tf")).collect();
            k.run(&kics::terraform_documents(&files), &[0]);
        }
    }
}
