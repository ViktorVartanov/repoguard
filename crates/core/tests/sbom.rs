//! SBOM (CycloneDX) и лицензии зависимостей: всё офлайн, из lock-файлов.

use repoguard_core::files::Manifest;
use repoguard_core::model::DependencyScope;
use repoguard_core::sbom::{components, license_notes};

fn m(path: &str, content: &str) -> Manifest {
    Manifest { path: path.into(), content: content.into() }
}

const NPM_LOCK: &str = r#"{
  "name": "shop", "lockfileVersion": 3,
  "packages": {
    "": { "name": "shop", "dependencies": { "express": "^4.18.0", "ghostscript-wrap": "1.0.0" }, "devDependencies": { "jest": "^29.0.0" } },
    "node_modules/express": { "version": "4.18.2", "license": "MIT" },
    "node_modules/ghostscript-wrap": { "version": "1.0.0", "license": "AGPL-3.0-only" },
    "node_modules/jest": { "version": "29.7.0", "license": "MIT", "dev": true },
    "node_modules/readline-gpl": { "version": "2.0.0", "license": "GPL-3.0", "dev": true }
  }
}"#;

#[test]
fn npm_components_with_licenses() {
    let list = components(&[m("package-lock.json", NPM_LOCK)]);
    let express = list.iter().find(|c| c.name == "express").expect("express");
    assert_eq!(express.version, "4.18.2");
    assert_eq!(express.license.as_deref(), Some("MIT"));
    assert_eq!(express.purl, "pkg:npm/express@4.18.2");
    assert_eq!(express.files, ["package-lock.json"]);
    let jest = list.iter().find(|c| c.name == "jest").expect("jest");
    assert_eq!(jest.scope, DependencyScope::Dev);

    // AGPL в рабочих зависимостях — замечание; GPL только в dev — нет
    let notes = license_notes(&list);
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].ru.contains("ghostscript-wrap@1.0.0"), "{}", notes[0].ru);
    assert!(notes[0].ru.contains("AGPL"));
}

#[test]
fn composer_licenses_and_permissive_projects() {
    let lock = r#"{ "packages": [ { "name": "monolog/monolog", "version": "3.5.0", "license": ["MIT"] } ], "packages-dev": [] }"#;
    let list = components(&[m("composer.lock", lock)]);
    let mono = list.iter().find(|c| c.name == "monolog/monolog").expect("monolog");
    assert_eq!(mono.license.as_deref(), Some("MIT"));
    assert_eq!(mono.purl, "pkg:composer/monolog/monolog@3.5.0");
    assert!(license_notes(&list).is_empty());
}

#[test]
fn fixtures_are_not_components() {
    let list = components(&[m("tests/fixtures/app/package-lock.json", NPM_LOCK)]);
    assert!(list.is_empty(), "{list:?}");
}

#[test]
fn cyclonedx_document() {
    let dir = std::env::temp_dir().join(format!("rg-sbom-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("package-lock.json"), NPM_LOCK).unwrap();
    let report = {
        use repoguard_core::{run_scan, Detector, RuleSet, ScanOptions, ScanRequest, Silent, Target};
        let detector = Detector::new(RuleSet::builtin().unwrap());
        let ignored = std::collections::HashSet::new();
        let options = ScanOptions { dependencies: false, ..Default::default() };
        let req = ScanRequest { target: Target::Folder(dir.clone()), options, token: None, ignored: &ignored, osv_base_url: "" };
        run_scan(&req, &detector, &Silent).unwrap()
    };
    // Список пакетов собирается и без проверки зависимостей (--no-deps): сеть для него не нужна
    assert_eq!(report.components, components(&[m("package-lock.json", NPM_LOCK)]));
    assert!(report.warnings.iter().any(|w| w.kind == "licenses"), "{:?}", report.warnings);
    let bom: serde_json::Value = serde_json::from_str(&repoguard_core::sbom::cyclonedx(&report)).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["specVersion"], "1.5");
    assert!(bom["serialNumber"].as_str().unwrap().starts_with("urn:uuid:"));
    assert!(bom["metadata"]["timestamp"].as_str().unwrap().ends_with(":00Z"));
    let comps = bom["components"].as_array().unwrap();
    let express = comps.iter().find(|c| c["name"] == "express").unwrap();
    assert_eq!(express["licenses"][0]["license"]["id"], "MIT");
    assert_eq!(express["scope"], "required");
    let jest = comps.iter().find(|c| c["name"] == "jest").unwrap();
    assert_eq!(jest["scope"], "optional");
    let _ = std::fs::remove_dir_all(&dir);
}
