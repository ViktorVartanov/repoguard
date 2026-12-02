# Правила KICS

`bundle.json` — правила [Checkmarx KICS](https://github.com/Checkmarx/kics) (коммит `39fc33be3b0873539b5ffedb45c12e74da96b7f4`),
© Checkmarx, лицензия Apache-2.0 (см. `LICENSE` в этой папке).

Что взято: 1246 правил для Terraform, Kubernetes, docker-compose, CloudFormation, Ansible и Dockerfile,
библиотеки `assets/libraries/*.rego` и `common.json`. Взяты только правила, которые на собственных
тестах KICS (`test/positive*`, `test/negative*`) дают ровно ожидаемые строки в RepoGuard
(`crates/core/tests/kics_fidelity.rs`); экспериментальные правила KICS не включены.

Изменения: тексты правил не менялись. Из `metadata.json` оставлены поля id, queryName, severity,
category, descriptionText, descriptionUrl, platform, cwe. При загрузке `package Cx` каждого правила
переименовывается в `package q<номер>`, чтобы все правила жили в одном движке
([regorus](https://github.com/microsoft/regorus), MIT). Разбор файлов (HCL, YAML, Dockerfile) и поиск
строки находки переписаны на Rust по образцу KICS (`crates/core/src/kics/`).

Обновить набор: прогнать `kics_fidelity` по платформам с `KICS_OUT`, затем `python tools/kics_bundle.py <kics> <списки…>`.
