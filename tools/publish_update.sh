#!/usr/bin/env bash
# Выкладывает вышедшую версию на strityx.com/repoguard/, откуда программа берёт обновления.
#   tools/publish_update.sh v0.6.1 [root@31.70.146.101]
# Берёт из релиза GitHub установщик и latest.json (их собирает и подписывает CI),
# проверяет, что подпись в latest.json совпадает с .sig из релиза, и копирует на сервер.
# Сначала кладёт установщик, потом latest.json: программа не увидит версию, которой ещё нет.
set -euo pipefail

TAG="${1:?укажите тег, например v0.6.1}"
HOST="${2:-root@31.70.146.101}"
REPO="${REPO:-ViktorVartanov/repoguard-dev}"
DIR=/var/www/strityx/shared/repoguard
VER="${TAG#v}"
EXE="RepoGuard_${VER}_x64-setup.exe"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
gh release download "$TAG" -R "$REPO" -D "$work" -p "$EXE" -p "$EXE.sig" -p latest.json

sig=$(cat "$work/$EXE.sig")
grep -q "\"version\": *\"$VER\"" "$work/latest.json" || { echo "latest.json не для $VER" >&2; exit 1; }
grep -qF "$sig" "$work/latest.json" || { echo "подпись в latest.json не совпадает с $EXE.sig" >&2; exit 1; }
grep -q "https://strityx.com/repoguard/$EXE" "$work/latest.json" || { echo "в latest.json другой адрес установщика" >&2; exit 1; }

ssh "$HOST" "mkdir -p $DIR"
scp "$work/$EXE" "$HOST:$DIR/$EXE.part"
ssh "$HOST" "mv $DIR/$EXE.part $DIR/$EXE"
scp "$work/latest.json" "$HOST:$DIR/latest.json.part"
ssh "$HOST" "mv $DIR/latest.json.part $DIR/latest.json && ls -la $DIR"
echo "Готово: https://strityx.com/repoguard/latest.json -> $VER"
