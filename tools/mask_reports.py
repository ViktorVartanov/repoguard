"""Маскирует значения секретов в отчётах сканеров перед сохранением артефакта.

python3 tools/mask_reports.py <папка>  — переписывает *.json и *.jsonl на месте.
Оставляет первые 4 символа значения; файл, строка и имя правила сохраняются.
"""
import json
import pathlib
import sys

SECRET_KEYS = {"Secret", "Match", "Line", "Raw", "RawV2", "Redacted", "secret", "match", "line_content", "ExtraData", "StructuredData"}


def mask(v):
    if isinstance(v, str):
        return v[:4] + "…" if len(v) > 4 else "…"
    return None


def walk(o):
    if isinstance(o, dict):
        return {k: (mask(v) if k in SECRET_KEYS else walk(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [walk(x) for x in o]
    return o


for p in pathlib.Path(sys.argv[1]).iterdir():
    text = p.read_text(encoding="utf-8", errors="replace")
    if p.suffix == ".jsonl":
        lines = []
        for line in text.splitlines():
            try:
                lines.append(json.dumps(walk(json.loads(line)), ensure_ascii=False))
            except ValueError:
                pass
        p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif p.suffix == ".json":
        try:
            p.write_text(json.dumps(walk(json.loads(text)), ensure_ascii=False), encoding="utf-8")
        except ValueError:
            p.write_text("[]", encoding="utf-8")
