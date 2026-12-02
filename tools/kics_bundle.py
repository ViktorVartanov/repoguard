"""Собрать rules/kics/bundle.json из checkout KICS.

Использование:
    python tools/kics_bundle.py <папка KICS> <список прошедших правил.txt> [ещё списки...]

Списки пишет `KICS_OUT=файл cargo test --test kics_fidelity -- --ignored` (по одному на платформу).
"""
import json, os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'rules', 'kics')
KEEP = ['id', 'queryName', 'severity', 'category', 'descriptionText', 'descriptionUrl', 'platform', 'cwe']
# regorus печатает «could not schedule all statements» и может посчитать это правило неверно
BROKEN = {'terraform/aws/sqs_policy_with_public_access'}


def long_path(p):
    p = os.path.abspath(p)
    return '\\\\?\\' + p if os.name == 'nt' else p


def read(p):
    with open(long_path(p), encoding='utf-8-sig') as f:
        return f.read()


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    kics = sys.argv[1]
    passed = set()
    for lst in sys.argv[2:]:
        passed |= {l.strip() for l in open(lst, encoding='utf-8') if l.strip()}

    queries, imports = [], set()
    for q in sorted(passed - BROKEN):
        d = os.path.join(kics, 'assets', 'queries', *q.split('/'))
        meta = json.loads(read(os.path.join(d, 'metadata.json')))
        # KICS по умолчанию не запускает экспериментальные правила
        if meta.get('experimental') in (True, 'true'):
            continue
        rego = read(os.path.join(d, 'query.rego'))
        imports |= set(re.findall(r'import data\.generic\.(\w+)', rego))
        queries.append({'path': q, 'meta': {k: meta.get(k, '') for k in KEEP}, 'rego': rego})

    libdir = os.path.join(kics, 'assets', 'libraries')
    libs, todo, done = [], set(imports) | {'common'}, set()
    while todo:
        n = todo.pop()
        if n in done:
            continue
        done.add(n)
        t = read(os.path.join(libdir, n + '.rego'))
        libs.append([n + '.rego', t])
        # Библиотеки импортируют друг друга
        todo |= set(re.findall(r'import data\.generic\.(\w+)', t)) - done
    libs.sort()

    commit = subprocess.check_output(['git', '-C', kics, 'rev-parse', 'HEAD'], text=True).strip()
    bundle = {'source': 'https://github.com/Checkmarx/kics', 'commit': commit, 'libraries': libs,
              'common': read(os.path.join(libdir, 'common.json')), 'queries': queries}
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, 'bundle.json'), 'w', encoding='utf-8', newline='\n') as f:
        json.dump(bundle, f, ensure_ascii=False, separators=(',', ':'))
    with open(os.path.join(OUT, 'LICENSE'), 'w', encoding='utf-8', newline='\n') as f:
        f.write(read(os.path.join(kics, 'LICENSE')))
    print(f'{len(queries)} rules, libraries {[l[0] for l in libs]}, commit {commit}')


if __name__ == '__main__':
    main()
