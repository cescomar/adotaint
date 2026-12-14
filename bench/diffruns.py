#!/usr/bin/env python3
"""Diffs the reports of two adotaint builds over the real-world study and the golden cases.

Scans every repository of --repos (checkout under --work, cloned YAML-only as realworld.py does
when missing) in discovery mode and every golden case of --golden with its args, once with each
build, then prints: findings lost (by fingerprint: regression candidates), findings gained,
entry points whose status got worse or that disappeared, entry points that appeared, and status
and Partial-reason counts. Only paths, positions, rule ids, keys, structural paths and reason
codes are printed, never file content. Exit code 1 when a finding was lost or an entry point got
worse or disappeared.

Usage: python bench/diffruns.py --old A --new B --work DIR [--repos bench/realworld-repos.txt] \
         [--golden testdata/cases]
"""
import argparse
import json
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import run  # noqa: E402
from realworld import clone  # noqa: E402

RANK = {'Evaluated': 0, 'Partial': 1, 'NotEvaluated': 2}


def corpora(repos, work, golden):
    """[(name, scan arguments)]: real-world repositories, then golden cases."""
    out = []
    for line in [x.split() for x in Path(repos).read_text(encoding='utf-8').splitlines() if x.strip()]:
        dest = work / line[0].replace('/', '__')
        if not dest.exists():
            dest, _ = clone(line[0], work, line[1] if len(line) > 1 else None)
        out.append((line[0], ['--root', str(dest)]))
    for exp in sorted(Path(golden).glob('*/*/expected.json')):
        case = exp.parent
        args = json.loads(exp.read_text(encoding='utf-8')).get('args') or {}
        cmd = ['--root', str(case / 'repo')]
        for alias, d in sorted((args.get('repositories') or {}).items()):
            cmd += ['--repository', f'{alias}={case / d}']
        out.append(('golden:' + case.relative_to(golden).as_posix(), cmd + list(args.get('entryPoints') or [])))
    return out


def scan(exe, name, args):
    """(entry points {(corpus, path): (status, reasons)}, findings {(corpus, fingerprint): finding})."""
    r = run([exe, 'scan', '--format', 'json', *args])
    entries = {(name, e['path']): (e['status'], tuple(sorted(e['reasons']))) for e in r['entryPoints']}
    findings = {(name, f['fingerprint']): f for f in r['findings']}
    return entries, findings


def scan_all(exe, todo):
    entries, findings = {}, {}
    with ThreadPoolExecutor() as pool:
        for e, f in pool.map(lambda t: scan(exe, *t), todo):
            entries.update(e)
            findings.update(f)
    return entries, findings


def show(key, f):
    loc = f['location']
    return f'{key[0]}: {loc["file"]}:{loc["line"]}:{loc["column"]} {f["ruleId"]} key={f["key"]} path={f["structuralPath"]}'


def counts(entries):
    status = Counter(s for s, _ in entries.values())
    reasons = Counter(x for s, rs in entries.values() if s == 'Partial' for x in set(rs))
    return status, reasons


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--old', required=True)
    ap.add_argument('--new', required=True)
    ap.add_argument('--work', required=True)
    ap.add_argument('--repos', default=str(Path(__file__).resolve().parent / 'realworld-repos.txt'))
    ap.add_argument('--golden', default=str(Path(__file__).resolve().parent.parent / 'testdata' / 'cases'))
    a = ap.parse_args()
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    todo = corpora(a.repos, work, a.golden)
    old_e, old_f = scan_all(a.old, todo)
    new_e, new_f = scan_all(a.new, todo)

    lost = sorted(show(k, old_f[k]) for k in old_f.keys() - new_f.keys())
    gained = sorted(show(k, new_f[k]) for k in new_f.keys() - old_f.keys())
    worse = sorted(f'{c}: {p} {old_e[(c, p)][0]} -> {new_e[(c, p)][0]} {",".join(new_e[(c, p)][1])}'
                   for c, p in old_e.keys() & new_e.keys() if RANK[new_e[(c, p)][0]] > RANK[old_e[(c, p)][0]])
    gone = sorted(f'{c}: {p} ({old_e[(c, p)][0]})' for c, p in old_e.keys() - new_e.keys())
    appeared = sorted(f'{c}: {p} ({new_e[(c, p)][0]})' for c, p in new_e.keys() - old_e.keys())
    better = sum(1 for k in old_e.keys() & new_e.keys() if RANK[new_e[k][0]] < RANK[old_e[k][0]])

    print(f'Corpora: {len(todo)}; entry points old {len(old_e)}, new {len(new_e)}; findings old {len(old_f)}, new {len(new_f)}.')
    for title, lines in [('Findings lost (regression candidates)', lost), ('Findings gained', gained),
                         ('Entry points worse', worse), ('Entry points disappeared', gone),
                         ('Entry points appeared', appeared)]:
        print(f'\n## {title}: {len(lines)}')
        if lines:
            print('\n'.join(lines))
    print(f'\nEntry points better: {better}')
    (os_, or_), (ns, nr) = counts(old_e), counts(new_e)
    for title, o, n in [('Status', os_, ns), ('Partial reason', or_, nr)]:
        print(f'\n| {title} | old | new |\n|---|---|---|')
        for k in sorted(o.keys() | n.keys()):
            print(f'| {k} | {o[k]} | {n[k]} |')
    return 1 if lost or worse or gone else 0


if __name__ == '__main__':
    sys.exit(main())
