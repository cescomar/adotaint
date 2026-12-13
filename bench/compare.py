#!/usr/bin/env python3
"""Compares adotaint, poutine and pipeline-check on three Azure Pipelines corpora.

Corpora, each with the ground truth of its own authors:
  adotaint        testdata/cases (expected.json of every case)
  pipeline-check  tests/fixtures/per_check/azure/ADO-{002,016,032}.{safe,unsafe}.yml
  poutine         scanner/testdata/*azure-pipelines*.yml (expectations of scanner/inventory_test.go)

Unit of comparison: one entry point x one category. Every tool is given each entry point
explicitly (pipeline-check takes a path; poutine only reads files named *azure-pipelines*.yml,
so the entry point is copied next to itself under such a name). A unit is positive for a tool
when it reports a rule of that category while scanning that entry point, whatever file it
names. adotaint findings count for an entry point when it is in their entryPoints.
Entry points that Azure DevOps itself rejects (expected NotEvaluated) are not scored.

Usage: python bench/compare.py --adotaint A --poutine P --pipeline-check C \
         --poutine-src DIR --pipeline-check-src DIR [--out results.md]
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

TOOLS = ('adotaint', 'poutine', 'pipeline-check')
# Category -> rule ids per tool. An empty set: the tool has no rule for it (not scored as a miss).
CATEGORIES = {
    'injection':          {'adotaint': {'YML001'}, 'poutine': {'injection'}, 'pipeline-check': {'ADO-002'}},
    'persistCredentials': {'adotaint': {'YML002'}, 'poutine': set(), 'pipeline-check': {'ADO-032'}},
    'pipeToShell':        {'adotaint': {'YML008'}, 'poutine': {'unverified_script_exec'}, 'pipeline-check': {'ADO-016'}},
    'tokenInScript':      {'adotaint': {'YML009'}, 'poutine': set(), 'pipeline-check': set()},
}
ALIAS = 'azure-pipelines-bench.yml'


def categories_of(tool, rule_ids):
    return {c for c, m in CATEGORIES.items() if m[tool] & set(rule_ids)}


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8')
    if p.returncode not in (0, 1, 2) or not p.stdout.strip():
        raise RuntimeError(f'{cmd[0]} failed ({p.returncode}): {p.stderr.strip()[:500]}')
    return json.loads(p.stdout)


def adotaint_scan(exe, repo, entries, repositories):
    """{entry: categories} for one adotaint run over all entry points of a case."""
    cmd = [exe, 'scan', '--format', 'json', '--root', str(repo)]
    for alias, path in (repositories or {}).items():
        cmd += ['--repository', f'{alias}={path}']
    report = run(cmd + list(entries))
    found = defaultdict(set)
    for f in report['findings']:
        for e in f['entryPoints'] or []:
            found[e] |= categories_of('adotaint', [f['ruleId']])
    return found


def poutine_scan(exe, repo, entry):
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / 'repo'
        shutil.copytree(repo, copy)
        alias = (copy / entry).parent / ALIAS
        shutil.copyfile(copy / entry, alias)
        report = run([exe, 'analyze_local', str(copy), '--format', 'json', '--quiet'])
        want = alias.relative_to(copy).as_posix()
        return categories_of('poutine', [f['rule_id'] for f in report.get('findings') or [] if f['meta'].get('path', '').replace('\\', '/') == want])


def pipeline_check_scan(exe, repo, entry):
    report = run([exe, '--pipeline', 'azure', '--azure-path', str(Path(repo) / entry), '--output', 'json'])
    return categories_of('pipeline-check', [f['check_id'] for f in report['findings'] if not f['passed']])


# Inputs Azure DevOps itself rejects (testdata/cases/README.md): no pipeline runs, nothing to score.
REJECTED = {'_engine/18-anchors-rejected', '_engine/21-mixed-explicit-entries', '_engine/22-explicit-multi-document', '_engine/25-duplicate-keys'}


def adotaint_units(root):
    """(case, repo, explicit entries, repositories, truth{entry: {category: True | False | None}}).
    A negative is only scored where adotaint's coverage is complete (entry point and rule Evaluated);
    elsewhere it is None: adotaint does not claim the entry point is safe."""
    for exp in sorted(root.glob('*/*/expected.json')):
        case = exp.parent
        name = case.relative_to(root).as_posix()
        if name in REJECTED:
            continue
        want = json.loads(exp.read_text(encoding='utf-8'))
        args = want.get('args') or {}
        truth = {}
        for e in want['entryPoints']:
            if e['status'] == 'NotEvaluated':
                continue
            truth[e['path']] = {c: (False if e['status'] == 'Evaluated' and
                                    all(want['rules'][r]['status'] == 'Evaluated' for r in CATEGORIES[c]['adotaint']) else None)
                                for c in CATEGORIES}
        for f in want['findings']:
            for e in f['entryPoints']:
                if e in truth:
                    for c in categories_of('adotaint', [f['ruleId']]):
                        truth[e][c] = True
        repos = {a: str(case / d) for a, d in (args.get('repositories') or {}).items()}
        yield name, case / 'repo', args.get('entryPoints'), repos, truth


def single_file_units(files):
    """Each fixture alone in a temporary repository, as azure-pipelines.yml."""
    for name, path, truth in files:
        tmp = Path(tempfile.mkdtemp())
        shutil.copyfile(path, tmp / 'azure-pipelines.yml')
        yield name, tmp, ['azure-pipelines.yml'], {}, {'azure-pipelines.yml': truth}


def pipeline_check_corpus(src):
    base = Path(src) / 'tests/fixtures/per_check/azure'
    for check, cat in (('ADO-002', 'injection'), ('ADO-016', 'pipeToShell'), ('ADO-032', 'persistCredentials')):
        for kind in ('unsafe', 'safe'):
            yield f'{check}.{kind}', base / f'{check}.{kind}.yml', {cat: kind == 'unsafe'}


def poutine_corpus(src):
    base = Path(src) / 'scanner/testdata'
    # scanner/inventory_test.go: the Azure Pipelines findings of these categories.
    positive = {('.azure-pipelines.yml', 'injection'), ('azure-pipelines-1.yml', 'pipeToShell')}
    for f in sorted(base.glob('*azure-pipelines*.yml')):
        yield f.name, f, {c: (f.name, c) in positive for c in ('injection', 'pipeToShell')}


def score(units, exes):
    rows = []   # (case, entry, category, truth True | False | None, {tool: got, or None without a rule})
    for case, repo, explicit, repos, truth in units:
        got = adotaint_scan(exes['adotaint'], repo, explicit or [], repos)
        for entry, expected in truth.items():
            per_tool = {'adotaint': got.get(entry, set()),
                        'poutine': poutine_scan(exes['poutine'], repo, entry),
                        'pipeline-check': pipeline_check_scan(exes['pipeline-check'], repo, entry)}
            for cat, want in sorted(expected.items()):
                rows.append((case, entry, cat, want,
                             {t: (cat in per_tool[t]) if CATEGORIES[cat][t] else None for t in TOOLS}))
    return rows


def table(rows):
    out = ['| Category | Positive | Negative | Unscored | ' + ' | '.join(f'{t} TP | {t} FP' for t in TOOLS) + ' |',
           '|---|---|---|---|' + '---|---|' * len(TOOLS)]
    for cat in CATEGORIES:
        r = [x for x in rows if x[2] == cat]
        if not r:
            continue
        pos = sum(1 for x in r if x[3] is True)
        neg = sum(1 for x in r if x[3] is False)
        cells = []
        for t in TOOLS:
            if r[0][4][t] is None:
                cells += ['no rule', '']
                continue
            tp = sum(1 for x in r if x[3] is True and x[4][t])
            fp = sum(1 for x in r if x[3] is False and x[4][t])
            cells += [f'{tp}/{pos}', f'{fp}/{neg}']
        out.append(f'| {cat} | {pos} | {neg} | {len(r) - pos - neg} | ' + ' | '.join(cells) + ' |')
    return out


def misses(rows):
    out = []
    for case, entry, cat, truth, got in rows:
        wrong = [t for t in TOOLS if truth is not None and got[t] is not None and got[t] != truth]
        if wrong:
            out.append(f'| {case} | {entry} | {cat} | {"positive" if truth else "negative"} | {", ".join(wrong)} |')
    return ['| Case | Entry point | Category | Truth | Wrong |', '|---|---|---|---|---|'] + out if out else ['None.']


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--adotaint', required=True)
    ap.add_argument('--poutine', required=True)
    ap.add_argument('--pipeline-check', required=True, dest='pipeline_check')
    ap.add_argument('--poutine-src', required=True)
    ap.add_argument('--pipeline-check-src', required=True)
    ap.add_argument('--out')
    a = ap.parse_args()
    exes = {'adotaint': a.adotaint, 'poutine': a.poutine, 'pipeline-check': a.pipeline_check}
    corpora = [
        ('adotaint golden cases', adotaint_units(Path(__file__).resolve().parent.parent / 'testdata/cases')),
        ('pipeline-check fixtures', single_file_units(pipeline_check_corpus(a.pipeline_check_src))),
        ('poutine fixtures', single_file_units(poutine_corpus(a.poutine_src))),
    ]
    lines = []
    for title, units in corpora:
        rows = score(units, exes)
        lines += [f'## {title}', '', *table(rows), '', 'Units a tool got wrong:', '', *misses(rows), '']
    text = '\n'.join(lines)
    if a.out:
        Path(a.out).write_text(text, encoding='utf-8')
    print(text)


if __name__ == '__main__':
    sys.exit(main())
