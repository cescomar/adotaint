#!/usr/bin/env python3
"""Runs adotaint, poutine and pipeline-check on public repositories and summarizes coverage and disagreements.

For each repository (`owner/name [commit]` per line in --repos): a shallow, YAML-only clone
at that commit, or at the default branch head (the commit is recorded), an adotaint scan in discovery mode, then
poutine and pipeline-check on the first --max-entries discovered entry points (sorted by
path), each given explicitly as in compare.py. Writes one JSON line per repository to
--out and prints a Markdown summary: entry point statuses, the most frequent Partial
reasons, findings per tool and category, and every unit where the tools disagree (the ones
to adjudicate by hand).

Usage: python bench/realworld.py --repos repos.txt --work DIR --out results.jsonl \
         --adotaint A --poutine P --pipeline-check C [--max-entries 15]
"""
import argparse
import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from compare import ALIAS, CATEGORIES, TOOLS, categories_of, pipeline_check_scan, run  # noqa: E402


def git(*args, cwd=None):
    return subprocess.run(['git', *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def clone(repo, work, commit=None):
    """YAML files only: adotaint, poutine and pipeline-check read nothing else."""
    dest = work / repo.replace('/', '__')
    if not dest.exists():
        git('clone', '--quiet', '--depth', '1', '--filter=blob:none', '--no-checkout', f'https://github.com/{repo}.git', str(dest))
        git('sparse-checkout', 'set', '--no-cone', '*.yml', '*.yaml', cwd=dest)
        if commit:
            git('fetch', '--quiet', '--depth', '1', '--filter=blob:none', 'origin', commit, cwd=dest)
        git('checkout', '--quiet', *([commit] if commit else []), cwd=dest)
    return dest, git('rev-parse', 'HEAD', cwd=dest)


def poutine_entries(exe, repo, entries):
    """{entry: categories}: one poutine run over a copy with each entry point also named *azure-pipelines*.yml."""
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / 'repo'
        shutil.copytree(repo, copy, ignore=shutil.ignore_patterns('.git'))
        alias = {}
        for i, e in enumerate(entries):
            a = (copy / e).parent / ALIAS.replace('.yml', f'-{i}.yml')
            shutil.copyfile(copy / e, a)
            alias[a.relative_to(copy).as_posix()] = e
        report = run([exe, 'analyze_local', str(copy), '--format', 'json', '--quiet'])
        found = {e: set() for e in entries}
        for f in report.get('findings') or []:
            e = alias.get(f['meta'].get('path', '').replace('\\', '/'))
            if e:
                found[e] |= categories_of('poutine', [f['rule_id']])
        return found


# Construct at a located gap (adotaint reports with `gaps`), from the text of its line.
CONSTRUCTS = [
    ('each', re.compile(r'\$\{\{\s*each\b')),
    ('insert', re.compile(r'\$\{\{\s*insert\s*\}\}')),
    ('template path from an expression', re.compile(r'template:\s*.*(\$\{\{|\$\(|\$\[)')),
    ('list item from a parameter', re.compile(r'^\s*-\s*\$\{\{\s*parameters\.')),
    ('value from an expression', re.compile(r':\s*\$\{\{')),
    ('conditional key', re.compile(r'\$\{\{\s*(if|elseif|else)\b')),
    ('template reference', re.compile(r'template:')),
]


def construct(root, gap):
    try:
        line = (Path(root) / gap['file']).read_text(encoding='utf-8-sig').splitlines()[gap['line'] - 1]
    except (OSError, IndexError, UnicodeDecodeError):
        return 'unreadable'
    return next((name for name, rx in CONSTRUCTS if rx.search(line)), 'other')


def study(repo, work, exes, max_entries, commit=None):
    path, sha = clone(repo, work, commit)
    report = run([exes['adotaint'], 'scan', '--format', 'json', '--root', str(path)])
    statuses = {e['path']: {'status': e['status'], 'reasons': e['reasons'],
                            'gaps': [{**g, 'construct': construct(path, g)} for g in e.get('gaps') or []]}
                for e in report['entryPoints']}
    adotaint = {e: set() for e in statuses}
    for f in report['findings']:
        for e in f['entryPoints'] or []:
            adotaint.setdefault(e, set()).update(categories_of('adotaint', [f['ruleId']]))
    chosen = sorted(e for e, s in statuses.items() if s['status'] != 'NotEvaluated')[:max_entries]
    poutine = poutine_entries(exes['poutine'], path, chosen) if chosen else {}
    units = []
    for e in chosen:
        try:
            pc = pipeline_check_scan(exes['pipeline-check'], path, e)
        except (RuntimeError, json.JSONDecodeError) as err:
            pc = None
            print(f'pipeline-check failed on {repo}:{e}: {err}', file=sys.stderr)
        units.append({'entry': e, **statuses[e], 'adotaint': sorted(adotaint[e]), 'poutine': sorted(poutine[e]),
                      'pipeline-check': None if pc is None else sorted(pc)})
    return {'repo': repo, 'commit': sha, 'entries': statuses, 'rules': report.get('rules'), 'units': units}


def summary(results):
    entries = [s for r in results for s in r['entries'].values()]
    status = Counter(s['status'] for s in entries)
    reasons = Counter(x for s in entries if s['status'] == 'Partial' for x in set(s['reasons']))
    # Each located gap once (a template shared by several entry points is one place to fix), and the entry points it affects.
    places, affected = {}, Counter()
    for r in results:
        for s in r['entries'].values():
            for g in s.get('gaps', []):
                places[(r['repo'], g['file'], g['line'], g['column'], g['reason'])] = g['construct']
            for rc in {(g['reason'], g['construct']) for g in s.get('gaps', [])}:
                affected[rc] += 1
    distinct = Counter((k[4], c) for k, c in places.items())
    units = [(r, u) for r in results for u in r['units']]
    out = [f'Repositories with at least one pipeline: {sum(1 for r in results if r["entries"])} of {len(results)}; '
           f'entry points: {len(entries)}; compared (at most the first per repository): {len(units)}.', '',
           '| Entry point status | Count |', '|---|---|', *[f'| {k} | {v} |' for k, v in status.most_common()], '',
           '| Partial reason | Entry points |', '|---|---|', *[f'| {k} | {v} |' for k, v in reasons.most_common()], '',
           '| Gap reason | Construct | Distinct places | Entry points affected |', '|---|---|---|---|',
           *[f'| {rc[0]} | {rc[1]} | {distinct[rc]} | {n} |' for rc, n in affected.most_common()], '',
           '| Category | ' + ' | '.join(TOOLS) + ' | Disagreements |', '|---|' + '---|' * (len(TOOLS) + 1)]
    disagreements = []
    for cat in CATEGORIES:
        counts = []
        for t in TOOLS:
            counts.append('no rule' if not CATEGORIES[cat][t] else str(sum(1 for _, u in units if u[t] is not None and cat in u[t])))
        n = 0
        for r, u in units:
            says = {t: cat in u[t] for t in TOOLS if CATEGORIES[cat][t] and u[t] is not None}
            if len(set(says.values())) > 1:
                n += 1
                disagreements.append(f'| {r["repo"]}@{r["commit"][:7]} | {u["entry"]} | {u["status"]} | {cat} | '
                                     f'{", ".join(t for t, v in says.items() if v)} | {", ".join(t for t, v in says.items() if not v)} |')
        out.append(f'| {cat} | ' + ' | '.join(counts) + f' | {n} |')
    out += ['', '| Repository | Entry point | adotaint status | Category | Reported by | Not by |', '|---|---|---|---|---|---|', *disagreements]
    return '\n'.join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument('--repos', required=True)
    ap.add_argument('--work', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--adotaint', required=True)
    ap.add_argument('--poutine', required=True)
    ap.add_argument('--pipeline-check', required=True, dest='pipeline_check')
    ap.add_argument('--max-entries', type=int, default=15)
    a = ap.parse_args()
    exes = {'adotaint': a.adotaint, 'poutine': a.poutine, 'pipeline-check': a.pipeline_check}
    work = Path(a.work)
    work.mkdir(parents=True, exist_ok=True)
    done = {}
    out = Path(a.out)
    if out.exists():   # resumable: repositories already studied are kept
        for line in out.read_text(encoding='utf-8').splitlines():
            r = json.loads(line)
            done[r['repo']] = r
    with out.open('a', encoding='utf-8') as f:
        for line in [x.split() for x in Path(a.repos).read_text(encoding='utf-8').splitlines() if x.strip()]:
            repo, commit = line[0], (line[1] if len(line) > 1 else None)
            if repo in done:
                continue
            try:
                done[repo] = study(repo, work, exes, a.max_entries, commit)
            except (subprocess.CalledProcessError, RuntimeError, json.JSONDecodeError) as err:
                print(f'skipped {repo}: {err}', file=sys.stderr)
                continue
            f.write(json.dumps(done[repo]) + '\n')
            f.flush()
            print(f'{repo}: {len(done[repo]["entries"])} entry points', file=sys.stderr)
    print(summary(list(done.values())))


if __name__ == '__main__':
    sys.exit(main())
