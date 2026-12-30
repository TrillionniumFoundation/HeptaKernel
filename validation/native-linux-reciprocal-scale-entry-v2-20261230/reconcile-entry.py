#!/usr/bin/env python3
"""Check the four scalar dry-run routes after preserving concurrent Make changes."""
from pathlib import Path
import hashlib, json, os, shlex, stat, subprocess, time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
PARENT = '5130d6240570d102f8f511fab7b8ecd8a5325a41'
COMPONENT = 'validation/native-linux-reciprocal-scale-v2-20261230'

def identity(path):
    raw = path.read_bytes()
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'mode': stat.S_IMODE(path.stat().st_mode)}

def main():
    previous = json.loads((HERE / 'entry-review.json').read_text())
    assert previous['status'] == 'PASS'
    historical = HERE / 'tested-Makefile.txt'
    expected = previous['source_files']['Makefile']
    assert all(identity(historical)[k] == expected[k] for k in ('bytes', 'sha256'))
    old_make = historical.read_bytes()
    current = (ROOT / 'Makefile').read_bytes()
    upstream = subprocess.check_output(['git', 'show', PARENT + ':Makefile'], cwd=ROOT)
    scalar_include = b'include tools/linux_scalar_native_v2.mk\n'
    assert current.count(scalar_include) == 1 and current.replace(scalar_include, b'') == upstream
    inherited_include = b'include tools/disk_init_uname_owned_runtime_v1.mk\n'
    assert current.count(inherited_include) == 1 and current.replace(inherited_include, b'') == old_make
    assert b'\nall: production-kernel\n' in current
    for name, row in previous['source_files'].items():
        if name != 'Makefile':
            assert all(identity(ROOT / name)[k] == row[k] for k in ('bytes', 'sha256')), name
    manifest = json.loads((ROOT / COMPONENT / 'manifest.json').read_text())
    sources = {n.removeprefix('bound-source/'): r for n, r in manifest['files'].items()
               if n.startswith('bound-source/')}
    assert len(sources) == 113
    for name, row in sources.items():
        assert identity(ROOT / name) == row, name
    assert sum(r['bytes'] for r in sources.values()) == 1353001
    routes = []
    for saved in previous['routes']:
        argv = saved['argv']
        assert argv[:3] == ['make', '--no-print-directory', '-n']
        assert saved['target'] in ('qualify-linux-reciprocal-scale-v2', 'replay-linux-reciprocal-scale-v2')
        assert saved['target'] in argv
        started = time.monotonic()
        result = subprocess.run(argv, cwd=ROOT, env=dict(os.environ, LC_ALL='C', LANG='C'),
                                capture_output=True, text=True, timeout=30, check=True)
        commands = [shlex.split(line) for line in result.stdout.splitlines()]
        assert result.stderr == '' and commands == saved['commands']
        routes.append({'argv': argv, 'commands': commands, 'seconds': time.monotonic() - started,
                       'returncode': result.returncode, 'stderr': result.stderr})
    assert len(routes) == 4
    for name, row in sources.items():
        assert identity(ROOT / name) == row, name
    report = {'schema': 'heptakernel.reciprocal-scale-entry-reconciliation.v1', 'status': 'PASS',
              'generation': 4, 'concurrent_main_parent': PARENT,
              'historical_tested_make': identity(historical), 'published_make': identity(ROOT / 'Makefile'),
              'historical_entry_review': identity(HERE / 'entry-review.json'),
              'historical_source_review': identity(HERE / 'source-review.json'),
              'checker': identity(Path(__file__)), 'original_saved_replay_reexecuted': False,
              'historical_reports_rewritten': False, 'concurrent_parent_preserved': True,
              'root_change_relative_to_parent': 'one scalar include', 'routes': routes,
              'all_route_commands_equal_original': True, 'qualified_source_inputs_unchanged': 113,
              'qualified_source_bytes_unchanged': 1353001, 'new_subject_compilers': 0,
              'new_target_calls': 0, 'new_decoders': 0, 'new_guests': 0,
              'root_default_runtime_objects': 102, 'full_linux_acceptance': 'HOLD'}
    (HERE / 'reconciliation.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({k: report[k] for k in ('status', 'all_route_commands_equal_original',
          'qualified_source_inputs_unchanged', 'original_saved_replay_reexecuted', 'new_target_calls')}, sort_keys=True))

if __name__ == '__main__':
    main()
