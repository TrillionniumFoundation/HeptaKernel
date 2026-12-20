#!/usr/bin/env python3
"""Recheck prior exact096 evidence on ai395, without new guest execution."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import time

PRIOR = Path('/home/qq/heptakernel-runtime102-09600140-8a1b-r3')
OUTPUT = Path('/home/qq/heptakernel-published08-b6936f99-20261220-r1')
SOURCE = PRIOR / 'source'
EXPECTED_HEAD = '09600140ff289e883da97cf964d3a2100e647ede'
EXPECTED_SOURCES = '19644636bc3d4c412608f4c57b7399638f9a6ab035f3ff8e11e2a3c76f4be260'
EXPECTED_COMPILERS = {
    'core-compiler': '87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54',
    'kernel-compiler-dir': 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78',
    'views-compiler-dir': '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4',
    'subviews-compiler-dir': 'dd609e758f62423ca3484b534f10776fd358c9c5c24ef25a1b05ea145717fd4e',
    'disjoint-compiler-dir': 'f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07',
    'capture-compiler-dir': '117f55eb36f0dacf39b236a518f2e462821ef6f579d5a28bdc30888c50b71c07',
    'user-frame-compiler-dir': '63a2d4abc62c49df324025112c9ba1977eea6ff79c0ba2d4d39aba850d286b83',
    'irq-compiler-dir': 'd088b932587f56688175e44ef68108b4f81e6ea5b33cc99814154d75c37931ce',
    'vm-views-compiler-dir': 'e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b',
    'user-views-compiler-dir': '8451ca285c6eba5f79db672b3ed110d23ccec55d3ebf9807545d555f08397d5a',
    'anoncall-compiler-dir': '73196576952764fbe49bc92a97fd451590a05608049008692fbf4260d739d594',
    'bootcall-compiler-dir': '312746413d6c4163d95e6b2c52ee5331105f630fd1aa60d5b7726f4245ca190d',
    'compact-compiler-dir': 'cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f',
    'timercall-compiler-dir': '04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759',
}
PINNED_COMMANDS = {
    'native102-build.command.json': '547fe5cbdaea3f268830e850bedf6847167e5ab6e9230edc7b8a52e4d74b4f52',
    'producers-before.command.json': 'e32c1f92dc7682bb18a9cdf049bb7ac09ed1589e735e2669dbbb62c2a2d8218d',
    'normal102-independent-reread.command.json': '477c6e988dda0f6e2b811a5a796587aa7f1d5d8d84fbd19bce8db8238a02a335',
    'normal102-guests.command.json': '343563681a6e058146742d7c46b8057c03c24526313a5cad5df00b8417fa0d86',
}
assert OUTPUT.is_dir()
RUN = OUTPUT / 'prior096-verification-r2'
RUN.mkdir()
report = dict(schema='local-ai395-prior096-saved-recheck.v1', status='RUNNING',
              source_commit=EXPECTED_HEAD, stages=[], new_guest_executions=0,
              new_compilations=0, full_linux_acceptance='HOLD')
environment = {**os.environ, 'LC_ALL': 'C', 'GIT_OPTIONAL_LOCKS': '0'}


def digest(path):
    path = Path(path)
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1048576), b''):
            h.update(chunk)
    return dict(path=str(path), bytes=path.stat().st_size, sha256=h.hexdigest())


def save():
    (RUN / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


def run(name, command, timeout):
    (RUN / (name + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
    report['active_stage'] = name
    save()
    started = time.monotonic()
    print(json.dumps(dict(event='started', stage=name)), flush=True)
    with (RUN / (name + '.stdout')).open('xb') as out, (RUN / (name + '.stderr')).open('xb') as err:
        process = subprocess.run(command, cwd=SOURCE, env=environment, stdout=out, stderr=err, timeout=timeout)
    row = dict(name=name, command=command, exit_code=process.returncode,
               elapsed_seconds=time.monotonic() - started,
               stdout=digest(RUN / (name + '.stdout')), stderr=digest(RUN / (name + '.stderr')))
    report['stages'].append(row)
    save()
    print(json.dumps(dict(event='finished', **{k: row[k] for k in ('name', 'exit_code', 'elapsed_seconds')})), flush=True)
    assert process.returncode == 0, row


save()
try:
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'rev-parse', 'HEAD'], text=True, env=environment).strip() == EXPECTED_HEAD
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'status', '--porcelain'], env=environment) == b''
    commands = {}
    for name, expected in PINNED_COMMANDS.items():
        path = PRIOR / 'run' / name
        assert digest(path)['sha256'] == expected, name
        commands[name] = json.loads(path.read_bytes())
        (RUN / ('original-' + name)).write_bytes(path.read_bytes())
    args = commands['native102-build.command.json'][5:]
    assert len(args) % 2 == 0
    paths = {args[i][2:]: args[i + 1] for i in range(0, len(args), 2) if args[i] != '--output'}
    assert set(paths) == set(EXPECTED_COMPILERS)
    compiler_rows = {}
    for name, path in paths.items():
        executable = Path(path) if name == 'core-compiler' else Path(path) / 'compiler-rebuilt-2'
        row = digest(executable)
        assert row['sha256'] == EXPECTED_COMPILERS[name], name
        compiler_rows[name] = row
    report['producer_paths'] = paths
    report['producer_executables'] = compiler_rows
    guest = json.loads((PRIOR / 'normal102/report.json').read_bytes())
    assert guest['status'] == 'PASS' and guest['boots'] == 14
    normalized = {name: {key: row[key] for key in ('bytes', 'sha256')}
                  for name, row in guest['source_inputs'].items()}
    assert len(normalized) == 622
    assert hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(',', ':')).encode()).hexdigest() == EXPECTED_SOURCES
    for name, row in normalized.items():
        actual = digest(SOURCE / name)
        assert {key: actual[key] for key in ('bytes', 'sha256')} == row, name
    report['source_inputs_match_independent_local_622_file_audit'] = True
    report['source_input_manifest_sha256'] = EXPECTED_SOURCES
    guest_command = commands['normal102-guests.command.json']
    qemu = guest_command[guest_command.index('--qemu') + 1]
    qemu_binary = guest_command[guest_command.index('--qemu-binary') + 1]
    assert digest(qemu_binary)['sha256'] == 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
    assert digest(qemu) == guest['tools']['qemu']
    report['execution_environment'] = {name: environment[name] for name in ('PATH', 'LD_LIBRARY_PATH', 'LC_ALL')}
    report['qemu'] = digest(qemu)
    report['qemu_binary'] = digest(qemu_binary)
    report['original_guest_report'] = digest(PRIOR / 'normal102/report.json')
    save()
    run('qemu-version', [qemu, '--version'], 60)
    assert '10.0.13' in (RUN / 'qemu-version.stdout').read_text()
    run('released-producers-original-validation', commands['producers-before.command.json'], 1200)
    producer_validation = json.loads((RUN / 'released-producers-original-validation.stdout').read_bytes())
    assert producer_validation['status'] == 'PASS' and len(producer_validation['profiles']) == 14
    readback = commands['normal102-independent-reread.command.json'][:]
    assert readback[-1] == str(PRIOR / 'reread102')
    readback[-1] = str(OUTPUT / 'prior096-independent-reread-r2')
    run('complete-original-saved-readback', readback, 7200)
    replay_path = OUTPUT / 'prior096-independent-reread-r2/report.json'
    replay = json.loads(replay_path.read_bytes())
    assert replay['status'] == 'PASS'
    assert replay['original_case_reports'] == 14 and replay['original_machine_snapshots'] == 18
    assert replay['metadata_controls_retained'] == 104
    assert replay['new_native_entries'] == replay['new_guest_executions'] == replay['new_compilations'] == 0
    for name, row in compiler_rows.items():
        assert digest(row['path']) == row, name
    assert digest(qemu) == report['qemu'] and digest(qemu_binary) == report['qemu_binary']
    assert subprocess.check_output(['git', '-C', str(SOURCE), 'status', '--porcelain'], env=environment) == b''
    report.update(status='PASS', complete_saved_readback=digest(replay_path),
                  original_source_unchanged=True, released_producers_unchanged=True)
except BaseException as error:
    report.update(status='FAIL', error=repr(error))
    raise
finally:
    save()
print(json.dumps({k: report[k] for k in ('status', 'source_commit', 'new_guest_executions', 'new_compilations')}), flush=True)
