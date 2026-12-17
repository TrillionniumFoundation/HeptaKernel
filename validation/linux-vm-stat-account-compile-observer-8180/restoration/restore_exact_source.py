from pathlib import Path, PurePosixPath
import ast
import hashlib
import json
import os
import stat
import sys

ROOT = Path('/tmp/heptakernel-8180-analysis/vm-stat-account-compile-work/source')
TOOLCHAIN = Path('/workspace/scratch/8180d1087e74/heptakernel-8180/mm-policy-payload-compile-toolchain/link-views-compiler')
REPORT = ROOT.parent / 'restored-source-and-toolchain-readback.json'

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode('ascii') + b'\0' + raw).hexdigest()}

def regular_bytes(path):
    st = path.lstat()
    assert stat.S_ISREG(st.st_mode), str(path)
    return path.read_bytes(), stat.S_IMODE(st.st_mode)

def inventory(root):
    result = {}
    for path in sorted(root.rglob('*')):
        assert not path.is_symlink(), str(path)
        if path.is_dir():
            continue
        raw, mode = regular_bytes(path)
        result[path.relative_to(root).as_posix()] = {**identity(raw), 'mode': mode}
    return result

payload = json.loads(sys.stdin.buffer.readline())
assert payload['schema'] == 'vmstat-exact-source-restore-v1'
rows = payload['rows']
assert len(rows) == 47
assert len({row['path'] for row in rows}) == 47
assert sum(row['bytes'] for row in rows) == 1307573
assert not ROOT.exists()
assert not REPORT.exists()
validated = []
for row in rows:
    name = PurePosixPath(row['path'])
    assert not name.is_absolute() and '..' not in name.parts and str(name) == row['path']
    raw = row['raw'].encode('utf-8')
    got = identity(raw)
    assert got == {'bytes': row['bytes'], 'sha256': row['sha256'], 'git_blob': row['sha']}, row['path']
    validated.append((row, raw))
receipt_row, receipt_raw = next((row, raw) for row, raw in validated if row['sha'] == 'd14416ff0c043df0a1601db5f5aefe31740ab074')
receipt = json.loads(receipt_raw)
assert receipt['schema'] == 'heptakernel.disk-init-task-owner-compile.v1' and receipt['status'] == 'PASS'
expected_toolchain = {name: {key: item[key] for key in ('bytes', 'sha256', 'git_blob', 'mode')} for name, item in receipt['compiler_inputs'].items()}
assert len(expected_toolchain) == 43
before_toolchain = inventory(TOOLCHAIN)
assert before_toolchain == expected_toolchain, 'original toolchain inventory differs'
ROOT.mkdir(parents=True, exist_ok=False)
source_rows = []
parsed = []
for row, raw in validated:
    destination = ROOT / row['path']
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(raw)
    actual, mode = regular_bytes(destination)
    assert actual == raw and mode == 0o600
    if destination.suffix == '.py':
        tree = ast.parse(actual.decode('utf-8'), filename=row['path'])
        parsed.append({'path': row['path'], **identity(actual),
                       'top_level_definitions': [item.name for item in tree.body if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]})
    source_rows.append({'path': row['path'], **identity(actual), 'mode': mode})
expected_source = {row['path']: {**identity(raw), 'mode': 0o600} for row, raw in validated}
assert inventory(ROOT) == expected_source
after_toolchain = inventory(TOOLCHAIN)
assert after_toolchain == before_toolchain == expected_toolchain
for name in ('compiler-seed', 'compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
    assert after_toolchain[name]['bytes'] == 810457
    assert after_toolchain[name]['sha256'] == '58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4'
observer = next(row for row in source_rows if row['path'] == 'tools/check_linux_vm_stat_account_objects.py')
catalog = next(row for row in source_rows if row['path'] == 'compatibility/linux-vm-stat-account-compile-inputs.json')
report = {
    'schema': 'heptakernel.vm-stat-account-exact-source-restoration.v1',
    'status': 'RAW_BYTE_RESTORATION_AND_READONLY_INVENTORY_PASS',
    'source_manifest_blob': '916c2b0a83f3b074e6a54271c3da6a8b857d9755',
    'source_root': str(ROOT), 'source_file_count': len(source_rows),
    'source_bytes': sum(row['bytes'] for row in source_rows),
    'observer': observer, 'catalog': catalog, 'source_inputs': source_rows,
    'python_ast_parse_count': len(parsed), 'python_ast_parses': parsed,
    'original_report': {'path': receipt_row['path'], **identity(receipt_raw)},
    'toolchain_directory': str(TOOLCHAIN), 'toolchain_file_count': len(after_toolchain),
    'toolchain_bytes': sum(row['bytes'] for row in after_toolchain.values()),
    'toolchain_inventory': after_toolchain,
    'all_source_files_mode_0600': True,
    'original_toolchain_complete_byte_and_mode_inventory_unchanged': True,
    'raw_original_json_bytes_preserved': True,
    'all_source_files_finally_reread': True,
    'all_toolchain_files_read_twice': True,
    'pre_disconnect_precheck': {
        'successful_tool_chunk': 'a7fe2a', 'exit_code': 0,
        'source_blob': '2cfb809c5aafbd2e38b91d5bf56a6edd89afe5d0',
        'catalog_blob': '5b85d7dda23e89525898e488c8d2b5d9963b353f',
        'dependency_files': 45,
        'stdout_blob': '61131b9745c41676f762ab3d5b14941282f5a8b9',
        'later_optional_larger_selfcheck': 'NOT_EXECUTED; apply_patch transport closed before later AST command dispatch'
    },
    'execution': {
        'project_python_imports_or_execution': 0, 'observer_runs': 0,
        'author_runs': 0, 'source_model_entries': 0, 'compiler_invocations': 0,
        'linker_invocations': 0, 'subject_entries': 0, 'provider_entries': 0,
        'native_library_loads': 0, 'guest_entries': 0, 'ref_updates': 0
    },
    'compilation_result_exists': (ROOT.parent.parent / 'vm-stat-account-original-compile-01/report.json').exists()
}
assert report['compilation_result_exists'] is False
raw_report = (json.dumps(report, indent=2, sort_keys=True) + '\n').encode('utf-8')
with REPORT.open('xb') as stream:
    stream.write(raw_report)
assert REPORT.read_bytes() == raw_report
print(json.dumps({'status': report['status'], 'source_root': str(ROOT),
                  'source_files': len(source_rows), 'source_bytes': report['source_bytes'],
                  'ast_parses': len(parsed), 'toolchain_files': len(after_toolchain),
                  'toolchain_bytes': report['toolchain_bytes'],
                  'report': {'path': str(REPORT), **identity(raw_report)},
                  'observer_runs': 0, 'compiler_invocations': 0}))
