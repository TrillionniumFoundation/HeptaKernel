#!/usr/bin/env python3
"""Retain the fresh common-router and range-close execution outputs."""
from pathlib import Path
import gzip
import hashlib
import json
import re
import subprocess
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
OUT = Path(__file__).resolve().parent
HOST = ROOT / 'build/recovered-unified-host-r2'
GUEST = ROOT / 'build/recovered-close-range-guest-r2'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + '\n')


def functions(source):
    result = {}
    lines = source.splitlines(keepends=True)
    for index, line in enumerate(lines):
        match = re.match(rb'fn ([^(]+)\(', line)
        if match:
            stop = next(i for i in range(index + 1, len(lines)) if lines[i].strip() == b'end')
            result[match[1].decode()] = b''.join(lines[index:stop + 1])
    return result


def binding_proof():
    old = subprocess.check_output(['git', '-C', str(ROOT), 'show',
        'a4f3e69483e6df8a401ffe4e17a1859dda4f0f9a:src/vfs_exec_image.hepta'])
    new = (ROOT / 'src/vfs_exec_image.hepta').read_bytes()
    assert sha(old) == '1e8eb25fcadabadb3388dbae19b99842e13fe2391dcfd4c92b58ff08f5dff098'
    assert sha(new) == '1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f'
    before, after = functions(old), functions(new)
    pending, names = ['exec_pin_valid', 'exec_writable'], set()
    while pending:
        name = pending.pop()
        if name in names:
            continue
        names.add(name)
        pending.extend(v.decode() for v in re.findall(rb'"function"\s*:\s*"([^"]+)"', before[name]))
    assert names == {'exec_byte', 'exec_pin_valid', 'exec_writable', 'field',
                     'inode_base', 'ofd_base', 'read_table_u64', 'state_at'}
    for name in names:
        assert before[name] == after[name], name
    sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
    import vfs_exec_io_syscall_support as io
    import vfs_exec_pio_syscall_support as pio
    import vfs_open_syscall_support as opening
    import vfs_truncate_syscall_support as truncate
    providers = {}
    for module in (io, pio, opening, truncate):
        record = module.binding()
        providers[module.__name__] = record['source_sha256']
    return dict(old_exec_sha256=sha(old), new_exec_sha256=sha(new),
        complete_reused_helper_closure_unchanged=True,
        functions=[dict(name=n, bytes=len(before[n]), sha256=sha(before[n])) for n in sorted(names)],
        unchanged_generated_provider_sha256=providers,
        binding_source_sha256=sha((ROOT / 'tests/vfs_exec_io_syscall_support.py').read_bytes()))


def main():
    host, guest = (json.loads((p / 'report.json').read_bytes()) for p in (HOST, GUEST))
    assert host['status'] == guest['status'] == 'PASS'
    assert host['directed']['calls'] == 4336 and host['interleaved']['calls'] == 282
    assert host['linux']['status'] == 'PASS' and host['linux']['calls'] == 282
    assert guest['guest_runs'] == 4 and guest['positive_range_calls'] == 12
    assert guest['normally_returning_wrong_result_detected'] == 2
    assert guest['linux_reference']['status'] == 'PASS'
    write_json(OUT / 'exec-helper-source-binding.json', binding_proof())
    for label, directory in (('host', HOST), ('close-range-guest', GUEST)):
        raw = (directory / 'report.json').read_bytes()
        (OUT / (label + '-report.json.gz')).write_bytes(gzip.compress(raw, mtime=0))
    diagnostic = ROOT / 'build/recovered-close-range-guest/report.json'
    if diagnostic.exists():
        raw = diagnostic.read_bytes()
        assert json.loads(raw)['status'] == 'FAIL'
        (OUT / 'relative-qemu-invocation-failure.json.gz').write_bytes(gzip.compress(raw, mtime=0))
    sources = [('host', HOST), ('close-range-guest', GUEST)]
    entries = []
    for label, directory in sources:
        for path in sorted(directory.rglob('*')):
            if path.is_symlink():
                raise AssertionError('unexpected evidence symlink: ' + str(path))
            if path.is_file() and '__pycache__' not in path.parts:
                entries.append((label + '/' + path.relative_to(directory).as_posix(), path))
    runtime = ROOT / '.toolchain/qemu-debs/qemu-runtime-recovery.json'
    if runtime.is_file():
        entries.append(('execution-tools/qemu-runtime-recovery.json', runtime))
    for label in ('recovered-unified-host-r2', 'recovered-close-range-guest-r2',
                  'recovered-close-range-guest'):
        path = ROOT / 'build' / (label + '.log')
        if path.is_file():
            entries.append(('logs/' + path.name, path))
    manifest = [dict(path=name, bytes=path.stat().st_size, sha256=sha(path.read_bytes()))
                for name, path in entries]
    archive = OUT / 'execution-artifacts.tar.xz'
    with tarfile.open(archive, 'w:xz', preset=3) as stream:
        for name, path in entries:
            info = stream.gettarinfo(str(path), arcname=name)
            info.uid = info.gid = info.mtime = 0
            info.uname = info.gname = ''
            with path.open('rb') as data:
                stream.addfile(info, data)
    with tarfile.open(archive, 'r:xz') as stream:
        assert len(stream.getmembers()) == len(manifest)
        for row in manifest:
            data = stream.extractfile(row['path']).read()
            assert len(data) == row['bytes'] and sha(data) == row['sha256'], row['path']
    write_json(OUT / 'artifact-sha256.json', manifest)
    summary = dict(schema='heptakernel.native-open-close-range-integration.v1', status='PASS',
        source_recovery_branch_commit='4f5b932c74de9fbc580e161ca6d388c32654b01f',
        source_scope='fresh recovered common router and final exec paging guard',
        old_unpushed_raw_outputs='LOST_DURING_ENVIRONMENT_RESET_NOT_RECONSTRUCTED',
        pre_recovery_execution_credit=0, full_linux_acceptance='HOLD',
        all_target_code_hia=False, shared_process_fd_tables=False, arbitrary_faultable_user_copy=False,
        host={k: host[k] for k in ('directed', 'interleaved', 'guards', 'linux')},
        controls={k: host['controls'][k] for k in ('compiled_normal_return_controls',
            'compile_error_controls', 'all_runtime_controls_detected', 'all_invalid_loan_controls_rejected')},
        guest={k: guest[k] for k in ('guest_runs', 'actual_exec_publications', 'positive_raw_captures',
            'positive_unified_routes', 'positive_range_calls', 'normally_returning_wrong_result_detected')},
        guest_observations=[{k: r[k] for k in ('case', 'board', 'status', 'exit_code',
            'raw_captures', 'actual_range_calls', 'first_production_model_disagreement')} for r in guest['observations']],
        linux_reference=guest['linux_reference'],
        host_report_sha256=sha((HOST / 'report.json').read_bytes()),
        guest_report_sha256=sha((GUEST / 'report.json').read_bytes()),
        native_bundle=host['build']['prelink'],
        archive=dict(path=archive.name, bytes=archive.stat().st_size, sha256=sha(archive.read_bytes()),
                     files=len(manifest), all_members_read_back_and_rehashed=True),
        diagnostics=dict(relative_qemu_path_failure_qualification_credit=0))
    write_json(OUT / 'summary.json', summary)
    print(json.dumps(dict(status='PASS', files=len(manifest), archive_bytes=archive.stat().st_size,
                         archive_sha256=sha(archive.read_bytes())), sort_keys=True))


if __name__ == '__main__':
    main()
