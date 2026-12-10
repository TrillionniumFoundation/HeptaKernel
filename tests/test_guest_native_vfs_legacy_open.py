#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Legacy open in the common raw-SYSCALL router after actual file-backed exec."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools'), str(ROOT)]
import test_guest_native_vfs_unified_router as common
from build_guest_open import sha, symbols, run

DECOY_R10 = 0x5a3c17
original_history = common.history
original_derive = common.derive


def frozen():
    names = set(common.frozen())
    names.add('tools/vfs_legacy_open.mk')
    return {name: sha((ROOT / name).read_bytes()) for name in sorted(names)}


def history(image):
    """Keep the independent file model; only describe the changed user ABI."""
    rows = original_history(image)
    count = 0
    for row in rows[common.PREFIX_CALLS:]:
        kind, nr, a, b, c, d, wanted, payload = row['case']
        if nr == 257:
            assert a == -100
            row['case'] = (kind, 2, b, c, d, DECOY_R10, wanted, payload)
            count += 1
    assert count == 1
    # Replace two independent, state-preserving EBADF probes with legacy open
    # refusals: inaccessible pathname and the inode of the executing program.
    for phase, pointer, flags, error in ((common.PREFIX_CALLS + 2, 0, 0, -14),
                                         (common.PREFIX_CALLS + 3, 0x600f00, 1, -26)):
        row = rows[phase]
        assert row['case'][1] == 72 and row['case'][6] == -9
        assert row['before'] == row['after']
        row['case'] = ('open', 2, pointer, flags, 0, DECOY_R10, error, b'')
    return rows


def derive(out):
    records = original_derive(out)
    name = 'tests/guest_file_exec_program.S'
    path = ROOT / name; before = path.read_bytes()
    count = 0
    def legacy(match):
        nonlocal count
        fields = match[0].decode().strip().removeprefix('exec_call ').split(', ')
        assert len(fields) in (6, 7) and fields[1:3] == ['257', '-100']
        phase, _, _, pointer, flags, wanted = fields[:6]
        mode = fields[6] if len(fields) == 7 else '0'
        count += 1
        return ('    exec_call ' + ', '.join((phase, '2', pointer, flags, mode, wanted, str(DECOY_R10)))).encode()
    after = re.sub(rb'^    exec_call [0-9]+, 257, -100, [^\n]+$', legacy, before, flags=re.M)
    assert count == 1 and before != after
    for phase, descriptor, pointer, flags, error in ((2, 1, 0, 0, -14), (3, 3, 0x600f00, 1, -26)):
        original = f'    exec_call {phase}, 72, {descriptor}, 1, 0, -9, 0'.encode()
        replacement = f'    exec_call {phase}, 2, {pointer}, {flags}, 0, {error}, {DECOY_R10}'.encode()
        assert after.count(original) == 1
        after = after.replace(original, replacement)
    path.write_bytes(after)
    directory = out / 'legacy-open-derivation'; directory.mkdir()
    (directory / 'original.S').write_bytes(before); (directory / 'derived.S').write_bytes(after)
    records.append(dict(path=name, before_sha256=sha(before), after_sha256=sha(after),
        original=str(directory / 'original.S'), derived=str(directory / 'derived.S'),
        calls_changed=count + 2, existing_file_opens_converted=count, state_preserving_refusals_added=2, original_provider_syscall=257, actual_user_syscall=2,
        unused_r10_witness=DECOY_R10,
        reason='The static CPL3 ELF issues real legacy open(path,flags,mode); all other operations, expected file states and native return checks retain their contracts.'))
    return records


def observe(args, out, record, prepared, board):
    stem = 'legacy-open-' + board
    table = symbols(record['elf'])
    trace, frames, stages = [out / (stem + suffix) for suffix in ('.trace', '.frames', '.stages')]
    command = [args.qemu, '-accel', 'tcg', '-machine', board, '-cpu', 'max', '-m', '128M',
        '-display', 'none', '-monitor', 'none', '-serial', 'stdio', '-no-reboot',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04', '-kernel', record['image'], '-d', 'int', '-D', str(trace),
        '-chardev', 'file,id=capture,path=' + str(frames), '-device', 'isa-debugcon,iobase=0xe9,chardev=capture',
        '-chardev', 'file,id=stages,path=' + str(stages), '-device', 'isa-debugcon,iobase=0xe5,chardev=stages']
    process = subprocess.run(command, capture_output=True, timeout=45)
    (out / (stem + '.log')).write_bytes(process.stdout); (out / (stem + '.stderr')).write_bytes(process.stderr)
    (out / (stem + '.process.json')).write_text(json.dumps(dict(command=command, returncode=process.returncode), indent=2) + '\n')
    assert not process.stderr
    captured = common.capture_records(frames.read_bytes(), record, prepared)
    joined, differences, fault, _ = common.check_unified(stages.read_bytes(), captured, record, prepared)
    lines, events = process.stdout.splitlines(), common.raw.trace_events(trace)
    assert process.returncode == 45 and not events and not differences and fault is None
    assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY') == 1
    assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED') == captured['raw_captures']
    assert lines.count(common.raw.old_single.PUBLISH) == 1
    assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED') == 5
    assert lines.count(common.raw.old_single.SUCCESS) == 1
    assert captured['raw_captures'] == 73 and len(joined) == 66
    assert {row['syscall'] for row in joined if row['after_actual_exec']} == {0, 1, 2, 3, 8, 17, 18, 32, 72}
    legacy = [row for row in joined if row['syscall'] == 2]
    assert len(legacy) == sum(row['case'][1] == 2 for row in prepared['history'])
    assert legacy and all(row['after_actual_exec'] for row in legacy)
    assert {row['result'] for row in legacy} == {-14, -26, 0}
    for row in legacy:
        capture = captured['calls'][row['phase']]
        assert capture['raw_syscall'] == common.combo.SUFFIX_HIGH | 2
        # raw R10 is the sixth word in the hardware frame and must survive.
        assert capture['selected_frame'][5] == DECOY_R10
        assert row['canonical_saved_source_unchanged'] and row['all9024_state_bytes_match']
    assert common.combo.verify_linked(record, prepared) == record['binding']
    return dict(status='PASS', board=board, exit_code=process.returncode, raw_captures=captured['raw_captures'],
        selected_returns=captured['selected_returns'], actual_exec_publications=len(captured['publications']),
        legacy_open_calls=len(legacy), legacy_open_results=[row['result'] for row in legacy],
        native_routes=len(joined), captured=captured, routes=joined, full_request_restored=True,
        unused_r10_witness=DECOY_R10, frames_sha256=sha(frames.read_bytes()),
        stages_sha256=sha(stages.read_bytes()), trace_sha256=sha(trace.read_bytes()),
        log_sha256=sha(process.stdout), stderr_sha256=sha(process.stderr))


def worker(args):
    os.chdir(ROOT); out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
    Path('build').mkdir(exist_ok=True)
    inputs = frozen()
    report = dict(schema='heptakernel.native-vfs-legacy-open-guest.v1', status='FAIL', inputs=inputs,
        full_linux_acceptance='HOLD', all_target_code_hia=False, hardware_fault_recovery=False,
        actual_user_syscall=2, unchanged_canonical_openat_owner=True, observations=[])
    try:
        identity = common.identities(args)
        execution = common.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(toolchains=identity, execution_tools=execution)
        report['original_raw_guard_refusal'] = common.raw.guard_refusal(out)
        derivations = derive(out); report['fixture_derivations'] = derivations
        common.history = history
        run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
        base, config, production = common.compile_base(args, out)
        report.update(native_entry=config, production_bundle=production)
        prepared = common.prepare('ok')
        report['independent_seek_model'] = common.independent_seek_receipt(out, prepared)
        record = common.link(out, prepared, base, config, production, None); report['build'] = record
        report['linux_reference'] = common.combo.linux_reference(prepared['payloads']['parent'], out / 'linux-reference.json')
        report['linux_reference']['identical_static_elf_contains_legacy_open'] = True
        for board in ('pc', 'q35'):
            result = observe(args, out, record, prepared, board)
            report['observations'].append(result)
            print(board + ': actual exec / native legacy open PASS', flush=True)
        altered = {row['path']: row['after_sha256'] for row in derivations}
        for name, digest in inputs.items(): assert sha((ROOT / name).read_bytes()) == altered.get(name, digest), name
        assert identity == common.identities(args)
        assert execution == common.raw.raw_capture.tools_identity(args.qemu, args.qemu_binary)
        report.update(status='PASS', all_inputs_reread=True, guest_runs=len(report['observations']),
            actual_exec_publications=sum(row['actual_exec_publications'] for row in report['observations']),
            actual_legacy_open_calls=sum(row['legacy_open_calls'] for row in report['observations']),
            positive_raw_captures=sum(row['raw_captures'] for row in report['observations']),
            positive_selected_returns=sum(row['selected_returns'] for row in report['observations']))
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    names = ('compiler', 'kernel-compiler-dir', 'capture-compiler-dir', 'link-views-compiler-dir', 'link-subviews-compiler-dir')
    for name in names: parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--disjoint-compiler-dir', type=Path)
    parser.add_argument('--qemu', required=True); parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path, required=True); parser.add_argument('--workspace-worker', action='store_true')
    args = parser.parse_args()
    # Bind the launcher before the isolated worker changes its working directory.
    found = shutil.which(args.qemu)
    assert found, args.qemu
    args.qemu = str(Path(found).resolve())
    if args.qemu_binary:
        args.qemu_binary = args.qemu_binary.resolve()
    for name in names: setattr(args, name.replace('-', '_'), getattr(args, name.replace('-', '_')).resolve())
    args.disjoint_compiler_dir = common.disjoint_compiler_directory(args)
    names += ('disjoint-compiler-dir',)
    if args.workspace_worker: report = worker(args)
    else:
        out = args.output.resolve(); out.mkdir(parents=True, exist_ok=False)
        workspace = out / 'workspace'; workspace.mkdir()
        inputs = frozen()
        for name in ('arch', 'src', 'tests', 'tools', 'compatibility'):
            shutil.copytree(ROOT / name, workspace / name, ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))
        for name, digest in inputs.items():
            target = workspace / name
            if not target.exists():
                # The frozen source closure also owns patches outside the
                # standard workspace trees; copy and verify those exact bytes.
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, target)
            assert sha(target.read_bytes()) == digest, name
        command = [sys.executable, '-I', '-S', '-B', str(workspace / 'tests/test_guest_native_vfs_legacy_open.py'), '--workspace-worker']
        for name in names: command += ['--' + name, str(getattr(args, name.replace('-', '_')))]
        command += ['--qemu', args.qemu, '--output', str(out / 'run')]
        if args.qemu_binary: command += ['--qemu-binary', str(args.qemu_binary.resolve())]
        process = subprocess.run(command, cwd=workspace)
        report = json.loads((out / 'run/report.json').read_bytes()); assert report['inputs'] == inputs
        for name, digest in inputs.items(): assert sha((ROOT / name).read_bytes()) == digest, name
        report.update(live_inputs_reread=True, isolated_workspace=str(workspace), worker_exit=process.returncode)
        (out / 'report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
        assert process.returncode == 0 and report['status'] == 'PASS'
    print(json.dumps({key: report[key] for key in ('status', 'guest_runs', 'actual_exec_publications', 'actual_legacy_open_calls', 'positive_raw_captures', 'positive_selected_returns')}))


if __name__ == '__main__': main()
