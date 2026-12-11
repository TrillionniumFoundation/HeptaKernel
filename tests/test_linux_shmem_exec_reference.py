#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify the collector with an ordinary, mapped, freestanding file workload.

The guest records actual results; comparisons happen only here. No legacy
program, malformed-pointer, guard-mutation or fault campaign is executed.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import struct
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import linux_shmem_exec_reference as reference

# Data addresses belong to the ELF's writable zero-filled LOAD segment.
SOURCE = r'''.section .text,"ax",@progbits
.global _start
.macro GETFD fd,index
    movl $72,%eax
    movq $\fd,%rdi
    movl $1,%esi
    xorl %edx,%edx
    syscall
    movq %rax,0x600000+\index*8
.endm
.macro CURSOR fd,index
    movl $8,%eax
    movq $\fd,%rdi
    xorl %esi,%esi
    movl $1,%edx
    syscall
    movq %rax,0x600000+\index*8
.endm
_start:
    GETFD 0,0
    GETFD 1,1
    GETFD 64,2
    CURSOR 1,3
    xorl %eax,%eax
    movl $1,%edi
    movl $0x600080,%esi
    movl $2,%edx
    syscall
    movq %rax,0x600020
    CURSOR 1,5
    movl $1,%eax
    movl $1,%edi
    leaq written(%rip),%rsi
    movl $2,%edx
    syscall
    movq %rax,0x600030
    CURSOR 1,7
    movl $436,%eax
    xorl %edi,%edi
    movl $0xffffffff,%esi
    xorl %edx,%edx
    syscall
    movq %rax,0x600040
    movl $257,%eax
    movq $-100,%rdi
    leaq beta(%rip),%rsi
    movl $2,%edx
    xorl %r10d,%r10d
    syscall
    movq %rax,0x600048
    movq %rax,%r13
    xorl %eax,%eax
    movq %r13,%rdi
    movl $0x600088,%esi
    movl $6,%edx
    syscall
    movq %rax,0x600050
    movl $8,%eax
    movq %r13,%rdi
    xorl %esi,%esi
    movl $1,%edx
    syscall
    movq %rax,0x600058
    /* Publish bounded actual observations through ordinary file I/O. */
    movl $18,%eax
    movq %r13,%rdi
    movl $0x600000,%esi
    movl $144,%edx
    movl $16,%r10d
    syscall
    movq %rax,0x600060
    movl $18,%eax
    movq %r13,%rdi
    movl $0x600060,%esi
    movl $8,%edx
    movl $112,%r10d
    syscall
    movl $3,%eax
    movq %r13,%rdi
    syscall
    movl $60,%eax
    xorl %edi,%edi
    syscall
    ud2
beta: .asciz "beta"
written: .ascii "ok"
'''


def prefix():
    # kind,nr,a,b,c,d,expected,payload; expected never enters the initramfs.
    return [('open', 257, -100, 0x600F10, 2, 0, 0, b''),
            ('dup', 32, 0, 0, 0, 0, 1, b''),
            ('setfd', 72, 0, 2, 1, 0, 0, b''),
            ('seek', 8, 1, 2, 0, 0, 2, b''),
            ('fcntl', 72, 0, 1, 0, 0, 1, b''),
            ('fcntl', 72, 1, 1, 0, 0, 0, b'')]


def build_subject(output):
    output.mkdir()
    source, obj, elf, raw = (output / name for name in ('ordinary.S', 'ordinary.o', 'ordinary.elf', 'ordinary.text'))
    source.write_text(SOURCE)
    linker = output / 'ordinary.ld'
    linker.write_text('SECTIONS { . = 0x4000b0; .text : { *(.text) } /DISCARD/ : { *(.note*) *(.eh_frame*) } }\n')
    reference.command(['as', '--64', '-o', obj, source])
    reference.command(['ld', '-nostdlib', '-T', linker, '-o', elf, obj])
    assert not reference.command(['nm', '-u', elf]).stdout.strip()
    reference.command(['objcopy', '--only-section=.text', '-O', 'binary', elf, raw])
    code = raw.read_bytes()
    length = 176 + len(code)
    assert 176 < length <= 3840
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, 0x4000B0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    headers = struct.pack('<II6Q', 1, 5, 0, 0x400000, 0, length, 4096, 4096)
    headers += struct.pack('<II6Q', 1, 6, 0, 0x600000, 0, 0, 8192, 4096)
    image = header + headers + code
    path = output / 'subject.elf'
    path.write_bytes(image)
    (output / 'subject.readelf').write_bytes(reference.command(['readelf', '-h', '-l', path]).stdout)
    (output / 'subject.disassembly').write_bytes(reference.command(['objdump', '-d', elf]).stdout)
    return image, dict(**reference.elf_identity(image), source_sha256=reference.sha(source.read_bytes()),
                       code_sha256=reference.sha(code), source=str(source), path=str(path),
                       ordinary_workload_only=True, host_subject_executions=0)


def verify(observed, image):
    assert observed['status'] == 'COMPLETE' and not observed['exec_returned_to_collector']
    env = observed['environment']
    assert env['normal_exit'] and env['exit_status'] == 0 and env['signal'] is None
    assert env['report_fd'] == 64, 'the workload checks this exact report descriptor after exec'
    assert observed['final_alpha_hex'] == image.hex()
    rows = prefix()
    assert len(observed['prefix']) == len(rows) == 6
    for index, (actual, expected) in enumerate(zip(observed['prefix'], rows)):
        assert (actual['kind'], actual['syscall'], actual['result']) == (expected[0], expected[1], expected[6])
        for fd, state in enumerate(actual['all_descriptor_observations']):
            if fd >= 2 or fd == 1 and index == 0:
                assert state == dict(fd=fd, cloexec=-9, cursor=-9, status_flags=-9)
            else:
                assert state == dict(fd=fd, cloexec=int(fd == 0 and index >= 2),
                                     cursor=2 if index >= 3 else 0, status_flags=0x8002)
    before = observed['preexec_files']
    assert not before['alpha']['requested'] and before['beta']['requested']
    assert before['beta']['fd'] == 1 and before['beta']['result'] == 6
    assert before['beta']['full_buffer_hex'] == (b'UVWXYZ' + bytes(4090)).hex()
    results = (-9, 0, -9, 2, 2, 4, 2, 6, 0, 0, 6, 6, 144)
    payload = struct.pack('<13q', *results) + bytes(24) + b'WX' + bytes(6) + b'UVWXok' + bytes(2)
    assert len(payload) == 144
    expected_beta = b'UVWXok' + bytes(10) + payload
    assert observed['final_beta_hex'] == expected_beta.hex()
    return dict(prefix_calls=6, post_exec_recorded_results=list(results), complete_final_file_bytes=len(image) + len(expected_beta),
                full_alpha_identical=True, full_beta_equal=True, inherited_fd_cloexec_checked=True,
                shared_cursor_before_and_after_read_checked=True, report_pipe_absent_after_exec=True,
                complete_close_range_then_reopen_observed=True, program_exit_status=0,
                preexec_beta_fd=1, preexec_full_beta_equal=True, high32_syscall_qualification=False,
                legacy_prefix_executions=0, reference_only=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('kernel-build', 'kernel', 'qemu', 'qemu-binary', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--board', action='append', choices=('pc', 'q35'), default=[])
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    boards = args.board or ['pc', 'q35']
    assert len(set(boards)) == len(boards)
    report = dict(schema='heptakernel.linux-shmem-exec-reference-qualification.v1', status='FAIL',
                  reference_only=True, hia_target_qualified=False, full_linux_acceptance='HOLD',
                  development_filtered=bool(args.board), legacy_campaign_executions=0,
                  host_subject_executions=0, observations=[])
    def save():
        (output / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    try:
        paths = reference.source_paths() | {Path(__file__).resolve()}
        frozen = {str(path.relative_to(ROOT)): reference.sha(path.read_bytes()) for path in sorted(paths)}
        tools = {name: reference.tool_identity(Path(shutil.which(name)))
                 for name in ('as', 'ld', 'objcopy', 'objdump', 'nm', 'readelf', 'gcc')}
        report.update(source_inputs=frozen, subject_build_tools=tools,
                      kernel_build=str(args.kernel_build.resolve()), boards=boards)
        for path in paths:
            target = output / 'inputs' / path.relative_to(ROOT)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(path.read_bytes())
        image, report['subject'] = build_subject(output / 'subject')
        save()
        for board in boards:
            configuration = reference.Configuration(args.kernel_build, args.kernel, args.qemu, args.qemu_binary, board)
            path = output / (board + '.json')
            actual = reference.linux_reference(image, path, prefix_rows=prefix(), configuration=configuration,
                                               beta=b'UVWXYZ', preexec_fds=(None, 1))
            checked = verify(actual, image)
            report['observations'].append(dict(board=board, status='PASS', checks=checked,
                                                reference_report=str(path), report_sha256=reference.sha(path.read_bytes()),
                                                actual_kernel=actual['environment']['kernel'],
                                                kernel_qualification=actual['kernel_qualification'],
                                                observation_sha256=actual['observation_sha256']))
            save()
            print(json.dumps(dict(board=board, status='PASS', prefix_calls=6,
                                  recorded_workload_results=13, program_exit=0)), flush=True)
        assert frozen == {str(path.relative_to(ROOT)): reference.sha(path.read_bytes()) for path in sorted(paths)}
        assert tools == {name: reference.tool_identity(row['path']) for name, row in tools.items()}
        artifacts = {str(path.relative_to(output)): reference.sha(path.read_bytes())
                     for path in sorted(output.rglob('*')) if path.is_file() and path != output / 'report.json'}
        assert all(reference.sha((output / name).read_bytes()) == value for name, value in artifacts.items())
        report.update(status='PASS', full_campaign=not args.board, guest_executions=len(boards),
                      actual_prefix_calls=6 * len(boards), recorded_workload_results=13 * len(boards),
                      all_source_tool_and_artifact_inputs_reread=True, artifacts=artifacts)
        print(json.dumps(dict(status='PASS', guests=len(boards), actual_prefix_calls=6 * len(boards),
                              recorded_workload_results=13 * len(boards))), flush=True)
    except BaseException as error:
        report['error'] = repr(error)
        raise
    finally:
        save()


if __name__ == '__main__':
    main()
