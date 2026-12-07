#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Link bounded readv/writev to qualified native initial and full GPR return."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from build_guest_open import (LOCK, OBJECTS, SUBJECTS as OPEN_SUBJECTS,
                              compile_object, run, sha, verify_linked as verify_open)
from guest_open_iov_scenario import Model, SCENARIO, observations

PREFIX = 'guest-open-iov'
SUBJECTS = (*OPEN_SUBJECTS, ('src/vfs_iovec.hepta', 'f0', 'gopen_iov_f0'))
CONTROLS = {
    'discard-positive-prefix': (b'select(fault_positive,fault_marked,fault_fault)',
                               b'select(fault_positive,fault_fault,fault_fault)'),
    'negative-length-admitted': (b'compare.le(signed_length,signed_max)',
                                 b'compare.eq(signed_length,signed_length)'),
    'omit-gather-byte': (b'buffer.load(byte_u,byte_at)', b'const() {"value":0}'),
    'omit-scatter-byte': (b'  _ = buffer.store(byte_u,byte_du,byte_octet)\n', b''),
}
BRIDGE_CONTROLS = {
    'plan-tail': 'HEPTAKERNEL_TEST_GOPEN_IOV_PLAN_TAIL',
    'ram-byte': 'HEPTAKERNEL_TEST_GOPEN_IOV_RAM_BYTE',
    'owner-tail': 'HEPTAKERNEL_TEST_GOPEN_IOV_OWNER_TAIL',
    'skip-preview': 'HEPTAKERNEL_TEST_GOPEN_IOV_SKIP_PREVIEW',
}
CASES = ('ok', *CONTROLS, *BRIDGE_CONTROLS)


def verify_linked(elf, image, objects):
    return verify_open(elf, image, objects, SCENARIO)


def fixtures():
    observed = observations()
    pages = bytearray()
    header = Path('arch/x86_64/vfs_guest_open_pio_user.inc.S').read_text().split('gopen_user_start:', 1)[0]
    check = '    cmpq $\\expected, %rax\n    jne gopen_user_bad\n'
    assert header.count(check) == 1
    header = header.replace(check,
        '    cmpq gopen_iov_expected_\\phase(%rip), %rax\n    jne gopen_user_bad\n' +
        '    leaq gopen_return_\\phase(%rip), %rax\n'
        '    cmpq %rax, %rcx\n    jne gopen_user_bad\n'
        '    cmpq $0x202, %r11\n    jne gopen_user_bad\n')
    body = ['gopen_user_start:', '    movabsq $0x735441434b475541, %rax',
            '    movq %rax, -8(%rsp)']
    data = []
    for record in observed:
        index = record['index']
        nr, a1, a2, a3 = record['abi']
        before, after = record['user_before'], record['user_after']
        offset = len(pages)
        pages.extend(before); pages.extend(after)
        body += [f'    /* {index}: {record["row"]["name"]} */',
            f'    leaq gopen_iov_before_{index}(%rip), %rsi',
            '    movl $0x600000, %edi', '    movl $4096, %ecx', '    rep movsb',
            f'    gopen_call {index}, {nr}, {a1}, {a2}, {a3}, {record["expected"]}',
            f'    gopen_bytes 0x600000, gopen_iov_after_{index}, 4096']
        data += [f'gopen_iov_expected_{index}: .quad {record["expected"]}',
                 f'gopen_iov_before_{index}:',
                 f'    .incbin "build/{PREFIX}-pages.bin", {offset}, 4096',
                 f'gopen_iov_after_{index}:',
                 f'    .incbin "build/{PREFIX}-pages.bin", {offset + 4096}, 4096']
    body += ['gopen_user_ok:', '    ud2', 'gopen_user_bad:', '    ud2', *data, 'gopen_user_end:']
    Path(f'build/{PREFIX}-user.inc.S').write_text(header + '\n'.join(body) + '\n')
    Path(f'build/{PREFIX}-pages.bin').write_bytes(pages)
    Path(f'build/{PREFIX}-constants.inc.S').write_text(f'.set GOPEN_CALLS, {len(SCENARIO)}\n')
    Path(f'build/{PREFIX}-initial-state.bin').write_bytes(Model().encode())
    Path(f'build/{PREFIX}-expected-state.bin').write_bytes(observed[-1]['after'])
    return [str(p) for p in sorted(Path('build').glob(PREFIX + '-*'))
            if p.name.endswith(('.bin', '.inc.S'))]


def input_paths():
    """Bind all local Python imports and textual assembly includes recursively."""
    found = set()
    def add(path):
        path = Path(path)
        if path.is_absolute():
            path = path.resolve().relative_to(ROOT)
        name = str(path)
        if name in found or not path.is_file():
            return
        found.add(name)
        if path.suffix == '.py':
            import ast
            tree = ast.parse(path.read_text())
            for node in ast.walk(tree):
                names = ([node.module] if isinstance(node, ast.ImportFrom) and node.module else
                         [a.name for a in node.names] if isinstance(node, ast.Import) else [])
                for module in names:
                    for candidate in (ROOT / (module.replace('.', '/') + '.py'),
                                      ROOT / 'tests' / (module.replace('.', '/') + '.py')):
                        if candidate.is_file():
                            add(candidate)
        if path.suffix in ('.S', '.h'):
            for include in re.findall(r'^\s*#include\s+"([^"]+)"', path.read_text(), re.M):
                candidate = (path.parent / include).resolve()
                if candidate.is_file() and candidate.is_relative_to(ROOT):
                    add(candidate)
    for path in ('tests/build_guest_open_iov.py', 'tests/test_guest_open_iov.py',
                 'tests/native_guest_entry.py', 'tests/native_guest_return.py',
                 'arch/x86_64/boot.S', 'arch/x86_64/linker.ld',
                 'arch/x86_64/vfs_guest_open_pio_user.inc.S', 'tests/boot-cases.json',
                 'tools/pack_boot_cases.py', 'tools/bootstrap_hia_kernel.py',
                 'tools/bootstrap_hia_user_frame.py', 'compatibility/linux-source-lock.json',
                 'compatibility/hia-kernel-toolchain-lock.json',
                 'compatibility/hia-user-frame-toolchain-lock.json'):
        add(path)
    return sorted(found)


def main(compiler, kernel_dir, return_dir):
    compiler = str(Path(compiler).resolve())
    os.chdir(ROOT)
    assert sha(Path(compiler).read_bytes()) == LOCK
    Path('build').mkdir(exist_ok=True)
    run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
    generated = fixtures()
    objects, metadata, sources = {}, {}, {}
    for src, original, alias in (*OBJECTS[:-2], *SUBJECTS):
        name = alias or Path(src).stem
        source = Path(src).read_bytes()
        obj, record = compile_object(compiler, name, source, original, alias, PREFIX)
        record['source'] = src
        objects[name], metadata[name], sources[name] = obj, record, source
    from native_guest_entry import prepare as prepare_entry
    added, records, entry = prepare_entry(kernel_dir, compile_object, PREFIX)
    objects.update(added); metadata.update(records)
    from native_guest_return import prepare as prepare_return, check_boot, INPUTS
    added, records, terminal = prepare_return(compiler, kernel_dir, return_dir, compile_object, PREFIX)
    objects.update(added); metadata.update(records)
    variants = {}
    for case, (old, new) in CONTROLS.items():
        source = sources['gopen_iov_f0']
        assert source.count(old) == 1, case
        changed = source.replace(old, new)
        filename = Path('build', f'{PREFIX}-{case}.hepta')
        filename.write_bytes(changed)
        obj, record = compile_object(compiler, case, changed, 'f0', 'gopen_iov_f0', PREFIX)
        record['source'] = str(filename)
        assert record['native_text_sha256'] != metadata['gopen_iov_f0']['native_text_sha256']
        variants[case] = obj, record
    report = {'status': 'BUILT_NOT_EXECUTED', 'compiler_sha256': LOCK,
              'native_entry': entry, 'native_return': terminal, 'cases': {},
              'full_linux_acceptance': 'HOLD'}
    for case in CASES:
        linked, records = dict(objects), dict(metadata)
        if case in variants:
            linked['gopen_iov_f0'], records['gopen_iov_f0'] = variants[case]
        flags = ['HEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN',
                 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK', 'HEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_IOV',
                 *entry['flags'], *terminal['flags']]
        if case in BRIDGE_CONTROLS: flags.append(BRIDGE_CONTROLS[case])
        boot = Path('build', f'{PREFIX}-{case}-boot.o')
        elf = Path('build', f'{PREFIX}-{case}.elf')
        image = Path('build', f'{PREFIX}-{case}-multiboot.elf')
        run('cc', *['-D' + f + '=1' for f in flags], '-c', '-m64', '-nostdlib',
            '-fno-pie', '-o', boot, 'arch/x86_64/boot.S')
        check_boot(boot)
        run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', 'arch/x86_64/linker.ld', '-o', elf, boot, *linked.values())
        assert not subprocess.check_output(['nm', '-u', elf]).strip()
        run('objcopy', '-O', 'elf32-i386', elf, image)
        bound = verify_linked(elf, image, records)
        report['cases'][case] = {'elf': str(elf), 'elf_sha256': sha(elf.read_bytes()),
            'image': str(image), 'image_sha256': sha(image.read_bytes()), 'objects': records, **bound}
        print(f'{case}: {bound["native_objects_bound"]} native objects bound, {bound["syscall_sites"]} SYSCALL sites')
    paths = set(input_paths()) | set(generated) | set(INPUTS) | {'build/boot-cases.bin'}
    report['inputs'] = {name: sha(Path(name).read_bytes()) for name in sorted(paths)}
    Path(f'build/{PREFIX}-build-report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('compiler')
    parser.add_argument('--kernel-compiler-dir', type=Path, required=True)
    parser.add_argument('--return-compiler-dir', type=Path, required=True)
    args = parser.parse_args()
    main(args.compiler, args.kernel_compiler_dir, args.return_compiler_dir)
