#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Byte-bind native O_TRUNC inode/descriptor publication and allocation ordering to actual CPL3 images."""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_guest_open import (LOCK, OBJECTS, SUBJECTS as OPEN_SUBJECTS, compile_object,
    run, sha, verify_linked as verify_open_linked)
from guest_open_otrunc_scenario import SCENARIO, expected_state
from test_guest_open_otrunc_native import Model

PREFIX = 'guest-open-otrunc'
SUBJECTS = (*OPEN_SUBJECTS,
    ('src/vfs_ram_file_pwrite.hepta', 'f0', 'gopen_pram_f0'),
    ('src/x86_guest_pio_admit.hepta', 'guest_pio_admit', 'gopen_pio_admit_f0'),
    ('src/vfs_fd_table_ops.hepta', 'f0', 'gopen_replace_f0'))
CONTROLS = {
    'omit-inode-publication': ('gopen_owner_f0', b'  publish_inode:u32 = call(publish_q,publish_r,publish_s) {"function":"open_trunc_inode"}\n', b''),
    'omit-fd-publication': ('gopen_owner_f0', b'  publish_fd:u32 = call(publish_q,publish_r,publish_s) {"function":"publish_owner"}\n', b''),
    'omit-zero-publication': ('gopen_owner_f0', b'  _ = buffer.store(byte_s,byte_so,byte_value)\n  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_q,byte_s,byte_ib,byte_size,byte_next)', b'  byte_one:u64 = const() {"value":1}\n  byte_next:u64 = int.add.wrap(byte_i,byte_one)\n  jump loop(byte_q,byte_s,byte_ib,byte_size,byte_next)'),
    'omit-open-identity': ('gopen_owner_f0', b'fields_opening:bool = bool.or(fields_plainopening,fields_truncopening)', b'fields_opening:bool = bool.or(fields_plainopening,fields_plainopening)'),
    'omit-native-zero': ('gopen_trunc_f0', b'  _ = buffer.store(tz_s,tz_off,tz_zero)\n', b''),
}
BRIDGE_CONTROLS = {
    'old-size': 'HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_OLD_SIZE',
    'descriptor-stage': 'HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_FD_STAGE',
    'ram-stage-tail': 'HEPTAKERNEL_TEST_GOPEN_OTRUNC_BAD_RAM_TAIL',
    'lookup-before-capacity': 'HEPTAKERNEL_TEST_GOPEN_OTRUNC_SKIP_CAPACITY',
    'name-error-before-capacity': 'HEPTAKERNEL_TEST_GOPEN_OTRUNC_EARLY_NAME_ERROR',
}
CASES = ('ok', *CONTROLS, *BRIDGE_CONTROLS)


def verify_linked(elf, image, objects):
    return verify_open_linked(elf, image, objects, SCENARIO)


def main(compiler, *, native_entry_compiler_dir=None, native_return_compiler_dir=None):
    compiler = str(Path(compiler).resolve())
    os.chdir(Path(__file__).resolve().parents[1])
    assert sha(Path(compiler).read_bytes()) == LOCK, 'wrong pinned HIA compiler'
    Path('build').mkdir(exist_ok=True)
    run(sys.executable, 'tools/pack_boot_cases.py', 'tests/boot-cases.json', 'build/boot-cases.bin')
    Path(f'build/{PREFIX}-initial-state.bin').write_bytes(Model().encode())
    Path(f'build/{PREFIX}-expected-state.bin').write_bytes(expected_state())
    objects, sources, metadata, entries = {}, {}, {}, {}
    for src, original, alias in (*OBJECTS[:-2], *SUBJECTS):
        name = alias or Path(src).stem
        source = Path(src).read_bytes()
        obj, meta = compile_object(compiler, name, source, original, alias, PREFIX)
        meta['source'] = src
        objects[name], sources[name], metadata[name], entries[name] = obj, source, meta, original
    native_entry = None
    if native_entry_compiler_dir is not None:
        from native_guest_entry import prepare
        added, records, native_entry = prepare(native_entry_compiler_dir, compile_object, PREFIX)
        objects.update(added); metadata.update(records)
    native_return = None
    if native_return_compiler_dir is not None:
        assert native_entry_compiler_dir is not None, 'native return requires native initial entry'
        from native_guest_return import prepare as prepare_return
        added, records, native_return = prepare_return(compiler, native_entry_compiler_dir,
            native_return_compiler_dir, compile_object, PREFIX)
        objects.update(added); metadata.update(records)
    variants = {}
    for case, (name, old, new) in CONTROLS.items():
        source = sources[name]; assert source.count(old) == 1, (case, source.count(old))
        changed = source.replace(old, new)
        control_source = Path('build', f'{PREFIX}-{case}.hepta'); control_source.write_bytes(changed)
        obj, meta = compile_object(compiler, case, changed, entries[name], name, PREFIX)
        meta['source'] = str(control_source)
        assert meta['native_text_sha256'] != metadata[name]['native_text_sha256'], case
        variants[case] = name, obj, meta
    report = {'compiler_sha256': LOCK, 'scope': 'compound O_TRUNC shared inode and fresh FD/OFD publication with Linux name and allocation ordering through actual CPL3',
              'full_linux_acceptance': 'HOLD', 'cases': {}}
    if native_entry is not None: report['native_entry'] = native_entry
    if native_return is not None: report["native_return"] = native_return
    for case in CASES:
        linked, records = dict(objects), dict(metadata)
        if case in variants:
            name, obj, meta = variants[case]; linked[name], records[name] = obj, meta
        boot = Path('build', f'{PREFIX}-{case}-boot.o')
        elf = Path('build', f'{PREFIX}-{case}.elf')
        image = Path('build', f'{PREFIX}-{case}-multiboot.elf')
        flags = ['-DHEPTAKERNEL_TEST_SYSCALL_ROUNDTRIP=1', '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN=1',
                 '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_PIO=1', '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_SEEK=1',
                 '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_TRUNCATE=1',
                 '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_REPLACE=1',
                 '-DHEPTAKERNEL_TEST_SYSCALL_GUEST_OPEN_OTRUNC=1']
        if native_entry is not None: flags.extend('-D' + flag + '=1' for flag in native_entry['flags'])
        if native_return is not None: flags.extend("-D" + flag + "=1" for flag in native_return["flags"])
        if case in BRIDGE_CONTROLS: flags.append('-D' + BRIDGE_CONTROLS[case] + '=1')
        run('cc', *flags, '-c', '-m64', '-nostdlib', '-fno-pie', '-o', boot, 'arch/x86_64/boot.S')
        if native_return is not None:
            from native_guest_return import check_boot
            check_boot(boot)
        elif native_entry is not None:
            from native_guest_entry import check_boot
            check_boot(boot)
        run('ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000',
            '-T', 'arch/x86_64/linker.ld', '-o', elf, boot, *linked.values())
        assert not subprocess.check_output(['nm', '-u', elf]).strip()
        run('objcopy', '-O', 'elf32-i386', elf, image)
        bound = verify_linked(elf, image, records)
        report['cases'][case] = {'image': str(image), 'image_sha256': sha(image.read_bytes()),
                                'elf': str(elf), 'elf_sha256': sha(elf.read_bytes()), 'objects': records, **bound}
        print(f"{case}: {bound['native_objects_bound']} native objects byte-bound; "
              f"{bound['syscall_sites']} genuine SYSCALL sites; {sha(image.read_bytes())}")
    observer_paths = (
        'arch/x86_64/boot.S', 'arch/x86_64/vfs_guest_open.inc.S', 'arch/x86_64/vfs_guest_open_pio.inc.S',
        'arch/x86_64/vfs_guest_open_pio_user.inc.S', 'arch/x86_64/linker.ld', 'tests/build_guest_open.py',
        'tests/build_guest_open_replace.py', 'tests/test_guest_open_replace.py', 'tests/guest_open_replace_scenario.py',
        'tests/guest_open_pio_scenario.py', 'arch/x86_64/vfs_guest_open_truncate.inc.S', 'arch/x86_64/vfs_guest_open_replace.inc.S',
        'arch/x86_64/vfs_guest_open_replace_user.inc.S', 'tests/test_guest_open_truncate_native.py', 'tests/guest_open_truncate_scenario.py',
        'tests/test_guest_open_replace_native.py', 'tests/test_guest_open_seek_native.py', 'tests/guest_open_seek_scenario.py',
        'tests/guest_open_scenario.py', 'tests/test_guest_open_pio_native.py', 'tests/test_guest_open_native.py',
        'tests/test_guest_pio_native.py', 'tests/test_guest_io_native.py', 'tests/build_guest_pwrite.py',
        'tests/test_guest_fcntl.py', 'tests/build_guest_fcntl.py', 'tests/boot-cases.json', 'tools/pack_boot_cases.py')
    observer_paths += ('tests/native_guest_entry.py', 'tools/bootstrap_hia_kernel.py',
                       'compatibility/hia-kernel-toolchain-lock.json')
    observer_paths += ('arch/x86_64/vfs_guest_open_otrunc.inc.S', 'arch/x86_64/vfs_guest_open_otrunc_user.inc.S',
                       'tests/guest_open_otrunc_scenario.py', 'tests/build_guest_open_otrunc.py',
                       'tests/test_guest_open_otrunc.py', 'tests/test_guest_open_otrunc_native.py')
    if native_return is not None:
        from native_guest_return import INPUTS as RETURN_INPUTS
        observer_paths += RETURN_INPUTS
    report['inputs'] = {name: sha(Path(name).read_bytes()) for name in observer_paths}
    report['fixture_state'] = {f'{PREFIX}-{name}-state.bin': sha(Path('build', f'{PREFIX}-{name}-state.bin').read_bytes())
                               for name in ('initial', 'expected')}
    Path(f'build/{PREFIX}-build-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('compiler')
    parser.add_argument('--native-entry-compiler-dir', type=Path)
    parser.add_argument("--native-return-compiler-dir", type=Path)
    args = parser.parse_args()
    main(args.compiler, native_entry_compiler_dir=args.native_entry_compiler_dir,
         native_return_compiler_dir=args.native_return_compiler_dir)
