#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the native default-frame PIT owner through actual CPL3 IRQ returns."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests'), str(ROOT / 'tools')]
import default_task_authority_pit_v2_build_support as authority_build
import author_default_task_irq_observe as observe_build
import check_disk_init_boot_stack as stack
from test_guest_native_syscall_setup import compile_object
from virtio_blk_legacy_support import elf

FIXTURE = ROOT / 'tests/fixtures/default_task_pit_v2.S'
LINKER = ROOT / 'tests/fixtures/default_task_pit_v2.ld'
QEMU_SHA256 = 'd3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
SCHEMA = 'heptakernel.default-task-pit-v2-guest.v1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def identity(path):
    path = Path(path).resolve()
    data = path.read_bytes()
    return dict(path=str(path), bytes=len(data), sha256=sha(data))


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + '\n')


def command(directory, label, args, *, timeout=60):
    args = list(map(str, args))
    result = subprocess.run(args, capture_output=True, timeout=timeout)
    (directory / (label + '.stdout')).write_bytes(result.stdout)
    (directory / (label + '.stderr')).write_bytes(result.stderr)
    write_json(directory / (label + '.command.json'), dict(arguments=args,
        returncode=result.returncode))
    assert result.returncode == 0, (label, result.returncode, result.stderr.decode(errors='replace'))
    return result.stdout


def section_bytes(parsed, address, length):
    spans = [r for r in parsed['sections'].values()
             if r['address'] <= address and address + length <= r['address'] + r['size']
             and r['type'] != 8]
    assert len(spans) == 1, (address, length)
    row = spans[0]
    return row['data'][address-row['address']:address-row['address']+length]


def bind_objects(image, objects):
    """Bind all native object text, allowing only declared rel32 relocations."""
    parsed = elf(Path(image).read_bytes())
    bindings, spans = {}, []
    for name, row in objects.items():
        raw = Path(row['path']).read_bytes()
        assert sha(raw) == row['object_sha256']
        source = elf(raw)
        text = source['sections']['.text']
        exports = {n:r for n,r in source['symbols'].items()
                   if r['info'] == 18 and r['section'] == text['index']}
        assert exports
        bases = {parsed['symbols'][n]['value'] - r['value'] for n,r in exports.items()}
        assert len(bases) == 1
        base = bases.pop()
        wanted = bytearray(text['data'])
        calls = []
        rel = source['sections'].get('.rela.text', dict(size=0, data=b''))
        assert rel['size'] % 24 == 0
        for offset in range(0, rel['size'], 24):
            at, info, addend = struct.unpack_from('<QQq', rel['data'], offset)
            assert info & 0xffffffff == 4 and addend == -4
            assert wanted[at-1] == 0xe8 and wanted[at:at+4] == bytes(4)
            symbol = authority_build.elf(raw)['records'][info >> 32]
            assert symbol['section'] == 0
            target = parsed['symbols'][symbol['name']]['value']
            displacement = target + addend - base - at
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into('<i', wanted, at, displacement)
            calls.append(dict(offset=at, target=symbol['name'], address=target))
        assert section_bytes(parsed, base, len(wanted)) == wanted, name
        spans.append((base, base + len(wanted)))
        bindings[name] = dict(address=base, bytes=len(wanted), sha256=sha(wanted),
                              exports=sorted(exports), relocations=calls)
    spans.sort()
    assert all(a[1] <= b[0] for a,b in zip(spans, spans[1:]))
    assert sum(len(r['relocations']) for r in bindings.values()) == 4
    return bindings


def cases():
    return {
        'roundtrip': {'PIT_ROUNDS': 2},
        'repeated': {'PIT_ROUNDS': 16},
        'direction-flags': {'PIT_ROUNDS': 8, 'PIT_FLAGS': 0x602},
        'arithmetic-flags': {'PIT_ROUNDS': 8, 'PIT_FLAGS': 0xad7},
        'stack-boundary': {'PIT_ROUNDS': 8, 'PIT_USER_RSP': 0x40002008},
        'root-switch-control': {'PIT_ROUNDS': 2, 'PIT_BYPASS_ROOT_SWITCH': 1},
        'frame-return-control': {'PIT_ROUNDS': 2, 'PIT_RETURN_ORIGINAL_FRAME': 1},
    }


def prepare_objects(out, args):
    from tools import bootstrap_hia_kernel as kernel
    from tools import bootstrap_hia_user_frame as frame
    from tools import bootstrap_hia_irq_switch as switch
    native = json.loads(args.native_report.read_bytes())
    authority_build.verify(native)
    observed = json.loads(args.observe_report.read_bytes())
    observe_build.verify(observed)
    env = json.loads(args.compiler_map.read_bytes())
    kd = Path(env['HEPTA_KERNEL_COMPILER_DIR'])
    fd = Path(env['HEPTA_USER_FRAME_COMPILER_DIR'])
    qualifications = dict(kernel=kernel.validate_compiler(kd),
                          frame=frame.validate_compiler(fd),
                          irq=switch.validate_compiler(args.irq_compiler_dir))
    objects = {}
    directory = out / 'objects'
    directory.mkdir()
    for key in ('caller', 'raw_wait', 'terminal'):
        row = native[key]
        data = Path(row['path']).read_bytes()
        assert sha(data) == row['object_sha256']
        target = directory / (key + '.o')
        target.write_bytes(data)
        objects[key] = dict(path=str(target), object_sha256=sha(data),
                            source_sha256=row['source_sha256'])
    observations = directory / 'observe.o'
    command(directory, 'name-observer', ['objcopy', '--redefine-sym',
            'f0=native_irq_observe', observed['object']['path'], observations])
    assert elf(observations.read_bytes())['sections']['.text']['data'] == elf(
        Path(observed['object']['path']).read_bytes())['sections']['.text']['data']
    objects['observe'] = dict(path=str(observations), object_sha256=sha(observations.read_bytes()),
                              source_sha256=sha(observe_build.SOURCE.read_bytes()))
    specifications = (
        ('irq-switch', args.irq_compiler_dir, ROOT/'src/x86_native_irq_switch.hepta', 'native_irq_switch'),
        ('root-switch', kd, ROOT/'src/x86_cr3_switch.hepta', 'native_cr3_switch'),
        ('pic-init', kd, ROOT/'src/x86_pic_init.hepta', 'native_pic_init'),
        ('pic-eoi', kd, ROOT/'src/x86_pic_irq0_eoi.hepta', 'native_pic_eoi'),
        ('pit-arm', kd, ROOT/'src/x86_pit_channel0_arm.hepta', 'native_pit_arm'),
        ('enter', fd, ROOT/'src/x86_user_iret_frame.hepta', 'native_enter_user'),
    )
    for name, compiler, source, symbol in specifications:
        row = compile_object(compiler/'compiler-rebuilt-2', source.read_bytes(),
                             directory/name, alias=symbol)
        objects[name] = dict(path=row['object'], object_sha256=row['object_sha256'],
                            source_sha256=row['source_sha256'], compilation=row)
    return objects, qualifications


def measure_stacks(path, bindings, symbols):
    parsed = elf(Path(path).read_bytes())
    decoder = shutil.which('objdump')
    assert decoder
    instructions, spans = {}, []
    for name, row in bindings.items():
        if name in ('irq-switch', 'enter'):
            continue
        raw = section_bytes(parsed, row['address'], row['bytes'])
        instructions.update(stack.decode(raw, row['address'], decoder))
        spans.append((row['address'], row['address'] + row['bytes']))
    analyzer = stack.Analyzer(instructions, spans, symbols, -1, 262144)
    names = ('native_irq_observe', 'native_cr3_switch', 'native_pic_init',
             'native_pic_eoi', 'native_pit_arm', 'native_default_task_init',
             'native_default_task_selected_frame', 'native_default_task_pit_capture_v2')
    exports = {name: analyzer.function(symbols[name])['bytes'] for name in names}
    # Bind the callback prologue and epilogue to exact loaded bytes. Its body
    # has no additional RSP writes; all subject calls occur at the fixed debt.
    raw = section_bytes(parsed, symbols['irq_callback'],
                        symbols['terminal_observation'] - symbols['irq_callback'])
    decoded = stack.decode(raw, symbols['irq_callback'], decoder)
    ops = [(r.operation, r.operands) for r in decoded.values()]
    assert ops[:8] == [('push','rbp'), ('mov','rbp,rsp'), ('push','rbx'),
        ('push','r12'), ('push','r13'), ('push','r14'), ('push','r15'), ('sub','rsp,0x8')]
    assert ops[-8:] == [('add','rsp,0x8'), ('pop','r15'), ('pop','r14'),
        ('pop','r13'), ('pop','r12'), ('pop','rbx'), ('pop','rbp'), ('ret','')]
    assert not [r for r in ops[8:-8] if r[0] in ('push','pop','pushf','popf')
                or (r[1].split(',')[0] in stack.SP_NAMES and r[0] not in stack.READ_ONLY)]
    call_targets = [stack.direct_target(r) for r in decoded.values() if r.operation == 'call']
    assert set(call_targets) <= {symbols[n] for n in names}
    assert symbols['native_default_task_pit_capture_v2'] in call_targets
    assert symbols['native_default_task_selected_frame'] in call_targets
    maximum_call = max(exports[n] for n in names if symbols[n] in call_targets)
    irq = 160 + 8 + 56 + 8 + maximum_call
    boot = 8 + max(exports[n] for n in ('native_default_task_init',
        'native_default_task_selected_frame', 'native_pic_init', 'native_pit_arm'))
    capacities = {'boot':65536, 'fault':16384, 'syscall':262144, 'irq':262144}
    for name, size in capacities.items():
        assert symbols[name+'_top'] - symbols[name+'_stack'] == size
    assert 3*irq+4096 <= capacities['irq'] and 3*boot+4096 <= capacities['boot']
    return dict(exports=exports, boot_maximum_bytes=boot, irq_maximum_bytes=irq,
        boot_required_bytes=3*boot+4096, irq_required_bytes=3*irq+4096,
        capacities=capacities, multiplier=3, reserve=4096,
        callback_local_bytes=56, raw_frame_bytes=160, callback_return_bytes=8,
        fault_and_syscall_entries_not_executed=True, decoder=identity(decoder))


def build_image(out, name, defines, objects):
    directory = out/name
    directory.mkdir()
    obj, linked, image = (directory/n for n in ('transport.o','kernel.elf','multiboot.elf'))
    command(directory, 'assemble', ['gcc','-c','-m64','-nostdlib','-fno-pie',
        *(f'-D{k}={v:#x}' for k,v in defines.items()),'-o',obj,FIXTURE])
    assembly = command(directory, 'transport-disassembly', ['objdump','-d',obj]).decode()
    assert not re.search(r'\b(?:iretq|iretl|iret|sysretq|sysret|swapgs)\s*$', assembly, re.M)
    command(directory, 'link', ['ld','-nostdlib','-z','noexecstack',
        '-z','max-page-size=0x1000','-T',LINKER,'-o',linked,obj,
        *(r['path'] for r in objects.values())])
    assert not command(directory, 'undefined', ['nm','-u',linked]).strip()
    command(directory, 'multiboot', ['objcopy','-O','elf32-i386',linked,image])
    parsed = elf(linked.read_bytes())
    symbols = {k:r['value'] for k,r in parsed['symbols'].items()}
    bindings = bind_objects(linked, objects)
    assert bind_objects(image, objects) == bindings
    for section in ('.text','.rodata','.user','.data'):
        assert parsed['sections'][section]['data'] == elf(image.read_bytes())['sections'][section]['data']
    return dict(name=name, defines=defines, elf=identity(linked), image=identity(image),
        symbols=symbols, objects=objects, bindings=bindings,
        expected_config=section_bytes(parsed,symbols['task_config'],256).hex(),
        expected_initial_frames=section_bytes(parsed,symbols['initial_frames'],320).hex(),
        stack=measure_stacks(linked,bindings,symbols), transport=identity(obj))


def source_inputs():
    from tools import bootstrap_hia_kernel, bootstrap_hia_user_frame, bootstrap_hia_irq_switch
    import default_task_pit_guest_observer
    import test_x86_syscall_capture
    paths = set(authority_build.source_paths()) | set(observe_build.source_paths())
    paths |= {Path(__file__).resolve(), FIXTURE, LINKER,
              ROOT/'tests/default_task_pit_guest_observer.py'}
    for module in tuple(sys.modules.values()):
        name = getattr(module, '__file__', None)
        if name:
            path = Path(name).resolve()
            if ROOT in path.parents and 'build' not in path.relative_to(ROOT).parts and path.suffix == '.py':
                paths.add(path)
    for name in ('hia-irq-switch-toolchain-lock.json', 'x86-irq-switch-abi.json'):
        paths.add(ROOT/'compatibility'/name)
    for name in ('x86_native_irq_switch.hepta','x86_user_iret_frame.hepta',
                 'x86_cr3_switch.hepta','x86_pic_init.hepta','x86_pic_irq0_eoi.hepta',
                 'x86_pit_channel0_arm.hepta'):
        paths.add(ROOT/'src'/name)
    return {str(path.relative_to(ROOT)):identity(path) for path in sorted(paths)}


def control_check(name, raw, trace, image):
    from test_x86_syscall_capture import hardware_events
    import default_task_pit_guest_observer as observer
    assert raw.startswith(b'DPITV2\0\0')
    meta = struct.unpack_from('<8Q', raw, 8)
    events = hardware_events(trace)
    rows_at = 8+64+256+320+1408+32+104+64+8192+8192+36864
    if name == 'root-switch-control':
        assert meta[:5] == (0,1,2,0,(1<<64)-5), meta
        assert len(events) == 2 and all(e['vector'] == 32 and e['cpl'] == 3 for e in events)
        assert struct.unpack_from('<Q',raw,rows_at+16)[0] == 1
        assert struct.unpack_from('<Q',raw,rows_at+32)[0] == image['symbols']['pml40']
        assert struct.unpack_from('<Q',raw,rows_at+2048+16)[0] == (1<<64)-5
    else:
        assert name == 'frame-return-control' and meta[:5] == (1,2,2,0,0), meta
        assert len(events) == 3 and all(e['vector'] == 32 and e['cpl'] == 3 for e in events)
        assert struct.unpack_from('<Q',raw,rows_at+2048+8)[0] == 1
        assert raw[rows_at+2048+64:rows_at+2048+64+120] == bytes.fromhex(image['expected_initial_frames'])[:120]
    try:
        observer.check(raw, trace, image)
    except AssertionError as error:
        return dict(status='PASS', expected_control_detected=True, reason=str(error),
                    observed_irqs=len(events), positive_execution_credit=0)
    raise AssertionError('Independent observer accepted the incorrect transport')


def guest_arguments(directory, board, image, qemu):
    records = directory / (board + '.frames')
    trace = directory / (board + '.trace')
    return list(map(str, [qemu, '-accel', 'tcg', '-machine', board,
        '-cpu', 'qemu64', '-m', '64', '-nodefaults', '-display', 'none',
        '-serial', 'none', '-monitor', 'none', '-no-reboot',
        '-icount', 'shift=0,align=off,sleep=off',
        '-device', 'isa-debug-exit,iobase=0xf4,iosize=0x04',
        '-debugcon', 'file:' + str(records), '-kernel', image['image']['path'],
        '-d', 'int', '-D', trace]))


def observe(directory, board, image, qemu):
    import default_task_pit_guest_observer as observer
    records = directory / (board + '.frames')
    trace = directory / (board + '.trace')
    arguments = guest_arguments(directory, board, image, qemu)
    try:
        process = subprocess.run(arguments, capture_output=True, timeout=60)
    except subprocess.TimeoutExpired as error:
        (directory / (board + '.stdout')).write_bytes(error.stdout or b'')
        (directory / (board + '.stderr')).write_bytes(error.stderr or b'')
        write_json(directory / (board + '.process.json'),
                   dict(arguments=arguments, timeout=True))
        raise
    (directory / (board + '.stdout')).write_bytes(process.stdout)
    (directory / (board + '.stderr')).write_bytes(process.stderr)
    execution = dict(arguments=arguments, returncode=process.returncode)
    write_json(directory / (board + '.process.json'), execution)
    assert process.returncode == 33, (board, process.returncode, process.stderr.decode(errors='replace'))
    raw, trace_text = records.read_bytes(), trace.read_text()
    checks = (control_check(image['name'], raw, trace_text, image)
              if image['name'].endswith('-control') else observer.check(raw, trace_text, image))
    assert bind_objects(image['image']['path'], image['objects']) == image['bindings']
    return dict(name=image['name'], board=board, status='PASS', process=execution,
                frames=identity(records), trace=identity(trace), checks=checks,
                process_record=identity(directory/(board+'.process.json')),
                stdout=identity(directory/(board+'.stdout')),
                stderr=identity(directory/(board+'.stderr')))


def verify(report):
    import default_task_pit_guest_observer as observer
    assert report['schema'] == SCHEMA and report['status'] == 'PASS'
    assert report['source_inputs'] == source_inputs()
    for row in report['source_inputs'].values():
        assert identity(row['path']) == row
    for row in report['input_copies'].values():
        assert identity(row['path']) == row
    for row in report['tools'].values():
        assert identity(row['path']) == row
    assert report['tools']['qemu_binary']['sha256'] == QEMU_SHA256
    for name, image in report['images'].items():
        assert image['name'] == name and image['defines'] == cases()[name]
        for key in ('elf', 'image', 'transport'):
            assert identity(image[key]['path']) == image[key]
        parsed = elf(Path(image['elf']['path']).read_bytes())
        symbols = {key:row['value'] for key,row in parsed['symbols'].items()}
        assert symbols == image['symbols']
        assert section_bytes(parsed,symbols['task_config'],256).hex() == image['expected_config']
        assert section_bytes(parsed,symbols['initial_frames'],320).hex() == image['expected_initial_frames']
        assert bind_objects(image['elf']['path'], image['objects']) == image['bindings']
        assert bind_objects(image['image']['path'], image['objects']) == image['bindings']
        assert measure_stacks(image['elf']['path'], image['bindings'], image['symbols']) == image['stack']
    for row in report['executions']:
        assert row['status'] == 'PASS' and row['process']['returncode'] == 33
        for key in ('frames', 'trace', 'process_record', 'stdout', 'stderr'):
            assert identity(row[key]['path']) == row[key]
        image = report['images'][row['name']]
        directory = Path(image['image']['path']).parent
        assert row['process']['arguments'] == guest_arguments(directory,row['board'],image,
                                                             report['tools']['qemu_wrapper']['path'])
        assert json.loads(Path(row['process_record']['path']).read_bytes()) == row['process']
        assert row['frames']['path'] == str(directory/(row['board']+'.frames'))
        assert row['trace']['path'] == str(directory/(row['board']+'.trace'))
        raw = Path(row['frames']['path']).read_bytes()
        trace = Path(row['trace']['path']).read_text()
        check = (control_check(row['name'], raw, trace, image)
                 if row['name'].endswith('-control') else observer.check(raw, trace, image))
        assert check == row['checks']
    expected = {(name, board) for name in report['images'] for board in report['boards']}
    assert {(r['name'],r['board']) for r in report['executions']} == expected
    assert len(report['executions']) == len(expected)
    return dict(status='PASS', replayed_executions=len(expected), new_guest_executions=0,
                whole_native_object_bindings=True, source_inputs=len(report['source_inputs']))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report', type=Path)
    parser.add_argument('--observe-report', type=Path)
    parser.add_argument('--compiler-map', type=Path)
    parser.add_argument('--irq-compiler-dir', type=Path)
    parser.add_argument('--qemu', type=Path)
    parser.add_argument('--qemu-binary', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--case', action='append', choices=tuple(cases()))
    parser.add_argument('--board', action='append', choices=('pc','q35'))
    parser.add_argument('--verify', type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error('Assertions must remain enabled')
    if args.verify:
        print(json.dumps(verify(json.loads(args.verify.read_bytes())), sort_keys=True))
        return 0
    for key in ('native_report','observe_report','compiler_map','irq_compiler_dir',
                'qemu','qemu_binary','output'):
        value = getattr(args, key)
        if value is None:
            parser.error('--' + key.replace('_','-') + ' is required')
        setattr(args, key, value.resolve())
    assert identity(args.qemu_binary)['sha256'] == QEMU_SHA256
    out = args.output
    out.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', images={}, executions=[],
        boards=args.board or ['pc','q35'], scope='fixed two-root CPL3 PIT scheduling transport',
        default_runtime_adopted=False, full_linux_acceptance='HOLD')
    try:
        objects, qualification = prepare_objects(out, args)
        report['compiler_qualification'] = qualification
        report['tools'] = {name:identity(path) for name,path in
                           (('qemu_wrapper',args.qemu),('qemu_binary',args.qemu_binary))}
        report['source_inputs'] = source_inputs()
        inputs = out/'inputs'
        copies = {}
        for relative, row in report['source_inputs'].items():
            destination = inputs/relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(Path(row['path']).read_bytes())
            copies[relative] = identity(destination)
            assert copies[relative]['sha256'] == row['sha256']
        report['input_copies'] = copies
        selected = args.case or list(cases())
        assert len(selected) == len(set(selected))
        assert len(report['boards']) == len(set(report['boards']))
        for name in selected:
            image = build_image(out, name, cases()[name], objects)
            report['images'][name] = image
            write_json(out/'report.json', report)
            for board in report['boards']:
                row = observe(out/name, board, image, args.qemu)
                report['executions'].append(row)
                write_json(out/'report.json', report)
                print(name, board, 'PASS', flush=True)
        assert report['source_inputs'] == source_inputs()
        report['status'] = 'PASS'
        write_json(out/'report.json', report)
        print(json.dumps(verify(report), sort_keys=True), flush=True)
    except BaseException as error:
        report['status'] = 'FAIL'
        report['error'] = type(error).__name__ + ': ' + str(error)
        write_json(out/'report.json', report)
        raise
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

