#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual native PCI discovery, bridge/multifunction traversal and discovered-device DMA."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from net_ipv6_support import (ROOT, CORE_SHA, QUEUE_NAMES, BOOT, LINKER, sha, run,
    section, compile_subject, bind_text, validate_compiler)
from test_net_ipv6_qemu import run_peer
import test_net_arp as arp

DISCOVER = ROOT / 'src/x86_e1000_discover.hepta'
INITIALIZE = ROOT / 'src/x86_e1000_pci_discovered.hepta'
QUEUE = ROOT / 'src/net_e1000_discovered_queue.hepta'
OBSERVER = ROOT / 'tests/fixtures/net_discovered_pci_observer.S'
WORK, SIZE, SELECTOR = 0x500000, 784, 0x8000187C
BRIDGE = ('-device', 'pci-bridge,id=b1,addr=3,chassis_nr=1')
NESTED = (*BRIDGE, '-device', 'pci-bridge,id=b2,bus=b1,addr=1,chassis_nr=2')
# BDF expectations are only checked after execution; no address enters a source or image.
TOPOLOGIES = {
    'root3': ('e1000', 3, (), 0x80001800),
    'root4': ('e1000', 4, (), 0x80002000),
    'root30': ('e1000', '1e', (), 0x8000F000),
    'function1': ('e1000', '4.1', ('-device', 'pci-testdev,addr=4.0,multifunction=on'), 0x80002100),
    'function7': ('e1000', '4.7', ('-device', 'pci-testdev,addr=4.0,multifunction=on'), 0x80002700),
    'bridge': ('e1000', '4,bus=b1', BRIDGE, 0x80012000),
    'nested': ('e1000', '4,bus=b2', NESTED, 0x80022000),
    'absent': (None, 4, (), None),
    'wrong-device': ('rtl8139', 4, (), None),
    'multiple-root': ('e1000', 4, ('-device', 'e1000,addr=5,mac=52:54:00:12:34:57,romfile='), None),
    'multiple-functions': ('e1000', '4.1', ('-device', 'e1000,addr=4.0,multifunction=on,mac=52:54:00:12:34:57,romfile='), None),
    'multiple-buses': ('e1000', 4, (*BRIDGE, '-device', 'e1000,bus=b1,addr=4,mac=52:54:00:12:34:57,romfile='), None),
}


def changed(source, old, new):
    assert source.count(old) == 1, old
    return source.replace(old, new)


def mutants():
    source, init = DISCOVER.read_bytes(), INITIALIZE.read_bytes()
    return {
        'skip-high-slots': ('root30', 0, changed(source,
            b'b1_cap:u64 = const() {"value":32}', b'b1_cap:u64 = const() {"value":4}'), init),
        'skip-multifunction': ('function7', 0, changed(source,
            b'select(b1_multiple,b1_eight,b1_one)', b'select(b1_multiple,b1_one,b1_one)'), init),
        'skip-bridge': ('bridge', 0, changed(source,
            b'  b9_result:u64 = call(b9_work,b9_index,b9_target,b9_tail) {"function":"enqueue_bridge"}\n',
            b'  b9_result:u64 = int.cast(b9_tail) {"mode":"wrap"}\n'), init),
        'ignore-uniqueness': ('multiple-buses', -17, changed(source,
            b'compare.eq(b5_previous,b5_zero)', b'compare.eq(b5_previous,b5_previous)'), init),
        'ignore-if': ('root4', 0, changed(source,
            b'compare.eq(b0_active,b0_zero)', b'compare.eq(b0_active,b0_active)'), init),
        'ignore-workspace': ('root4', 0, changed(source,
            b'compare.eq(b1_work,b1_owner)', b'compare.eq(b1_work,b1_work)'), init),
        'omit-selector-restore': ('root4', 0, changed(source,
            b'  _ = x86.io.out32(b6_selector,b6_original)\n', b''), init),
        'omit-device-enable': ('nested', 0, source, changed(init,
            b'  b6_written:u64 = call(b6_command_at,b6_memory_master) {"function":"write16"}\n',
            b'  b6_written:u64 = const() {"value":0}\n')),
        'ignore-stale-bar': ('bridge', 0, source, changed(init,
            b'compare.eq(b4_current,b4_base)', b'compare.eq(b4_current,b4_current)')),
    }


def fault_source(kind):
    """Typed test setup, completed before any discovery snapshot; never a discovery answer."""
    address = 0x80001804 if kind == 'disabled-window' else 0x80001820 if kind == 'excluded-window' else 0x80001818
    width = 16 if kind == 'disabled-window' else 32
    if kind == 'bad-primary':
        operation = '  mask:u64 = const() {"value":4294967040}\n  kept:u64 = bit.and(old,mask)\n  one:u64 = const() {"value":1}\n  next:u64 = bit.or(kept,one)\n'
    elif kind == 'bad-subordinate':
        operation = '  mask:u64 = const() {"value":4278255615}\n  next:u64 = bit.and(old,mask)\n'
    elif kind == 'disabled-window':
        operation = '  mask:u64 = const() {"value":65533}\n  next:u64 = bit.and(old,mask)\n'
    elif kind == 'excluded-window':
        operation = '  next:u64 = const() {"value":4026593280}\n'
    else:
        raise AssertionError(kind)
    return (f'''hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf
exports(f0)
fn f0() -> (u64) effects(privilege,trap) entry(start)
block start()
  selector:u16 = const() {{"value":3320}}
  data:u16 = const() {{"value":3324}}
  saved:u64 = x86.io.in32(selector)
  at:u32 = const() {{"value":{address}}}
  _ = x86.io.out32(selector,at)
  old:u64 = x86.io.in{width}(data)
''' + operation + f'''  value:u{width} = int.cast(next) {{"mode":"wrap"}}
  _ = x86.io.out{width}(data,value)
  actual:u64 = x86.io.in{width}(data)
  okay:bool = compare.eq(actual,next)
  previous:u32 = int.cast(saved) {{"mode":"wrap"}}
  _ = x86.io.out32(selector,previous)
  zero:u64 = const() {{"value":0}}
  error:u64 = const() {{"value":18446744073709551611}}
  result:u64 = select(okay,zero,error)
  ret(result)
end
''').encode()


def build(directory, discovery, initializer, queue, protocol, *, expected=0, fault=None):
    directory.mkdir(parents=True, exist_ok=False)
    transport, observer, elf, image = (directory / name for name in ('transport.o', 'observer.o', 'guest.elf', 'guest32.elf'))
    flags = ['-DHEPTAKERNEL_NATIVE_E1000_DISCOVERY', '-DNET_PROTOCOL_ENTRY=net_arp_reply',
             '-DNET_MIN_REPLY=60', '-DNET_FRAME_COUNT=' + str(arp.FRAMES)]
    if expected:
        flags += ['-DHEPTAKERNEL_NATIVE_PCI_STOP']
    run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', *flags, BOOT, '-o', transport])
    run(['cc', '-m64', '-c', '-nostdlib', '-fno-pie', '-DNATIVE_DISCOVERY_EXPECT=' + str(expected),
         *(['-DNATIVE_DISCOVERY_FAULT'] if fault is not None else []), OBSERVER, '-o', observer])
    disassembly = run(['objdump', '-d', transport]).decode()
    (directory / 'transport.disassembly.txt').write_text(disassembly)
    assert not re.search(r'\bout\s+%[a-z]+,\(?%dx\)?', disassembly)
    subjects = [discovery, initializer, queue, protocol, *([fault] if fault is not None else [])]
    run(['ld', '-nostdlib', '-z', 'noexecstack', '-z', 'max-page-size=0x1000', '-T', LINKER,
         '-o', elf, transport, observer, *(subject['path'] for subject in subjects)])
    assert not run(['nm', '-u', elf]).strip()
    run(['objcopy', '-O', 'elf32-i386', elf, image])
    assert section(elf, directory / 'elf.text') == section(image, directory / 'image.text')
    return image, {'image_sha256': sha(image.read_bytes()), 'elf_sha256': sha(elf.read_bytes()),
                   'transport_object_sha256': sha(transport.read_bytes()),
                   'observer_object_sha256': sha(observer.read_bytes()),
                   'native_text': bind_text(elf, subjects, directory),
                   'transport_has_no_dx_output': True}


def topology_oracle(config):
    """Walk independently captured configuration, never used to construct guest inputs."""
    queue, seen, candidates = [(0, 255, 0xC0000000, 0xFFFFFFFF, 0)], {0}, []
    for index, (bus, upper, low, high, _) in enumerate(queue):
        for device in range(32):
            first = 0x80000000 | bus << 16 | device << 11
            fn0 = config.get(first)
            if fn0 is None:
                continue
            for function in range(8 if fn0[14] & 128 else 1):
                target = first | function << 8
                row = config.get(target)
                if row is None:
                    continue
                identity, = struct.unpack_from('<I', row)
                class_code = int.from_bytes(row[9:12], 'little')
                kind = row[14] & 127
                if identity == 0x100E8086:
                    bar, = struct.unpack_from('<I', row, 16)
                    assert kind == 0 and class_code == 0x020000
                    assert 0xC0000000 <= bar <= 0xFFE00000 and bar % 0x20000 == 0
                    assert low <= bar and bar + 0x1FFFF <= high
                    candidates.append((target, bar, index))
                elif kind == 1 or class_code == 0x060400:
                    assert kind == 1 and class_code == 0x060400
                    primary, secondary, subordinate = row[24:27]
                    assert primary == bus and bus < secondary <= subordinate <= upper
                    assert secondary not in seen and len(queue) < 32
                    command, = struct.unpack_from('<H', row, 4)
                    assert command & 2
                    begin, end = struct.unpack_from('<HH', row, 32)
                    lower = max(low, (begin & 0xFFF0) << 16)
                    higher = min(high, ((end & 0xFFF0) << 16) | 0xFFFFF)
                    assert lower <= higher
                    seen.add(secondary)
                    queue.append((secondary, subordinate, lower, higher, target))
    return queue, candidates


def expected_workspace(config):
    queue, found = topology_oracle(config)
    assert len(found) == 1, found
    result = bytearray(SIZE)
    struct.pack_into('<III', result, 0, *found[0])
    for index, (bus, upper, low, high, parent) in enumerate(queue):
        result[16 + bus] = 1
        struct.pack_into('<BB2xIII', result, 272 + 16 * index, bus, upper, low, high, parent)
    return bytes(result), queue, found[0]


def observe(path, expected, target):
    raw = path.read_bytes()
    assert raw[:4] == b'PCD1', raw[:32]
    offset, rows, previous, discovered = 4, [], None, None
    def snapshot():
        nonlocal offset
        result = {}
        for index in range(1024):
            present = raw[offset]
            offset += 1
            assert present in (0, 1)
            if present:
                row = raw[offset:offset + 256]
                assert len(row) == 256 and row[:2] != b'\xff\xff'
                result[0x80000000 | index << 8] = row
                offset += 256
        return result
    while offset < len(raw):
        number, enabled, wanted, actual, before_flags, after_flags, before_cf8, after_cf8, arg1, arg2, verdict, reserved = struct.unpack_from('<IIqqQQIIQQII', raw, offset)
        offset += 72
        guarded = raw[offset:offset + SIZE + 32]
        offset += SIZE + 32
        work = guarded[16:-16]
        before, after = snapshot(), snapshot()
        assert number == len(rows) + 1 <= (5 if expected else 13)
        assert reserved == 0 and enabled == int(number in (1, 6))
        if number <= 5:
            wanted_values = {1: (WORK, SIZE, -16), 2: (WORK + 4, SIZE, -22),
                             3: (WORK, SIZE - 1, -22), 4: (WORK, SIZE + 1, -22), 5: (WORK, SIZE, expected)}
            assert (arg1, arg2, wanted) == wanted_values[number]
        else:
            assert discovered is not None
            bdf, base, _ = struct.unpack_from('<III', discovered)
            values = {6: (bdf, base, -16), 7: (bdf ^ 1, base, -22),
                      8: (bdf ^ 0x100000000, base, -22), 9: (bdf, base ^ 1, -22),
                      10: (bdf, base ^ 0x100000000, -22), 11: (bdf, base ^ 0x20000, -116),
                      12: (bdf, base, 0), 13: (bdf, base, 0)}
            assert (arg1, arg2, wanted) == values[number]
        assert before_flags & 512 == enabled * 512
        assert before_cf8 == SELECTOR
        if previous is not None:
            assert before == previous, 'configuration changed between native calls'
        previous = after
        permitted = dict(before)
        if number >= 12:
            selected, = struct.unpack_from('<I', work)
            assert selected in permitted
            permitted[selected] = permitted[selected][:4] + b'\x06\0' + permitted[selected][6:]
        guest_errors = []
        if actual != wanted:
            guest_errors.append('return-code')
        if (before_flags ^ after_flags) & 512:
            guest_errors.append('IF-changed')
        if before_cf8 != after_cf8:
            guest_errors.append('selector-changed')
        if after != permitted:
            guest_errors.append('configuration-footprint')
        if guarded[:16] != b'\xa5' * 16 or guarded[-16:] != b'\xa5' * 16:
            guest_errors.append('workspace-canary')
        if number < 5 and work != b'\xa5' * SIZE:
            guest_errors.append('workspace-changed-on-admission-refusal')
        assert verdict == bool(guest_errors), (number, verdict, guest_errors)
        errors = list(guest_errors)
        witness = None
        if number == 5 and actual == 0 and expected == 0:
            required, tree, selected = expected_workspace(before)
            if work != required:
                errors.append('discovery-witness')
            if selected[0] != target:
                errors.append('selected-BDF')
            witness = {'buses': tree, 'selected_target': selected[0], 'selected_bar': selected[1],
                       'expected_workspace_sha256': sha(required)}
            discovered = work
        elif number == 5 and actual != 0 and work[:16] != bytes(16):
            errors.append('failed-discovery-published-a-context')
        elif number > 5 and work != discovered:
            errors.append('initializer-changed-discovery')
        rows.append({'call': number, 'expected_result': wanted, 'actual_result': actual,
                     'interrupts_enabled': enabled, 'flags_before': before_flags, 'flags_after': after_flags,
                     'selector_before': before_cf8, 'selector_after': after_cf8, 'arguments': [arg1, arg2],
                     'workspace_hex': work.hex(), 'configuration_before': {hex(k): v.hex() for k, v in before.items()},
                     'configuration_after': {hex(k): v.hex() for k, v in after.items()},
                     'mismatches': errors, 'witness': witness})
    assert offset == len(raw) and rows
    return {'raw_sha256': sha(raw), 'bytes': len(raw), 'expected_calls': 5 if expected else 13,
            'calls': rows, 'mismatches': sum(bool(row['mismatches']) for row in rows)}


def run_case(qemu, image, machine, directory, topology, expected, detected):
    directory.mkdir()
    model, address, before, target = TOPOLOGIES[topology]
    receipt = directory / 'configuration.bin'
    row = run_peer(qemu, image, machine, directory, traffic_factory=arp.traffic,
                   response_oracle=arp.oracle, device_model=model, device_address=address,
                   before_device_args=before, extra_args=('-chardev', 'file,id=discovery,path=' + str(receipt),
                       '-device', 'isa-debugcon,iobase=0xea,chardev=discovery'))
    assert not row['timed_out'], 'timeouts are failures'
    row['pci'] = observe(receipt, expected, target)
    (directory / 'observation.json').write_text(json.dumps(row, indent=2, sort_keys=True) + '\n')
    if detected:
        assert row['exit'] == 35 and row['pci']['mismatches'] > 0, (topology, row['serial'], row['pci'])
    else:
        assert row['exit'] == 33 and row['pci']['mismatches'] == 0, (topology, row['serial'], row['pci'])
        assert len(row['pci']['calls']) == row['pci']['expected_calls']
    if expected or detected:
        assert row['fully_sent_frames'] == row['received_frames'] == 0
        assert row['seed_after_guest_ready'] is None
    else:
        assert row['fully_sent_frames'] == row['completed_RX_frames'] == arp.FRAMES
        assert row['received_frames'] == row['matching_frames'] == arp.PAIRS + 1
        assert row['serial'][9:] == 'R.' + 'd.' * arp.PAIRS + 'P'
        assert row['seed_after_guest_ready'] is not None
    assert row['truncated_wire_bytes'] == 0
    row['status'] = 'PASS'
    return row


def inspect(discovery, initializer, directory):
    receipts = {}
    for name, subject in (('discovery', discovery), ('initialization', initializer)):
        assembly = run(['objdump', '-d', subject['path']]).decode()
        (directory / (name + '.disassembly.txt')).write_text(assembly)
        out16 = len(re.findall(r'\bout\s+%ax,\(?%dx\)?', assembly))
        out32 = len(re.findall(r'\bout\s+%eax,\(?%dx\)?', assembly))
        assert out16 == (0 if name == 'discovery' else 1)
        assert out32 == (2 if name == 'discovery' else 4)
        assert not re.search(r'\b(?:cli|sti)\b', assembly)
        receipts[name] = {'out16': out16, 'out32': out32, 'no_cli_or_sti': True}
    return receipts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core-compiler', required=True, type=Path)
    parser.add_argument('--compiler-dir', required=True, type=Path)
    parser.add_argument('--qemu', required=True)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--smoke', action='store_true')
    args = parser.parse_args()
    out, core, compiler_dir = args.output.resolve(), args.core_compiler.resolve(), args.compiler_dir.resolve()
    out.mkdir(parents=True, exist_ok=False)
    assert sha(core.read_bytes()) == CORE_SHA
    compiler = compiler_dir / 'compiler-rebuilt-2'
    paths = (DISCOVER, INITIALIZE, QUEUE, OBSERVER, BOOT, LINKER,
             ROOT / 'src/net_e1000_split_queue.hepta', ROOT / 'src/net_ethernet_arp.hepta',
             ROOT / 'tests/net_ipv6_support.py', ROOT / 'tests/test_net_ipv6_qemu.py',
             ROOT / 'tests/test_net_arp.py', ROOT / 'tests/net_arp_support.py',
             ROOT / 'tools/bootstrap_hia_kernel.py', ROOT / 'compatibility/hia-kernel-toolchain-lock.json',
             ROOT / 'tools/net_native_pci.mk',
             Path(__file__).resolve())
    identities = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in paths}
    report = {'schema': 'heptakernel.discovered-e1000-pci.v1', 'status': 'FAIL',
              'full_linux_acceptance': 'HOLD', 'source_sha256': identities, 'device_cases': []}
    try:
        report['kernel_compiler'] = validate_compiler(compiler_dir)
        report['core_compiler_sha256'] = CORE_SHA
        report['kernel_compiler_sha256'] = sha(compiler.read_bytes())
        report['qemu'] = run([args.qemu, '--version']).decode().splitlines()[0]
        def subject(name, source, symbol):
            return compile_subject(compiler, source, out / name, {'f0': symbol})
        discovery = subject('discovery', DISCOVER.read_bytes(), 'native_e1000_discover')
        initializer = subject('initializer', INITIALIZE.read_bytes(), 'native_discovered_pci')
        report['instructions'] = inspect(discovery, initializer, out)
        queue = compile_subject(compiler, QUEUE.read_bytes(), out / 'queue', QUEUE_NAMES)
        protocol = compile_subject(core, (ROOT / 'src/net_ethernet_arp.hepta').read_bytes(), out / 'arp', {'f0': 'net_arp_reply'})
        # One exact original image must discover every positive placement by itself.
        image, binding = build(out / 'native-image', discovery, initializer, queue, protocol)
        cases = [(name, name, image, binding, 0, False) for name in list(TOPOLOGIES)[:7]]
        if not args.smoke:
            for name in list(TOPOLOGIES)[7:]:
                expected = -17 if name.startswith('multiple-') else -19
                built, identity = build(out / (name + '-image'), discovery, initializer, queue, protocol, expected=expected)
                cases.append((name, name, built, identity, expected, False))
            for name in ('bad-primary', 'bad-subordinate', 'disabled-window', 'excluded-window'):
                expected = -71 if name.startswith('bad-') else -19
                fault = subject(name + '-fault', fault_source(name), 'native_discovery_fault')
                built, identity = build(out / (name + '-image'), discovery, initializer, queue, protocol, expected=expected, fault=fault)
                cases.append((name, 'bridge', built, identity, expected, False))
            for name, (topology, expected, dsource, isource) in mutants().items():
                d = subject(name + '-discovery', dsource, 'native_e1000_discover')
                i = subject(name + '-initializer', isource, 'native_discovered_pci')
                built, identity = build(out / (name + '-image'), d, i, queue, protocol, expected=expected)
                cases.append((name, topology, built, identity, expected, True))
        for name, topology, image, binding, expected, detected in cases:
            for machine in ('pc', 'q35'):
                row = {'case': name, 'topology': topology, 'expected': expected, 'mutant': detected,
                       **binding, 'status': 'FAIL'}
                report['device_cases'].append(row)
                row.update(run_case(args.qemu, image, machine, out / (name + '-' + machine), topology, expected, detected))
                assert sha(image.read_bytes()) == binding['image_sha256']
                print(name, machine, 'PASS', flush=True)
        for path, digest in identities.items():
            assert sha((ROOT / path).read_bytes()) == digest, path
        assert sha(core.read_bytes()) == CORE_SHA
        assert sha(compiler.read_bytes()) == report['kernel_compiler_sha256']
        positives = [row for row in report['device_cases'] if row['case'] in list(TOPOLOGIES)[:7]]
        assert len({row['image_sha256'] for row in positives}) == 1
        report['summary'] = {'device_executions': len(report['device_cases']),
            'original_positive_image_sha256': positives[0]['image_sha256'],
            'original_topologies_sharing_one_image': 7,
            'observed_native_calls': sum(len(row['pci']['calls']) for row in report['device_cases']),
            'external_frames_sent': sum(row['fully_sent_frames'] for row in report['device_cases']),
            'external_replies_matched': sum(row['matching_frames'] for row in report['device_cases'])}
        report['status'] = 'PASS'
    finally:
        (out / 'report.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'status': report['status'], **report['summary']}))


if __name__ == '__main__':
    main()
