#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run CRC16 HIA source against the complete retained Linux lookup table."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
import linux_crc16_v1_text as vm
MASK = (1 << 64) - 1
BAD = (-22) & MASK


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    started = time.monotonic_ns()
    report = dict(schema='heptakernel.native-linux-crc16-source-tests.v1',
        status='RUNNING', functional_groups_completed=[], checksum_calls=0,
        refusal_calls=0, empty_calls=0, admitted_data_bytes=0,
        native_HIA_calls=0, original_C_calls=0, compiler_calls=0, library_loads=0,
        source_model_only=True, full_linux_acceptance='HOLD')
    names = ['tools/author_linux_crc16_v1.py', 'tools/author_linux_bitmap_complement_dynamic_v2.py',
        'src/linux_crc16_v1.hepta', 'src/linux_crc16_v1.LICENSE',
        'compatibility/native-linux-crc16-v1-abi.json',
        'compatibility/native-linux-crc16-v1-linux-source-lock.json',
        'tests/linux_crc16_v1_text.py', 'tests/test_linux_crc16_v1_source.py',
        'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c',
        'tests/linux_reference/crc16_v1_locked/include/linux/crc16.h']

    def inputs():
        return {name: dict(bytes=len((ROOT/name).read_bytes()),
            sha256=hashlib.sha256((ROOT/name).read_bytes()).hexdigest()) for name in names}

    report['source_inputs'] = inputs()

    def checkpoint():
        (args.output/'report.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')

    checkpoint()

    def guard(event, arguments):
        if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in ('os.system','os.exec','os.fork','os.posix_spawn'):
            raise RuntimeError('Source model forbids native execution: '+event)

    sys.addaudithook(guard)
    try:
        original = (ROOT/'tests/linux_reference/crc16_v1_locked/lib/crc/crc16.c').read_text()
        table_text = original.split('static const u16 crc16_table[256] = {', 1)[1].split('};', 1)[0]
        table = tuple(int(token, 16) for token in re.findall(r'0x[0-9A-Fa-f]+', table_text))
        assert len(table) == 256 and all(0 <= value < 65536 for value in table)
        program = vm.parse((ROOT/'src/linux_crc16_v1.hepta').read_text())
        report['function_blocks'] = {name:len(fn['blocks']) for name,fn in program.items()}
        assert list(report['function_blocks'].values()) == [8]

        def reference(data, raw):
            crc = raw % 65536
            for byte in data:
                crc = (crc // 256) ^ table[(crc % 256) ^ byte]
            return crc

        def checksum(view, count, raw, wanted=None):
            before = bytes(view)
            admitted = count <= len(view)
            expected = reference(view[:count], raw) if admitted else BAD
            if wanted is not None:
                assert expected == wanted
            got = vm.run(program, vm.EXPORTS[0], view, count, raw)
            report['checksum_calls'] += 1
            report['refusal_calls'] += int(not admitted)
            report['empty_calls'] += int(count == 0)
            report['admitted_data_bytes'] += count if admitted else 0
            assert got['return'] == expected and bytes(view) == before and got['stores'] == []
            assert [at for name,at,value in got['loads']] == list(range(count if admitted else 0))
            assert got['block_visits'].get(vm.EXPORTS[0]+':bit',0) == (8*count if admitted else 0)
            assert got['active_frames_max'] == 1
            return got['return']

        for byte in range(256):
            assert checksum(bytes([byte]), 1, 0) == table[byte]
        report['functional_groups_completed'].append('all_256_original_table_entries_from_actual_HIA_text')
        for high in [0, 1, 127, 128, 255]:
            for low in range(256):
                crc = high*256 + low
                for byte in [0, 0x80, 0xFF]:
                    checksum(bytes([byte]), 1, (1 << 63) | crc)
        report['functional_groups_completed'].append('all_low_crc_bytes_with_five_high_bytes_and_three_input_bytes')
        for crc in [0, 1, 0x8000, 0xFFFF, 0x1234, 0xA55A, 0x5AA5]:
            for carrier in [0, 1 << 16, 1 << 32, 1 << 63, MASK & ~65535]:
                for data in [b'', b'\x00', b'\xFF', b'123456789', bytes(range(256))]:
                    checksum(data, len(data), carrier | crc)
        assert reference(b'123456789', 0) == 0xBB3D
        report['functional_groups_completed'].append('full_u64_crc_carriers_and_retained_original_table_check_value')
        for length in [0, 1, 7, 255, 256, 257, 1024]:
            owner = bytearray((i*37+19) % 256 for i in range(length+30))
            saved = bytes(owner)
            for offset in [0, 1, 13]:
                view = memoryview(owner)[offset:offset+length].toreadonly()
                for count in sorted({0, min(1,length), length}):
                    checksum(view, count, MASK)
                for count in [length+1, (1 << 32)+length, (1 << 63)+length, MASK]:
                    checksum(view, count, 0x10001)
            assert bytes(owner) == saved
        report['functional_groups_completed'].append('view_canaries_full_u64_counts_and_preaccess_refusals')
        owner = bytearray((i*73+11) % 256 for i in range(8193+32))
        saved = bytes(owner)
        whole = memoryview(owner)[16:16+8193].toreadonly()
        for initial in [0, 0xFFFF]:
            expected = checksum(whole, len(whole), initial)
            crc = initial
            for start, end in [(0,1), (1,255), (255,4097), (4097,8193)]:
                view = whole[start:end]
                crc = checksum(view, len(view), crc)
            assert crc == expected
        assert bytes(owner) == saved
        report['functional_groups_completed'].append('8193_byte_messages_with_four_part_continuation_and_stable_owner')
        for value in [True, False, -1, MASK+1, 1.0, '1']:
            for args_values in [(b'', value, 0), (b'', 0, value)]:
                before = dict(vm.COUNTERS)
                try:
                    vm.run(program, vm.EXPORTS[0], *args_values)
                except ValueError:
                    assert vm.COUNTERS == before
                else:
                    raise AssertionError('Non-exact u64 accepted')
        assert inputs() == report['source_inputs']
        assert vm.COUNTERS['loads'] == report['admitted_data_bytes']
        assert vm.COUNTERS['stores'] == vm.COUNTERS['internal_calls'] == 0
        report['functional_groups_completed'].append('exact_metadata_types_readonly_effects_and_unchanged_sources')
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        traceback.print_exc()
    finally:
        report['duration_monotonic_ns'] = time.monotonic_ns()-started
        report['interpreter_counters'] = dict(vm.COUNTERS)
        checkpoint()
    print(json.dumps({k:v for k,v in report.items() if k!='source_inputs'}, sort_keys=True))
    raise SystemExit(0 if report['status']=='PASS' else 1)


if __name__ == '__main__':
    main()
