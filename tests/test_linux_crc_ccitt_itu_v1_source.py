#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check all four new HIA texts against both exact original Linux CRC tables."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'tests'))
import linux_crc_ccitt_itu_v1_text as vm
MASK = (1 << 64)-1
BAD = (-22) & MASK

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    args.output.mkdir(mode=0o700)
    began = time.monotonic_ns()
    report = dict(schema='heptakernel.native-linux-crc-ccitt-itu-source-tests.v1',
        status='RUNNING', functional_groups_completed=[], bulk_calls=0, byte_calls=0,
        refusal_calls=0, empty_calls=0, admitted_data_bytes=0,
        native_HIA_calls=0, original_C_calls=0, compiler_calls=0, library_loads=0,
        source_model_only=True, full_linux_acceptance='HOLD')
    names = ['tools/author_linux_crc_ccitt_itu_v1.py', 'tools/author_linux_bitmap_complement_dynamic_v2.py',
        'src/linux_crc_ccitt_itu_v1.hepta', 'src/linux_crc_ccitt_itu_v1.LICENSE',
        'compatibility/native-linux-crc-ccitt-itu-v1-abi.json',
        'compatibility/native-linux-crc-ccitt-itu-v1-linux-source-lock.json',
        'tests/linux_crc_ccitt_itu_v1_text.py', 'tests/test_linux_crc_ccitt_itu_v1_source.py']
    names += ['tests/linux_reference/crc_ccitt_itu_v1_locked/'+path for path in
              ['lib/crc/crc-ccitt.c', 'lib/crc/crc-itu-t.c',
               'include/linux/crc-ccitt.h', 'include/linux/crc-itu-t.h']]
    def inputs():
        return {name:dict(bytes=len((ROOT/name).read_bytes()),
                         sha256=hashlib.sha256((ROOT/name).read_bytes()).hexdigest()) for name in names}
    report['source_inputs'] = inputs()
    def checkpoint():
        (args.output/'report.json').write_text(json.dumps(report, sort_keys=True, indent=2)+'\n')
    checkpoint()
    def guard(event, arguments):
        if event.startswith(('subprocess.', 'ctypes.', 'socket.')) or event in ('os.system', 'os.exec', 'os.fork', 'os.posix_spawn'):
            raise RuntimeError('Source model forbids native execution: '+event)
    sys.addaudithook(guard)
    try:
        tables = {}
        for profile, filename, declaration in [('ccitt', 'crc-ccitt.c', 'u16 const'),
                                               ('itu_t', 'crc-itu-t.c', 'const u16')]:
            text = (ROOT/'tests/linux_reference/crc_ccitt_itu_v1_locked/lib/crc'/filename).read_text()
            table_text = text.split(declaration+' crc_'+profile+'_table[256] = {', 1)[1].split('};', 1)[0]
            tables[profile] = tuple(int(x, 16) for x in re.findall(r'0x[0-9A-Fa-f]+', table_text))
            assert len(tables[profile]) == 256
        program = vm.parse((ROOT/'src/linux_crc_ccitt_itu_v1.hepta').read_text())
        report['function_blocks'] = {name:len(fn['blocks']) for name,fn in program.items()}
        assert list(report['function_blocks'].values()) == [8, 3, 8, 3]
        def reference(profile, data, raw):
            crc = raw % 65536
            for byte in data:
                if profile == 'ccitt':
                    crc = (crc // 256) ^ tables[profile][(crc % 256) ^ byte]
                else:
                    crc = ((crc * 256) ^ tables[profile][(crc // 256) ^ byte]) % 65536
            return crc
        def bulk(profile, view, count, raw):
            before = bytes(view)
            admitted = count <= len(view)
            expected = reference(profile, view[:count], raw) if admitted else BAD
            entry = 'native_linux_crc_'+profile+'_v1'
            got = vm.run(program, entry, view, count, raw)
            report['bulk_calls'] += 1
            report['refusal_calls'] += int(not admitted)
            report['empty_calls'] += int(count == 0)
            report['admitted_data_bytes'] += count if admitted else 0
            assert got['return'] == expected and bytes(view) == before and got['stores'] == []
            assert [offset for _,offset,_ in got['loads']] == list(range(count if admitted else 0))
            assert got['block_visits'].get(entry+':bit', 0) == (8*count if admitted else 0)
            assert got['active_frames_max'] == 1
            return got['return']
        def byte_update(profile, raw, raw_byte):
            entry = 'native_linux_crc_'+profile+'_byte_v1'
            got = vm.run(program, entry, raw, raw_byte)
            report['byte_calls'] += 1
            assert got['return'] == reference(profile, bytes([raw_byte % 256]), raw)
            assert got['loads'] == got['stores'] == []
            assert got['block_visits'][entry+':bit'] == 8 and got['active_frames_max'] == 1
            return got['return']
        for profile in tables:
            for byte in range(256):
                assert bulk(profile, bytes([byte]), 1, 0) == tables[profile][byte]
                assert byte_update(profile, 0, byte) == tables[profile][byte]
        report['functional_groups_completed'].append('all_512_original_table_entries_through_both_bulk_and_byte_HIA_texts')
        for profile in tables:
            for high in [0, 1, 127, 128, 255]:
                for low in range(256):
                    raw = (1 << 63) | high*256 | low
                    for byte in [0, 128, 255]:
                        assert bulk(profile, bytes([byte]), 1, raw) == byte_update(profile, raw, (1 << 63)|byte)
        report['functional_groups_completed'].append('all_low_crc_bytes_and_five_high_bytes_across_both_bit_directions')
        for profile in tables:
            for crc in [0, 1, 0x8000, 0xFFFF, 0x1234, 0xA55A, 0x5AA5]:
                for carrier in [0, 1 << 16, 1 << 32, 1 << 63, MASK & ~65535]:
                    for data in [b'', b'\0', b'\xff', b'123456789', bytes(range(256))]:
                        bulk(profile, data, len(data), carrier|crc)
                    for byte in [0, 1, 127, 128, 255]:
                        byte_update(profile, carrier|crc, (MASK & ~255)|byte)
        assert reference('ccitt', b'123456789', 0) == 0x2189
        assert reference('itu_t', b'123456789', 0) == 0x31C3
        report['functional_groups_completed'].append('full_u64_crc_and_byte_carriers_with_direction_specific_check_values')
        for profile in tables:
            for length in [0, 1, 7, 255, 256, 257, 1024]:
                owner = bytearray((i*37+19) % 256 for i in range(length+30))
                saved = bytes(owner)
                for offset in [0, 1, 13]:
                    view = memoryview(owner)[offset:offset+length].toreadonly()
                    for count in sorted({0, min(1, length), length}):
                        bulk(profile, view, count, MASK)
                    for count in [length+1, (1 << 32)+length, (1 << 63)+length, MASK]:
                        bulk(profile, view, count, 0x10001)
                assert bytes(owner) == saved
        report['functional_groups_completed'].append('complete_owner_canaries_full_u64_extents_and_preaccess_refusal')
        owner = bytearray((i*73+11) % 256 for i in range(8193+32))
        saved = bytes(owner)
        whole = memoryview(owner)[16:16+8193].toreadonly()
        for profile in tables:
            for initial in [0, 0xFFFF]:
                expected = bulk(profile, whole, len(whole), initial)
                crc = initial
                for start, end in [(0, 1), (1, 255), (255, 4097), (4097, 8193)]:
                    crc = bulk(profile, whole[start:end], end-start, crc)
                assert crc == expected
                scalar_crc = initial
                for byte in whole[:257]:
                    scalar_crc = byte_update(profile, scalar_crc, byte)
                assert scalar_crc == bulk(profile, whole[:257], 257, initial)
        assert bytes(owner) == saved
        report['functional_groups_completed'].append('8193_byte_retained_owners_four_part_continuation_and_scalar_bulk_composition')
        for entry in vm.EXPORTS:
            for bad in [True, False, -1, MASK+1, 1.0, '1']:
                for arguments in ([(bad, 0), (0, bad)] if entry.endswith('_byte_v1') else [(b'', bad, 0), (b'', 0, bad)]):
                    before = dict(vm.COUNTERS)
                    try:
                        vm.run(program, entry, *arguments)
                    except ValueError:
                        assert vm.COUNTERS == before
                    else:
                        raise AssertionError('Non-exact u64 accepted')
        assert inputs() == report['source_inputs']
        assert vm.COUNTERS['calls'] == report['bulk_calls']+report['byte_calls']
        assert vm.COUNTERS['loads'] == report['admitted_data_bytes']
        assert vm.COUNTERS['stores'] == vm.COUNTERS['internal_calls'] == 0
        report['functional_groups_completed'].append('exact_metadata_types_call_free_readonly_effects_and_unchanged_inputs')
        report['status'] = 'PASS'
    except BaseException as error:
        report.update(status='FAIL', error=repr(error))
        traceback.print_exc()
    finally:
        report['duration_monotonic_ns'] = time.monotonic_ns()-began
        report['interpreter_counters'] = dict(vm.COUNTERS)
        checkpoint()
    print(json.dumps({k:v for k,v in report.items() if k != 'source_inputs'}, sort_keys=True))
    raise SystemExit(0 if report['status'] == 'PASS' else 1)

if __name__ == '__main__':
    main()
