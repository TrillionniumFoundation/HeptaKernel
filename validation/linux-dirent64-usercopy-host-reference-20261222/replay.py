#!/usr/bin/env python3
"""Pure replay of retained Linux observations; no syscall, ctypes, or child process."""
import hashlib
import json
import lzma
import math
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parent
R2 = ROOT / 'campaign-r2'

def digest(data):
    return {'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}

def parse_records(raw, count):
    records = []
    offset = 0
    while offset < count:
        inode, cookie, reclen, dtype = struct.unpack_from('<QqHB', raw, offset)
        assert reclen >= 24 and reclen % 8 == 0 and offset + reclen <= count
        end = raw.index(bytes([0]), offset + 19, offset + reclen)
        records.append({'offset': offset, 'inode': inode, 'next_cookie': cookie,
                        'reclen': reclen, 'dtype': dtype,
                        'name_hex': raw[offset + 19:end].hex(), 'meaningful_end': end + 1})
        offset += reclen
    assert offset == count
    return records

def ordered_model(entries, first_cookie, end_cookie, writable, request_count):
    """Model only this recorded host's contiguous writable-prefix cases.

    The initial live cookie and the entry inode/name/cookie sequence are calibrated
    from the baseline and the zero-prefix observation. Whole scalar stores either
    fit or fault in the observed cases. This is not an architecture-wide partial
    scalar-store theorem or a concurrent mapping-change model.
    """
    data = bytearray([0xa5] * 8192)
    origin = 4096 - writable if writable <= 4096 else 0
    capacity = request_count & 0xffffffff
    emitted = 0
    previous = None
    position = first_cookie
    failure = -22

    def put(relative, payload):
        if relative < 0 or relative + len(payload) > writable:
            return False
        data[origin + relative:origin + relative + len(payload)] = payload
        return True

    for index, entry in enumerate(entries):
        position = first_cookie if index == 0 else entries[index - 1]['next_cookie']
        offset = entry['offset']
        if entry['reclen'] > capacity - emitted:
            break
        name = bytes.fromhex(entry['name_hex'])
        preceding = offset if previous is None else previous
        stores = [(preceding + 8, struct.pack('<q', position)),
                  (offset, struct.pack('<Q', entry['inode'])),
                  (offset + 16, struct.pack('<H', entry['reclen'])),
                  (offset + 18, bytes([entry['dtype']])),
                  (offset + 19 + len(name), bytes([0])),
                  (offset + 19, name)]
        failure = -14
        if not all(put(address, value) for address, value in stores):
            break
        emitted += entry['reclen']
        previous = offset
    else:
        position = end_cookie
        failure = 0
    if previous is not None:
        result = emitted if put(previous + 8, struct.pack('<q', position)) else -14
    else:
        result = failure
    return result, position, bytes(data), origin

def main():
    raw = (R2 / 'raw-observations.jsonl').read_bytes()
    packed = (R2 / 'observations.jsonl.xz').read_bytes()
    assert digest(raw) == {'bytes': 927342, 'sha256': '002855e0c3503275c56af51e9fcd15b79bb6f3349ad771e6982ba336ab025bd4'}
    assert lzma.decompress(packed) == raw
    rows = [json.loads(line) for line in raw.splitlines()]
    report_raw = (R2 / 'report.json').read_bytes()
    report = json.loads(report_raw)
    receipt = json.loads((R2 / 'execution-receipt.json').read_bytes())
    assert len(rows) == report['records'] == report['actual_linux_getdents64_calls'] == receipt['actual_linux_getdents64_calls'] == 55
    assert receipt['status'] == report['status'] == 'PASS' and receipt['retained_observation_rows'] == 55
    assert receipt['raw_journal_sha256'] == digest(raw)['sha256'] and receipt['raw_journal_bytes'] == len(raw)
    assert report['journal']['decompressed_sha256'] == digest(raw)['sha256']
    assert report['journal']['decompressed_bytes'] == len(raw)
    assert report['journal']['sha256'] == digest(packed)['sha256'] and report['journal']['bytes'] == len(packed)
    assert report['source']['sha256'] == digest((ROOT / 'collect-r2.py').read_bytes())['sha256']
    assert report['source']['bytes'] == len((ROOT / 'collect-r2.py').read_bytes())
    process = json.loads((ROOT / 'r2.process.json').read_bytes())
    assert process['exit_code'] == 0 and process['seconds'] > 0
    for stream in ('stdout', 'stderr'):
        d = digest((ROOT / ('r2.' + stream)).read_bytes())
        assert process[stream + '_bytes'] == d['bytes'] and process[stream + '_sha256'] == d['sha256']
    terminal = json.loads((ROOT / 'r2.stdout').read_bytes())
    assert terminal['actual_getdents64_calls'] == 55 and terminal['status'] == 'PASS'
    assert terminal['report']['sha256'] == digest(report_raw)['sha256']
    assert terminal['report']['bytes'] == len(report_raw)
    initial = bytes([0xa5]) * 8192
    assert bytes.fromhex(report['initial_mapping_hex']) == initial
    assert rows[0]['case'] == 'baseline'
    entries = parse_records(bytes.fromhex(rows[0]['mapping_after_hex']), rows[0]['actual_return'])
    assert entries == report['baseline_records'] == rows[0]['parsed_records'] and len(entries) == 5
    assert {bytes.fromhex(r['name_hex']) for r in entries} == {b'.', b'..', b'a', b'seventeen_chars_x', b'n' * 255}
    first_cookie = next(r['position_after'] for r in rows if r['case'] == 'fault-prefix-0')
    end_cookie = rows[0]['position_after']
    expected_prefixes = sorted(set([0,1,7,8,9,15,16,17,18,19,20,21,22,23,24,25,31,40,44,45,47,48,49,63,64,80,280,4096] +
                                   [r['meaningful_end'] + d for r in entries for d in (-1,0,1)]))
    assert len(expected_prefixes) == 43
    assert [r['writable_prefix'] for r in rows if 'writable_prefix' in r] == expected_prefixes
    mappings = 0
    compared_bytes = 0
    padding = []
    partial = []
    for row in rows:
        case = row['case']
        assert math.isfinite(row['seconds']) and row['seconds'] >= 0
        if 'writable_prefix' in row or case in ('baseline', 'count-high32'):
            writable = row.get('writable_prefix', 8192)
            result, position, memory, origin = ordered_model(entries, first_cookie, end_cookie, writable, row['request_count'])
            assert row['actual_return'] == result and row['position_after'] == position, case
            assert bytes.fromhex(row['mapping_after_hex']) == memory, case
            assert row['parsed_records'] == (parse_records(memory[origin:], result) if result > 0 else []), case
            if 'writable_prefix' in row:
                changed = [i - origin for i, (a, b) in enumerate(zip(memory, initial)) if a != b]
                assert row['changed_relative_offsets'] == changed
                if result > writable:
                    padding.append({'case': case, 'writable_prefix': writable, 'returned': result})
                if result == -14 and changed:
                    partial.append({'case': case, 'writable_prefix': writable, 'changed_bytes': len(changed)})
        elif case.startswith('start-null-count-'):
            result = -22 if row['request_count'] < entries[0]['reclen'] else -14
            assert row['actual_return'] == result and row['position_before'] == 0 and row['position_after'] == first_cookie
            memory = initial
            assert bytes.fromhex(row['mapping_after_hex']) == memory
        elif case.startswith('eof-null-count-'):
            assert row['actual_return'] == 0 and row['position_before'] == row['position_after'] == end_cookie
            memory = initial
            assert bytes.fromhex(row['mapping_after_hex']) == memory
        elif case == 'regular-fd-null':
            assert row['actual_return'] == -20 and 'mapping_after_hex' not in row
        elif case == 'invalid-fd-null':
            assert row['actual_return'] == -9 and 'mapping_after_hex' not in row
        else:
            raise AssertionError(case)
        actual = row['actual_return']
        assert row['libc_return'] == (-1 if actual < 0 else actual)
        assert row['errno'] == (-actual if actual < 0 else 0)
        if 'mapping_after_hex' in row:
            assert len(bytes.fromhex(row['mapping_after_hex'])) == 8192
            mappings += 1
            compared_bytes += 8192
    assert mappings == 53 and compared_bytes == 434176
    assert len(padding) == len(report['returned_record_extents_beyond_writable_prefix']) == 10
    assert len(partial) == len(report['partial_buffer_writes_before_efault']) == 21
    for observed, saved in zip(padding, report['returned_record_extents_beyond_writable_prefix']):
        assert all(saved[k] == v for k, v in observed.items())
    for observed, saved in zip(partial, report['partial_buffer_writes_before_efault']):
        assert all(saved[k] == v for k, v in observed.items())
    failed = json.loads((ROOT / 'campaign-r1/failure-observation.json').read_bytes())
    assert failed['actual_linux_getdents64_calls'] is None and failed['retained_runtime_observation_rows'] == 0
    assert failed['positive_qualification_credit'] is False and failed['missing_original_observations_reconstructed'] is False
    assert failed['source_sha256'] == digest((ROOT / 'collect.py').read_bytes())['sha256']
    assert report['system']['release'] == '6.18.64' and report['system']['machine'] == 'x86_64'
    assert report['pinned_linux_7_3_10_execution_claimed'] is False and report['ext2_mount_execution_claimed'] is False
    for key in ('actual_guest_executions', 'actual_hia_compilations', 'actual_hia_owner_calls'):
        assert report[key] == receipt[key] == 0
    review = {'schema': 'heptakernel.linux-dirent64-boundary-independent-replay.v1', 'status': 'PASS',
              'recorded_calls': 55, 'whole_mappings_compared': mappings, 'whole_mapping_bytes_compared': compared_bytes,
              'raw_journal': digest(raw), 'compressed_journal': digest(packed), 'original_report': digest(report_raw),
              'ordered_field_model_matches_retained_observations': True,
              'calibration': 'Baseline entry data and zero-prefix first-live cookie, both from the same actual host directory.',
              'first_live_cookie_decimal': str(first_cookie), 'end_cookie_decimal': str(end_cookie),
              'positive_records_beyond_writable_prefix': padding, 'efault_with_partial_buffer_changes': partial,
              'original_failed_r1_call_count': None, 'original_failed_r1_qualification_credit': False,
              'kernel': '6.18.64', 'pinned_kernel_execution_claimed': False, 'ext2_mount_execution_claimed': False,
              'scope': 'Observed contiguous writable-prefix scalar and name stores; no concurrent unmap, signal, SMP, or general scalar-fault proof.',
              'new_linux_getdents64_calls': 0, 'new_hia_compilations': 0, 'new_hia_owner_calls': 0, 'new_guest_executions': 0,
              'reviewer': digest(Path(__file__).read_bytes())}
    output = (json.dumps(review, sort_keys=True, indent=2) + '\n').encode()
    (ROOT / 'review.json').write_bytes(output)
    print(json.dumps({'status': 'PASS', 'recorded_calls': 55, 'whole_mapping_bytes_compared': compared_bytes,
                      'padding_cases': len(padding), 'partial_efault_cases': len(partial), 'new_subject_calls': 0,
                      'review': digest(output)}, sort_keys=True))

if __name__ == '__main__':
    main()
