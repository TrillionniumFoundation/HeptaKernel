#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reconstruct paging publications from retained raw host/guest observations.

No native code or emulator is executed. These readbacks add zero test calls or
boots to the original campaign. The checker deliberately imports no kernel or
original test implementation; it implements only the published paging layout.
"""
import gzip
import hashlib
import json
from pathlib import Path
import struct
from verify_evidence import digest, require


def identity(path):
    size, sha = digest(path)
    return {'bytes': size, 'sha256': sha}


def publications(words):
    _, _, _, tables, code, data, stack, copy = words
    nx = 1 << 63
    return {513: tables + 4 * 4096 | 7, 1027: tables + 3 * 4096 | 7,
            1536: copy | nx | 7, 1537: copy + 4096 | nx | 7,
            2047: 0x7ff000 | nx | 3, 2048: tables + 5 * 4096 | 7,
            2560: code | 5, 2562: stack | nx | 7,
            **{2564 + i: data + i * 4096 | nx | 7 for i in range(4)}}


def check_host_trace(root, report):
    trace = Path(report['trace']['path'])
    require(trace == root / 'calls.jsonl.gz' and identity(trace) ==
            {k: report['trace'][k] for k in ('bytes', 'sha256')}, 'host trace binding')
    count = accepted = compared = 0
    with gzip.open(trace, 'rt') as stream:
        for line in stream:
            row = json.loads(line)
            require(count < len(report['cases']), 'unexpected host trace record')
            expected = report['cases'][count]
            for key in ('label', 'root_lengths', 'status', 'inputs_sha256', 'outputs_sha256'):
                require(row[key] == expected[key], f'host trace/report {count}/{key}')
            before = [bytes.fromhex(x) for x in row['before_hex']]
            after = [bytes.fromhex(x) for x in row['after_hex']]
            require([hashlib.sha256(x).hexdigest() for x in before] == row['inputs_sha256'],
                    f'host original roots {count}')
            require([hashlib.sha256(x).hexdigest() for x in after] == row['outputs_sha256'],
                    f'host returned roots {count}')
            require(len(before) == len(after) == 3, f'host root count {count}')
            if row['status'] == 0:
                require(row['root_lengths'] == [64, 24576, 32], f'accepted shape {count}')
                words = struct.unpack('<8Q', before[0])
                tables = bytearray(before[1])
                for index, value in publications(words).items():
                    struct.pack_into('<Q', tables, index * 8, value)
                receipt = struct.pack('<4Q', 1, words[3], 12, 1)
                require(after == [before[0], bytes(tables), receipt], f'host publication {count}')
                accepted += 1
            else:
                require(before == after, f'host refusal changed roots {count}')
            ranges = sorted(row['allocation_ranges'])
            require(all(a[0] < a[1] <= b[0] < b[1] for a, b in zip(ranges, ranges[1:])),
                    f'host allocation overlap {count}')
            compared += sum(map(len, after))
            count += 1
    require((count, accepted, count - accepted, compared) == (3422, 96, 3326, 84427584),
            'host trace totals')
    return {'status': 'PASS', 'records': count, 'accepted': accepted,
            'refused': count - accepted, 'complete_root_bytes_recompared': compared,
            'success_reconstructed_from_request_and_twelve_declared_entries': True,
            'all_recorded_refusals_preserve_all_roots': True,
            'all_trace_hashes_and_labels_match_original_report': True,
            'native_calls_added_by_archival_readback': 0}


def check_guest_roots(reports, runtime):
    symbols = runtime['physical_binding']['symbols']
    words = runtime['native_paging_binding']['request_words']
    request = struct.pack('<8Q', *words)
    table_base = symbols['pml4']
    expected_base = [0] * 3072
    expected_base[0] = table_base + 4096 | 7
    expected_base[256] = table_base + 4096 | 3
    expected_base[512] = table_base + 8192 | 7
    for i in range(512):
        expected_base[1024 + i] = i * 0x200000 | 0x83
    results = []
    for phase in ('process-guest', 'runtime-guest'):
        for case in reports[phase]['results']:
            name = case['name'] if 'name' in case else case['case']['name']
            obs = case['observations']
            paging = obs['native_user_paging']
            tables = obs['page_tables'] if 'page_tables' in obs else obs['physical_mapping']
            published = not paging['publication_suppressed_on_memory_refusal']
            dump = case['machine']['dumps']['kernel-memory']
            raw = Path(dump['file']['path']).read_bytes()
            require(identity(Path(dump['file']['path'])) ==
                    {k: dump['file'][k] for k in ('bytes', 'sha256')}, f'guest raw dump {name}')
            require(len(raw) == dump['bytes'], f'guest dump shape {name}')
            def read(symbol, size):
                offset = symbols[symbol] - dump['address']
                require(0 <= offset <= len(raw) - size, f'guest root bounds {name}/{symbol}')
                return raw[offset:offset + size]
            actual = struct.unpack('<3072Q', read('pml4', 24576))
            expected = expected_base.copy()
            for index, value in (publications(words) if published else {}).items():
                expected[index] = value
            nonleaves = {0, 256, 512} | ({513, 1027, 2048} if published else set())
            for index, (got, want) in enumerate(zip(actual, expected)):
                mask = (32 if index in nonleaves else 96) if want & 1 else 0
                require(got & ~mask == want, f'guest table value {name}/{index}')
            require(read('paging_request', 64) == request, f'guest request {name}')
            receipt = struct.pack('<4Q', 1, table_base, 12, 1) if published else bytes(32)
            require(read('paging_receipt', 32) == receipt, f'guest receipt {name}')
            diagnostics = struct.unpack('<32Q', read('runtime_state', 256))
            require(diagnostics[30:32] == ((1, 0) if published else (0, 0)),
                    f'guest call/status diagnostics {name}')
            require(paging['native_calls'] == int(published) and paging['native_status'] == 0,
                    f'guest report call/status {name}')
            require(paging['receipt_words'] == list(struct.unpack('<4Q', receipt)) and
                    paging['request_words'] == words, f'guest report roots {name}')
            require(paging['actual_cr3'] == paging['expected_cr3'] ==
                    case['machine']['cpu']['cr3'] == table_base, f'guest CR3 {name}')
            require(tables['all3072_entries_compared'] and tables['sha256'] ==
                    hashlib.sha256(read('pml4', 24576)).hexdigest(), f'guest report table digest {name}')
            results.append({'phase': phase, 'name': name, 'published': published,
                            'entries_recompared': len(actual), 'request_receipt_bytes_recompared': 96,
                            'actual_cr3': table_base, 'raw_dump_sha256': dump['file']['sha256']})
    require(len(results) == 18 and sum(x['published'] for x in results) == 16,
            'guest publication cohort')
    return {'status': 'PASS', 'boots': len(results), 'publications': 16,
            'memory_refusals': 2, 'table_entries_recompared': 3072 * len(results),
            'only_present_leaf_ad_and_nonleaf_a_masked': True,
            'exact_request_receipt_diagnostics_and_cr3_recompared': True,
            'emulator_boots_added_by_archival_readback': 0, 'results': results}
