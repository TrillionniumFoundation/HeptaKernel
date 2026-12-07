#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent readback of retained PF records, ELF bindings and release inputs."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def words(data):
    return struct.unpack('<' + 'Q' * (len(data) // 8), data)


class Elf:
    def __init__(self, data):
        self.data = data
        assert data[:4] == b'\x7fELF' and data[5] == 1
        wide = data[4] == 2
        assert wide or data[4] == 1
        at = struct.unpack_from('<Q' if wide else '<I', data, 40 if wide else 32)[0]
        step, count, strings = struct.unpack_from('<3H', data, 58 if wide else 46)
        fmt = '<IIQQQQIIQQ' if wide else '<10I'
        sections = [struct.unpack_from(fmt, data, at + i * step) for i in range(count)]
        names = data[sections[strings][4]:sections[strings][4] + sections[strings][5]]
        self.sections = {names[s[0]:].split(b'\0', 1)[0].decode(): s for s in sections}
        self.symbols = {}
        for s in sections:
            if s[1] != 2:
                continue
            st = sections[s[6]]
            strings_data = data[st[4]:st[4] + st[5]]
            for offset in range(s[4], s[4] + s[5], s[9]):
                row = struct.unpack_from('<IBBHQQ' if wide else '<IIIBBH', data, offset)
                name = strings_data[row[0]:].split(b'\0', 1)[0].decode()
                if name:
                    self.symbols[name] = row[4] if wide else row[1]

    def section(self, name):
        s = self.sections[name]
        return self.data[s[4]:s[4] + s[5]]

    def at(self, address, size):
        matches = [s for s in self.sections.values() if s[1] == 1 and s[3] <= address and address + size <= s[3] + s[5]]
        assert len(matches) == 1
        s = matches[0]
        start = s[4] + address - s[3]
        return self.data[start:start + size]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check-live', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent
    root = directory.parents[1]
    prior = subprocess.run([sys.executable, str(directory / 'readback.py')], capture_output=True, check=True)
    archive_review = json.loads(prior.stdout)
    assert archive_review['status'] == 'PASS'
    report = json.loads(gzip.decompress((directory / 'dev2-report.json.gz').read_bytes()))
    release = json.loads(gzip.decompress((directory / 'release-bootstrap-report.json.gz').read_bytes()))
    selection = json.loads((directory / 'published-source-selection.json').read_bytes())
    lock = json.loads((root / 'compatibility/hia-pf-user-toolchain-lock.json').read_bytes())
    assert release['status'] == 'PASS' and release['native_generations'] == 3 and release['empty_path_rebuilds'] == 2
    assert len(release['pf_user']['refusals']) == 48
    assert release['compiler_sha256'] == lock['compiler_sha256']
    assert release['pf_user']['text_sha256'] == lock['terminal_text_sha256']
    old_prefix = '/workspace/scratch/b311cb19d327/pf-user-work/campaign-dev2/'
    prefix = 'qualified-pfe01-dev2/'
    bindings = {}
    totals = Counter()
    rows = []
    with tarfile.open(directory / 'originals.tar.xz', 'r:xz') as retained:
        def read(name):
            return retained.extractfile(name).read()

        def qualified(path):
            assert path.startswith(old_prefix), path
            return prefix + path[len(old_prefix):]

        vm = read(prefix + 'inputs/src/x86_guest_anon_publish.hepta').decode().split('exports(f0)\n', 1)[1]
        for old, new in report['inheritance']['function_names'].items():
            vm = re.sub(r'(?<=fn )' + re.escape(old) + r'(?=\()', new, vm)
            vm = vm.replace('"function":"' + old + '"', '"function":"' + new + '"')
        assert read(prefix + 'inputs/src/x86_pf_demand_zero.hepta').decode().endswith(vm)
        for name in ('compiler', 'compiler-rebuilt-1', 'compiler-rebuilt-2'):
            assert sha(read('release-bootstrap/' + name)) == lock['compiler_sha256']
            assert read('release-bootstrap/' + name) == read('development-bootstrap/' + name)
        for number in (1, 2, 3):
            assert sha(read(f'release-bootstrap/B{number}.image.bin')) == lock['B1_B2_B3_sha256']
        assert sha(read('release-bootstrap/candidate.hepta')) == lock['compiler_source_sha256']
        for row in report['cases'] + report['controls'] + report['exploratory_failures']:
            b = row['binding']
            image_member = qualified(b['image'])
            if image_member not in bindings:
                elf_bytes, image_bytes = read(qualified(b['elf'])), read(image_member)
                assert sha(elf_bytes) == b['elf_sha256'] and sha(image_bytes) == b['image_sha256']
                elf, image = Elf(elf_bytes), Elf(image_bytes)
                for subject in b['subjects'].values():
                    obj = read(qualified(subject['object']))
                    assert sha(obj) == subject['object_sha256']
                    text = Elf(obj).section('.text')
                    assert len(text) == subject['native_text_size'] and sha(text) == subject['native_text_sha256']
                    start = elf.symbols[subject['symbol']] - subject['entry_offset']
                    assert elf.at(start, len(text)) == text == image.at(start, len(text))
                bindings[image_member] = len(b['subjects'])
            extents = list(b['linked_extents'].values())
            for i, (start, length) in enumerate(extents):
                for other, size in extents[i + 1:]:
                    assert start + length <= other or other + size <= start
            member = prefix + row['name'] + '/' + row['board'] + '.frames'
            raw = read(member)
            assert sha(raw) == row['frames_sha256'] and raw[:5] == b'PFE01' and len(raw) == 66277
            offset, parts = 5, {}
            for name, size in (('metadata', 160), ('raw', 176), ('state', 4096), ('records', 40960),
                               ('tables', 8192), ('physical', 8192), ('user', 4096), ('selected', 160), ('terminal', 160), ('guards', 80)):
                parts[name] = raw[offset:offset + size]
                assert sha(parts[name]) == row['raw_artifact_hashes'][name]
                offset += size
            assert offset == len(raw)
            trace = read(prefix + row['name'] + '/' + row['board'] + '.trace')
            assert sha(trace) == row['trace_sha256']
            process = json.loads(read(prefix + row['name'] + '/' + row['board'] + '.process.json'))
            assert process == row['process'] and process['exit'] == 33 and not process['timeout']
            observed = row['observations']
            assert words(parts['state'])[2] == observed['callback_records']
            published = 0
            for index in range(observed['callback_records']):
                record = parts['records'][index * 12928:(index + 1) * 12928]
                h = words(record[:128])
                assert record[128:304] == record[304:480]
                assert h[0] == b['symbols']['capture_top'] - 176
                assert h[2] == b['symbols']['gs_descriptor'] and h[3] == b['symbols']['USER_GS']
                assert h[1] & 0x600 == 0
                if h[5] == 0:
                    published += 1
                    assert h[13] == 0 and h[15] == index + 1
                    incoming = record[128:304]
                    selected = bytearray(incoming[8:128] + incoming[136:176])
                    if row['case'].get('selected_r10') is not None:
                        struct.pack_into('<Q', selected, 40, row['case']['selected_r10'])
                    assert record[480:640] == selected
                    assert words(incoming)[19] & 0x10000 and words(selected)[17] & 0x10000
                    candidate = bytearray(record[640:4736])
                    physical = 0x400000 + 4096 * index
                    struct.pack_into('<Q', candidate, 8 * index, (1 << 63) | physical | 7)
                    assert record[4736:8832] == candidate
                    assert record[8832:12928] == bytes(4096)
                    assert h[12] == physical and h[9] == h[11] | 7 and h[14] == h[11]
            assert published == observed['published_pages']
            assert words(parts['user'])[0] == observed['actual_same_instruction_retries']
            if observed['callback_records']:
                end = observed['callback_records'] * 12928
                assert parts['raw'] == parts['records'][end - 12928 + 128:end - 12928 + 304]
            if row['status'] == 'FAIL':
                assert row['qualified_credit'] is False
                assert words(parts['raw'])[16] == row['actual_error'] == 12
                assert row['architectural_expected_error'] == 13
                totals['architectural_failures'] += 1
            else:
                key = 'compiler_controls' if row['status'] == 'DETECTED' else 'normal_and_refusal_runs'
                totals[key] += 1
                group = 'control' if row['status'] == 'DETECTED' else 'normal_and_refusal'
                totals[group + '_record_publications'] += published
                totals[group + '_actual_user_retries'] += observed['actual_same_instruction_retries']
            rows.append({'member': member, 'status': row['status'], 'callbacks': observed['callback_records'], 'publications': published})
        for item in selection['diagnostic_sources']:
            assert sha(read(item['before_retained_member'])) == item['before_sha256']
            assert sha(read(item['published_source_member'])) == item['after_sha256']
            if args.check_live:
                assert (root / item['path']).read_bytes() == read(item['published_source_member'])
    assert (totals['normal_and_refusal_runs'], totals['compiler_controls'], totals['architectural_failures']) == (30, 16, 2)
    live, dependency_count = {}, None
    if args.check_live:
        for label, inputs in (('campaign', report['source_inputs']), ('bootstrap', release['frozen_inputs'])):
            for name, expected in inputs.items():
                assert sha((root / name).read_bytes()) == expected, name
            live[label] = len(inputs)
        vm = (root / 'src/x86_guest_anon_publish.hepta').read_text().split('exports(f0)\n', 1)[1]
        for old, new in report['inheritance']['function_names'].items():
            vm = re.sub(r'(?<=fn )' + re.escape(old) + r'(?=\()', new, vm)
            vm = vm.replace('"function":"' + old + '"', '"function":"' + new + '"')
        assert (root / 'src/x86_pf_demand_zero.hepta').read_text().endswith(vm)
        import yaml
        workflow = yaml.load((root / '.github/workflows/native-pf-user.yml').read_text(), Loader=yaml.BaseLoader)
        required = set(report['source_inputs']) | set(release['frozen_inputs'])
        required |= {'src/' + name + '.hepta' for name in release['pf_user']['old_profile_byte_identical_objects']}
        assert required <= set(workflow['on']['push']['paths'])
        assert required <= set(workflow['on']['pull_request']['paths'])
        dependency_count = {'required_inputs': len(required), 'trigger_paths': len(workflow['on']['push']['paths'])}
    result = {'schema': 'heptakernel.native-pf-user-root-review.v1', 'status': 'PASS',
              'script_sha256': sha(Path(__file__).read_bytes()), 'original_archive_readback': archive_review,
              'elf64_multiboot_image_bindings': bindings, 'raw_record_joins': rows, 'totals': dict(totals),
              'published_source_profile': 'PFE01 dev2', 'live_inputs_reread': live,
              'ci_dependencies': dependency_count, 'release_and_executed_compilers_byte_identical': True,
              'original_vm_publisher_body_retained': True, 'new_guest_executions': 0,
              'new_compiler_executions': 0, 'campaign_oracle_imports': [], 'full_linux_acceptance': 'HOLD'}
    if args.output:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'status': result['status'], 'totals': result['totals'], 'linked_images': len(bindings),
                      'raw_streams': len(rows), 'live_inputs_reread': live, 'ci_dependencies': dependency_count}))


if __name__ == '__main__':
    main()
