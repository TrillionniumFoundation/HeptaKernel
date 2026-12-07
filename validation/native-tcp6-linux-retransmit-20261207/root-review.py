#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read retained bytes and independently join loss, timeout, DMA and owner ACK.

This review imports no campaign or protocol model and executes no VM. Use
--check-live before changing the frozen inputs; default verification uses the
retained originals only.
"""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(data, offset, width=8):
    return int.from_bytes(data[offset:offset + width], 'little')


def records(data, tx=False):
    result = []
    base = 1088 if tx else 1024
    while data:
        assert len(data) >= base
        header = struct.unpack_from('<16Q' if tx else '<8Q', data)
        size = header[13] if tx else (0 if header[1] in (0, 0xffffffff) else header[1])
        assert 0 <= size <= 1518 and len(data) >= base + size
        start = 768 if tx else 704
        result.append((header, data[start:start + 160], data[start + 160:base], data[base:base + size]))
        data = data[base + size:]
    return result


def frames(data):
    result = []
    while data:
        assert len(data) >= 4
        length = int.from_bytes(data[:4], 'big')
        assert 14 <= length <= 1518 and len(data) >= length + 4
        result.append(data[4:4 + length])
        data = data[4 + length:]
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check-live', action='store_true')
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent
    root = directory.parents[1]
    summary = json.loads((directory / 'summary.json').read_text())
    reports = {name: json.loads(gzip.decompress((directory / (name + '-report.json.gz')).read_bytes()))
               for name in ('linux', 'selector')}
    archives = {}
    for prefix, archive_name, receipt in (
            ('', 'originals.tar.xz', summary),
            ('development-', 'development-originals.tar.xz', summary['development'])):
        archive = directory / archive_name
        assert sha(archive.read_bytes()) == receipt['archive_sha256']
        manifest = json.loads(gzip.decompress((directory / (prefix + 'manifest.json.gz')).read_bytes()))
        with tarfile.open(archive) as bundle:
            members = bundle.getmembers()
            assert all(item.isfile() for item in members)
            assert bundle.getnames() == [item['path'] for item in manifest]
            assert len(members) == receipt['artifact_files']
            for item in manifest:
                data = bundle.extractfile(item['path']).read()
                assert len(data) == item['bytes'] and sha(data) == item['sha256']
        archives[archive_name] = {'sha256': sha(archive.read_bytes()), 'payloads_reread': len(manifest)}
    live = {}
    if args.check_live:
        for name, key in (('linux', 'source_inputs'), ('selector', 'inputs')):
            for path, wanted in reports[name][key].items():
                assert sha((root / path).read_bytes()) == wanted, path
            live[name] = len(reports[name][key])
    rows = []
    with tarfile.open(directory / 'originals.tar.xz') as bundle:
        for name in ('linux', 'selector'):
            assert bundle.extractfile(name + '-final/report.json').read() == gzip.decompress(
                (directory / (name + '-report.json.gz')).read_bytes())
        for run in reports['linux']['runs']:
            assert run['status'] == 'PASS' and run['exits'] == {'hepta': 33, 'linux': 33}
            prefix = 'linux-final/' + run['scenario'] + '-' + run['board'] + '/'
            def read(name):
                return bundle.extractfile(prefix + name).read()
            actions = json.loads(read('relay-actions.json'))
            assert actions == run['relay_actions']
            for direction in ('linux', 'hepta'):
                selected = [item for item in actions if item['direction'] == direction]
                assert [bytes.fromhex(item['frame_hex']) for item in selected] == frames(read(direction + '-original.stream'))
            timer = records(read('timer.bin'))
            transmitted = records(read('all-tx.bin'), tx=True)
            hepta = [item for item in actions if item['direction'] == 'hepta']
            assert [item[3] for item in transmitted] == frames(read('hepta-original.stream'))
            owners = read('owner.bin')
            assert len(owners) % 676 == 0
            for offset in range(0, len(owners), 676):
                assert owners[offset + 4:offset + 20] == b'\x96' * 16
                assert owners[offset + 660:offset + 676] == b'\x69' * 16
            for cause in run['loss_causality']:
                original = transmitted[cause['drop_tx'] - 1]
                retry = transmitted[cause['automatic_tx'] - 1]
                header, before_tx, after_tx, wire = retry
                assert header[0] == 0x3658544c and header[4] == 1 and header[12] == 0
                assert header[7] == header[8] == (header[3] + 1) % 16
                assert header[9] == 0x40a000 + 2048 * header[3]
                assert header[10] == 0x0b000000 | len(wire) and header[11] == 1
                issued, done = header[14:16]
                assert done == issued + 1 and issued == cause['native_poll']['timer_call']
                poll, completed = timer[issued - 1], timer[done - 1]
                assert word(poll[1], 0) == 3 and poll[3] == wire
                assert poll[1][36] == 1 and poll[2][36] == 2
                generation = word(poll[2], 112)
                assert generation == word(poll[1], 112) + 1 == header[5] == cause['new_generation']
                elapsed = word(poll[1], 8) - word(poll[1], 40)
                required = 1 + (word(poll[1], 56) * 1193182 + 58975) // 58976
                assert elapsed >= required
                ticket = (generation, word(poll[2], 64, 4), word(poll[2], 68, 4))
                assert ticket == (header[5], header[6] & 0xffffffff, header[6] >> 32)
                assert word(completed[1], 0) == 1 and struct.unpack_from('<QII', completed[1], 16) == ticket
                assert before_tx == poll[2] and after_tx == completed[2]
                assert completed[0][2:] == (header[3], header[7], header[8], header[10], header[11], header[1])
                drop, forward, ack = actions[cause['drop_order']], hepta[cause['automatic_tx'] - 1], actions[cause['linux_ack_order']]
                assert drop['action'] == 'drop' and sha(original[3]) == drop['sha256'] == cause['drop_sha256']
                assert original[0][12] == 1 and original[0][4] == 1 and original[0][6] == header[6]
                assert header[5] > original[0][5]
                assert forward['action'] == 'forward' and bytes.fromhex(forward['frame_hex']) == wire
                assert sha(wire) == cause['native_poll']['wire_sha256']
                assert ack['direction'] == 'linux' and ack['action'] == 'forward'
                raw_ack = bytes.fromhex(ack['frame_hex'])
                assert sha(raw_ack) == cause['linux_ack_sha256'] and raw_ack[67] & 16
                assert int.from_bytes(raw_ack[56:58], 'big') == 7
                assert int.from_bytes(raw_ack[62:66], 'big') == ticket[2] == cause['acknowledged_nxt']
                assert drop['order'] < forward['order'] < ack['order']
                for prior in transmitted[cause['drop_tx']:cause['automatic_tx'] - 1]:
                    if prior[0][4] and prior[0][6] == header[6]:
                        assert hepta[prior[0][1] - 1]['action'] == 'drop'
                for action in actions[drop['order'] + 1:forward['order']]:
                    fields = action['fields']
                    assert not (action['direction'] == 'linux' and fields and fields['flags'] & 16
                                and fields['dport'] == 7 and fields['ack'] == ticket[2])
                index = cause['owner_ack_index']
                assert word(owners, (index - 1) * 676 + 20 + 12, 4) == ticket[1]
                assert word(owners, index * 676 + 20 + 12, 4) == ticket[2]
            rows.append({'scenario': run['scenario'], 'board': run['board'],
                         'independent_raw_loss_joins': len(run['loss_causality']),
                         'actual_tx_records': len(transmitted), 'actual_timer_records': len(timer)})
    assert len(rows) == 4 and sum(item['independent_raw_loss_joins'] for item in rows) == 6
    result = {'schema': 'heptakernel.native-tcp6-linux-root-review.v1', 'status': 'PASS',
              'script_sha256': sha(Path(__file__).read_bytes()), 'archives': archives,
              'live_inputs_reread': live, 'runs': rows, 'campaign_oracle_imports': False,
              'additional_vm_credit': 0, 'full_linux_acceptance': 'HOLD'}
    (directory / 'root-review.json').write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps(result))


if __name__ == '__main__':
    main()
