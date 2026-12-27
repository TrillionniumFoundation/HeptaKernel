#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare deterministic scheduling results across eight published SMP guests."""
import argparse
from hashlib import sha256
import json
import lzma
from pathlib import Path
import re
import struct

PREVIOUS = '4cc61f7245f4df91d9751bd13ce1c4d924dd3d1aac9586d17f298b1783ae7eae'
PROFILES = (
    ('fair', 603632, 128, '230a8ce6413e143405da0897b508a49fe37c53e85cc06f9c2fd7c637050dd738'),
    ('weighted', 607728, 254, '682445b004359d4be69221fbc6744058c9af5f24a68a59bda02cd1df0f70e5f2'),
    ('timed', 607728, 265, '00783dc16c3c3aad2f8dd2006d40f4a90ccd190e12325fad0066bc9cc7f93ed0'),
    ('migrate', 640496, 265, '79b4df1231e5d1b6e5d9c38727ae66048b80710257d1066f0e27755ad6dd90e2'),
    ('peer', 640496, 265, 'cc9367d83c9438a1cdd3aa5fe4d63ae441598cbf12eb9b293cf5dc68320fbad3'),
    ('service', 640496, 246, 'f9e8c070f65afbbaac8d5036271599d63fc344036c71039fe87a5da245091d4c'),
    ('blocked', 640496, 246, '00242cb6783ba497ba5105a8ab8c41e2be037d1a7f4076b1aa1400d585cc3b69'),
    ('remote-wake', 640496, 246, 'a2dc90ac55872ad8f877f555ffcbe9216b6a963aa4b534b2c319f254018d78e9'),
)
FAIR = 570864
HISTORY = 603632
MIGRATION = 607728
BOARDS = ['pc']*3+['q35']*3


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def observations(folder, width, ticks, image, ancestor):
    summary = json.loads((folder/'summary.json').read_bytes())
    require(summary['previous_image'] == ancestor and summary['image_sha256'] == image,
            'wrong image chain '+folder.name)
    require(summary['full_linux_acceptance'] == 'HOLD' and summary['capture_bytes'] == width
            and summary['boots'] == 6 and summary['user_interrupts'] == ticks*6,
            'unexpected scope or size')
    rows = summary['observations']
    require([x['board'] for x in rows] == BOARDS, 'board sequence')
    archive = folder/'captures.bin.xz'
    limit = 6*(4+width+(1 << 20))
    require(archive.stat().st_size <= limit, 'archive length')
    decoder = lzma.LZMADecompressor(memlimit=64 << 20)
    payload = decoder.decompress(archive.read_bytes(), max_length=limit+1)
    require(decoder.eof and not decoder.unused_data and len(payload) <= limit, 'capture stream')
    pos = 0
    for row in rows:
        length, = struct.unpack_from('<I', payload, pos)
        start = pos+4
        pos = start+width+length
        require(length <= 1 << 20 and pos <= len(payload), 'record length')
        record = payload[start:start+width]
        log = payload[start+width:pos]
        require(sha256(record).hexdigest() == row['sha256']
                and sha256(log).hexdigest() == row['log_sha256'], 'payload drift')
        deliveries = re.findall(rb'v=3[12] e=0000 i=0 cpl=3 IP=0043:', log)
        require(len(deliveries) == ticks, 'AP timer count')
        yield record[FAIR:]
    require(pos == len(payload), 'unclaimed observations')


def extension(old, current, at, fields):
    expected = bytearray(old)
    struct.pack_into('<'+'Q'*len(fields), expected, at, *fields)
    require(not any(old[at:at+8*len(fields)]) and current == expected, 'history extension')


def compare(rows):
    kernel = {record[:HISTORY-FAIR] for record in rows.values()}
    moved = {record[MIGRATION-FAIR:] for record in rows.values() if len(record) > MIGRATION-FAIR}
    require(len(kernel) == len(moved) == 1, 'kernel scheduling drift')
    for cpu in (1, 2):
        offset = HISTORY-FAIR+(cpu-1)*2048
        history = {name: block[offset:offset+2048] for name, block in rows.items() if name != 'fair'}
        require(history['weighted'] != history['timed'] == history['migrate'], 'timed eligibility')
        extension(history['migrate'], history['peer'], 1536, (0x5000200, 0xd000200))
        require(history['peer'][:1536] != history['service'][:1536], 'task service missing')
        marked = 0x2000101 | ((cpu+1) << 16)
        extension(history['service'], history['blocked'], 1672,
                  (marked,)+(0x2000101,)*5+(0x2000100,))
        local = 0x500000+(cpu-1)*0x20000
        remote = 0x500000+(2-cpu)*0x20000
        extension(history['blocked'], history['remote-wake'], 1728, (local, remote))
    return sha256(kernel.pop()).hexdigest(), sha256(moved.pop()).hexdigest()


def collect(directory):
    ancestor = PREVIOUS
    rows = {}
    for name, width, ticks, image in PROFILES:
        folder = directory/f'x86-smp-user-{name}-20261226'
        records = list(observations(folder, width, ticks, image, ancestor))
        require(len(records) == 6 and all(rec == records[0] for rec in records), name+' nondeterminism')
        rows[name] = records[0]
        ancestor = image
    first, second = compare(rows)
    controls = 0
    for name, offset in (('fair', 0), ('migrate', MIGRATION-FAIR), ('peer', HISTORY-FAIR+1536),
                         ('blocked', HISTORY-FAIR+1672), ('remote-wake', HISTORY-FAIR+2048+1736)):
        changed = bytearray(rows[name])
        changed[offset] ^= 1
        try:
            compare({**rows, name: bytes(changed)})
        except ValueError:
            controls += 1
        else:
            raise ValueError('accepted changed '+name)
    return dict(profiles=len(rows), archived_boots=6*len(rows), kernel_scheduling_sha256=first,
                kernel_handoff_sha256=second, rejected_changes=controls, full_linux_acceptance='HOLD')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=Path(__file__).resolve().parents[1]/'validation')
    print(json.dumps(collect(parser.parse_args().directory), sort_keys=True))
