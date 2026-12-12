#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent owner-set qualification for ordinary read-only native buffers.

The expected PMM is rebuilt from arena geometry and a mathematical set union:
exactly six retained initial frames plus the nonzero anonymous-book frames.
Neither native output nor an allocator reply supplies the expected bitmap.
All three complete host-owned roots must remain byte-identical on every call.
No physical page, live guest, privileged terminal, or syscall is exercised.
"""
from __future__ import annotations

import argparse
import collections
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import random
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Anonymous ownership qualification requires assertions')

import test_disk_init_pmm_reference as pmm_reference
import test_disk_init_user_memory_claim_reference as claim_reference

ROOT = Path(__file__).resolve().parents[1]
U64 = (1 << 64) - 1
PAGE, LOW, HIGH = 4096, 0xc01000, 0x4000000
POOL_BYTES, CLAIM_BYTES, OWNER_BYTES = 12288, 12288, 4640
METADATA_BYTES, BOOK_BYTES = 4096, 544
POOL_MAGIC = int.from_bytes(b'HKPMM001', 'little')
CLAIM_MAGIC = int.from_bytes(b'HKUSR001', 'little')
LAYOUT_MAGIC = int.from_bytes(b'HKMA0001', 'little')
ARENA_MAGIC = 3552580688320940353
BOOK_MAGIC = int.from_bytes(b'HKVM0001', 'little')
SEED = 2026121209


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(v & U64 for v in values))


def at(data, offset, value):
    result = bytearray(data)
    struct.pack_into('<Q', result, offset, value & U64)
    return bytes(result)


def octet(data, offset, value):
    result = bytearray(data)
    result[offset] = value
    return bytes(result)


def pattern(size, seed):
    return bytes((i * 37 + seed) % 256 for i in range(size))


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Admission(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason
        super().__init__(reason)


def require(condition, status, reason):
    if not condition:
        raise Admission(status, reason)


def book(frames=(), generation=1):
    frames = list(frames)
    assert len(frames) <= 64
    return words(BOOK_MAGIC, 1, generation, 64, *frames, *([0] * (64-len(frames))))


def packed_metadata(regions, occupied=()):
    """Build exact HKMA0001 bytes by setting only independently named owners."""
    occupied = set(occupied)
    arenas, represented = [], set()
    for base, count in regions:
        bits = bytearray((count + 7) // 8)
        chosen = {pa for pa in occupied if base <= pa < base + count * PAGE}
        assert all((pa-base) % PAGE == 0 for pa in chosen)
        for pa in chosen:
            page = (pa-base) // PAGE
            bits[page // 8] |= 1 << (page % 8)
        represented |= chosen
        arenas.append(words(ARENA_MAGIC, count, base, 0, count-len(chosen), 0, 0, 0) + bits)
    assert represented == occupied
    offsets = [32 + 8 * len(arenas)]
    for arena in arenas:
        offsets.append(offsets[-1] + len(arena))
    return words(LAYOUT_MAGIC, 1, len(arenas), *offsets) + b''.join(arenas)


def decode_metadata(data, status=-5):
    """Decode geometry and occupied sets, checking all structural bytes."""
    require(105 <= len(data) <= 4096, status, 'metadata used length')
    magic, version, count = struct.unpack_from('<3Q', data)
    require((magic, version) == (LAYOUT_MAGIC, 1) and 1 <= count <= 32,
            status, 'metadata header')
    header = 32 + 8 * count
    require(header <= len(data), status, 'metadata offset capacity')
    offsets = struct.unpack_from('<' + 'Q' * (count+1), data, 24)
    require(offsets[0] == header and offsets[-1] == len(data), status, 'metadata endpoints')
    regions, owners, rows = [], set(), []
    for start, end in zip(offsets, offsets[1:]):
        require(header <= start < end <= len(data) and end-start >= 65,
                status, 'arena extent')
        magic, count, base, reserved, free, r0, r1, r2 = struct.unpack_from('<8Q', data, start)
        require(magic == ARENA_MAGIC and 1 <= count <= (HIGH-LOW)//PAGE and
                base % PAGE == 0 and LOW <= base < base+count*PAGE <= HIGH and
                reserved == r0 == r1 == r2 == 0 and free <= count and
                end-start == 64 + (count+7)//8, status, 'arena header or window')
        indices = {8*i+bit for i, value in enumerate(data[start+64:end])
                   for bit in range(8) if value & (1 << bit)}
        require(all(index < count for index in indices), status, 'bitmap padding')
        require(free == count-len(indices), status, 'bitmap free count')
        chosen = {base+index*PAGE for index in indices}
        require(not owners.intersection(chosen), status, 'duplicate occupied physical page')
        regions.append((base,count)); owners |= chosen
        rows.append(dict(start=start,end=end,base=base,pages=count,free=free,
                         occupied=chosen,bitmap_at=start+64))
    intervals = sorted((base,base+count*PAGE) for base,count in regions)
    require(all(a[1] <= b[0] for a,b in zip(intervals,intervals[1:])), status, 'arena overlap')
    require(data == packed_metadata(regions, owners), status, 'noncanonical metadata bytes')
    return dict(regions=regions, owners=owners, rows=rows, count=len(regions),
                free=sum(row['free'] for row in rows), used=len(data))


def decode_pool(pool):
    receipt = struct.unpack_from('<16Q', pool)
    fixed = {0:POOL_MAGIC,1:1,2:LOW,3:HIGH,10:4096,11:2,12:0,13:0,14:0,15:0}
    require(all(receipt[i] == value for i,value in fixed.items()), -22, 'pool receipt constants')
    used, count, free, records, modules, exclusions = receipt[4:10]
    require(105 <= used <= 4027 and 1 <= count <= 32 and 6 <= free <= (HIGH-LOW)//PAGE
            and 1 <= records <= 128 and modules <= 64 and exclusions == modules+1,
            -22, 'pool receipt ranges')
    # The original init packet/reply and record payloads are caller-bound
    # provenance, not reinterpreted by this bounded reconciliation contract.
    require(pool[4352:4384] == words(2,0,0,0) and
            pool[4384:4408] == words(0,free,U64), -22, 'pool provider receipts')
    pristine = decode_metadata(pool[4416:4416+used], -22)
    require(pristine['count'] == count and pristine['free'] == free and not pristine['owners'],
            -22, 'pool not pristine')
    pristine['receipt'] = receipt
    return pristine


def decode_claim_header(pool, claim):
    receipt = struct.unpack_from('<32Q', claim)
    used, count, free = pool['used'], pool['count'], pool['free']
    fixed = {0:CLAIM_MAGIC,1:1,2:6,3:PAGE,4:used,5:count,6:free,
             7:free-6,8:1,9:2,10:LOW,11:HIGH,12:0x40002000,
             13:0x40000000,14:0x40004000,15:0x610000,28:0,29:0,30:0,31:0}
    require(free >= 6 and all(receipt[i] == value for i,value in fixed.items()),
            -22, 'claim public header')
    require(claim[256:288] == words(2,0,0,0) and claim[288:312] == words(0,free-6,U64)
            and claim[8512:8768] == claim[:256], -22, 'claim query or duplicate receipt')
    pages, indices = list(receipt[16:22]), list(receipt[22:28])
    return pages, indices


def decode_book(data):
    magic, version, generation, count, *frames = struct.unpack('<68Q', data)
    require((magic,version,count) == (BOOK_MAGIC,1,64) and generation > 0, -22, 'book header')
    chosen = [pa for pa in frames if pa]
    require(all(pa % PAGE == 0 and LOW <= pa < HIGH for pa in chosen)
            and len(chosen) == len(set(chosen)), -22, 'book frame admission')
    return generation, frames


def model(pool, claim, owner_state):
    """Read-only public contract; returned roots always equal caller input.

    Parsing validates structure; the decisive ownership proof is full-byte
    reconstruction from a set union, independent of the native count proof.
    """
    result = dict(pool=pool,claim=claim,owner_state=owner_state)
    try:
        require((len(pool),len(claim),len(owner_state)) == (POOL_BYTES,CLAIM_BYTES,OWNER_BYTES),
                -22, 'root shape')
        pristine = decode_pool(pool)
        initial, indices = decode_claim_header(pristine,claim)
        generation, frames = decode_book(owner_state[METADATA_BYTES:])
        original = decode_metadata(claim[320:320+pristine['used']])
        current = decode_metadata(owner_state[:pristine['used']])
        require(original['regions'] == current['regions'] == pristine['regions'],
                -5, 'owned geometry differs from pristine pool')
        require(len(set(initial)) == 6 and all(pa % PAGE == 0 and LOW <= pa < HIGH for pa in initial)
                and all(index < pristine['count'] for index in indices), -5, 'initial owner admission')
        for pa,index in zip(initial,indices):
            base,pages = pristine['regions'][index]
            require(base <= pa < base+pages*PAGE, -5, 'initial owner arena disagreement')
        initial_set, ledger = set(initial), {pa for pa in frames if pa}
        require(not initial_set.intersection(ledger), -5, 'ledger duplicates retained initial owner')
        require(original['owners'] == initial_set, -5, 'original six-owner stage mismatch')
        available = {base+i*PAGE for base,pages in pristine['regions'] for i in range(pages)}
        require(ledger <= available, -5, 'ledger page outside admitted arenas')
        expected = packed_metadata(pristine['regions'], initial_set | ledger)
        expected += bytes(METADATA_BYTES-len(expected))
        require(owner_state[:METADATA_BYTES] == expected, -5, 'official owner set, count, or tail mismatch')
        result.update(status=0,signed_status=0,reason='exact owner-set equality',
                      used_metadata_bytes=pristine['used'],arena_count=pristine['count'],
                      initial_frames=initial,ledger_frames=frames,book_generation=generation,
                      owner_count=len(initial_set|ledger),free_pages=pristine['free']-len(initial_set|ledger),
                      expected_metadata=expected)
    except Admission as error:
        result.update(status=error.status & U64,signed_status=error.status,reason=error.reason)
    return result


def fixture(rows=None, modules=(), *, seed=0):
    if rows is None:
        rows = [(LOW,128*PAGE,1,1)]
    initial_pool = pmm_reference.reference(rows,modules,
        initial_work=bytes(128)+pattern(POOL_BYTES-128,31+seed))
    assert initial_pool['status'] == 0 and initial_pool['free_pages'] >= 6
    original = claim_reference.reference(initial_pool,
        initial_work=bytes(256)+pattern(CLAIM_BYTES-256,113+seed))
    assert original['status'] == 0
    return dict(pool=initial_pool,claim=original,regions=initial_pool['regions'],
                initial=set(original['physical_pages']),
                available={base+i*PAGE for base,n in initial_pool['regions'] for i in range(n)}
                    - set(original['physical_pages']))


def owner_state(fixture, frames=(), generation=1):
    frames = list(frames)
    occupied = fixture['initial'] | {pa for pa in frames if pa}
    metadata = packed_metadata(fixture['regions'], occupied)
    return metadata + bytes(METADATA_BYTES-len(metadata)) + book(frames,generation)


def roots(fixture, frames=(), generation=1):
    return fixture['pool']['work'], fixture['claim']['work'], owner_state(fixture,frames,generation)


class Buffer:
    def __init__(self, data, guard):
        self.size = len(data)
        self.guard = bytes([guard]) * 32
        payload = self.guard + bytes(data) + self.guard
        self.storage = C.create_string_buffer(payload, len(payload))
        self.address = C.addressof(self.storage) + 32

    def read(self):
        actual = self.storage.raw
        assert actual[:32] == actual[-32:] == self.guard, 'host canary changed'
        return actual[32:32+self.size]


class Campaign:
    def __init__(self, built, support, trace):
        self.library = C.CDLL(built['shared_library']['path'])
        self.native = self.library.native_disk_init_anon_ownership
        self.native.argtypes = [C.c_void_p, C.c_uint64] * 3
        self.native.restype = C.c_uint64
        self.support, self.trace = support, trace
        self.counts, self.statuses, self.phases = (collections.Counter() for _ in range(3))
        self.names, self.lifetimes = set(), []

    def check(self, name, inputs, *, status=None, phase='contract'):
        assert name not in self.names, name
        self.names.add(name)
        expected = model(*inputs)
        if status is not None:
            assert expected['signed_status'] == status, (name,expected['signed_status'],status,expected['reason'])
        buffers = [Buffer(data,guard) for data,guard in zip(inputs,(0x91,0xa7,0xb3))]
        spans = [(value.address,value.address+value.size) for value in buffers]
        assert all(b <= c or d <= a for i,(a,b) in enumerate(spans) for c,d in spans[i+1:])
        actual_status = self.native(*[value for buffer in buffers for value in (buffer.address,buffer.size)])
        actual = [buffer.read() for buffer in buffers]
        assert actual_status == expected['status'], (name,'status',actual_status,expected['status'],expected['reason'])
        assert actual == list(inputs), (name,'read-only root changed',list(map(sha,actual)),list(map(sha,inputs)))
        compared = sum(map(len,inputs))
        self.counts['native_calls'] += 1
        self.counts['complete_readonly_root_bytes_compared'] += compared
        self.counts['canary_bytes_compared'] += 192
        self.counts['accepted' if actual_status == 0 else 'refused'] += 1
        self.statuses[expected['signed_status']] += 1
        self.phases[phase] += 1
        if actual_status == 0:
            assert actual[2][:METADATA_BYTES] == expected['expected_metadata']
            self.counts['exact_official_metadata_bytes_compared'] += METADATA_BYTES
            self.counts['six_initial_frames_retained_checks'] += 1
        record = dict(index=self.counts['native_calls'],name=name,phase=phase,
            status=actual_status,signed_status=expected['signed_status'],independent_reason=expected['reason'],
            root_lengths=list(map(len,inputs)),before=[value.hex() for value in inputs],
            after=[value.hex() for value in actual],complete_readonly_root_bytes_compared=compared,
            readonly_roots_unchanged=True,all_canaries_retained=True,
            canaries_expected=[(buffer.guard*2).hex() for buffer in buffers],
            canaries_observed=[(buffer.storage.raw[:32]+buffer.storage.raw[-32:]).hex() for buffer in buffers])
        if actual_status == 0:
            record.update(owner_count=expected['owner_count'],free_pages=expected['free_pages'],
                used_metadata_bytes=expected['used_metadata_bytes'],arena_count=expected['arena_count'],
                expected_metadata_sha256=sha(expected['expected_metadata']),
                initial_frames=expected['initial_frames'],ledger_frames=expected['ledger_frames'])
        self.trace.write(json.dumps(record,sort_keys=True,separators=(',',':'))+'\n')
        return expected


def replace_root(inputs, index, replacement):
    changed = list(inputs)
    changed[index] = replacement
    return tuple(changed)


def replace_range(data, offset, replacement):
    changed = bytearray(data)
    changed[offset:offset+len(replacement)] = replacement
    return bytes(changed)


def official_with_owners(inputs, regions, owners):
    packed = packed_metadata(regions, owners)
    return replace_root(inputs,2,packed+bytes(METADATA_BYTES-len(packed))+inputs[2][METADATA_BYTES:])


def positive_cases(c):
    fixtures = [
        ('ordinary',fixture()),
        ('exact-six',fixture([(LOW,6*PAGE,1,1)])),
        ('seven',fixture([(LOW,7*PAGE,1,1)])),
        ('full-book-capacity',fixture([(LOW,70*PAGE,1,1)])),
        ('maximum-window',fixture([(0,HIGH+PAGE,1,1)])),
        ('window-last-seventy',fixture([(HIGH-70*PAGE,70*PAGE,1,1)])),
        ('six-single-arenas',fixture([(LOW+i*3*PAGE,PAGE,1,1) for i in range(6)])),
        ('thirty-two-arenas',fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(32)])),
        ('module-exclusions',fixture([(LOW,200*PAGE,1,1)],
            ((LOW+3*PAGE,LOW+7*PAGE),(LOW+31*PAGE,LOW+45*PAGE),(LOW+65*PAGE,LOW+80*PAGE)))),
        ('disabled-and-reserved-rows',fixture([(LOW,200*PAGE,1,1),(LOW+5*PAGE,4*PAGE,2,1),
                                             (LOW+100*PAGE,8*PAGE,1,3),(LOW+20*PAGE,9*PAGE,2,0)])),
    ]
    for label,f in fixtures:
        available = sorted(f['available'])
        c.check(label+'-empty',roots(f),status=0)
        c.check(label+'-maximum-generation',roots(f,generation=U64),status=0)
        if available:
            slots = [0]*64
            slots[-1] = available[-1]
            c.check(label+'-last-slot-last-page',roots(f,slots,9),status=0)
            chosen = available[:64]
            random.Random(SEED+len(available)).shuffle(chosen)
            c.check(label+'-unique-nonmonotonic-book',roots(f,chosen,12),status=0)
        # Constructor-private capacity tails are deliberately nonzero in all
        # fixtures. Replacing their contents again proves that only the public
        # baseline stage prefix and explicitly documented records are read.
        original = roots(f)
        pool,claim,state = original
        used = f['pool']['used_metadata_bytes']
        for start,end in ((128,4352),(4408,4416),(4416+used,12288)):
            pool = replace_range(pool,start,pattern(end-start,37+start%17))
        for start,end in ((312,320),(320+used,8512),(8768,12288)):
            claim = replace_range(claim,start,pattern(end-start,71+start%13))
        c.check(label+'-opaque-private-bytes',(pool,claim,state),status=0)
    f = fixture()
    pa = max(f['available'])
    for slot in range(64):
        frames = [0]*64; frames[slot] = pa
        c.check('every-book-slot-'+str(slot),roots(f,frames,slot+1),status=0)


def admission_cases(c):
    f = fixture(); base = roots(f)
    for index,name in enumerate(('pool','claim','owner')):
        for count in (0,1,len(base[index])-1,len(base[index])+1):
            data = (base[index]+b'\xa5')[:count]
            c.check(f'shape-{name}-{count}',replace_root(base,index,data),status=-22)
    pool_fields = list(range(0,128,8))+list(range(128,192,8))+list(range(4320,4408,8))
    for offset in pool_fields:
        old = struct.unpack_from('<Q',base[0],offset)[0]
        checked = offset < 128 or offset >= 4352
        c.check(('pool-public-field-' if checked else 'pool-opaque-original-record-')+str(offset),
                replace_root(base,0,at(base[0],offset,old^1)),status=-22 if checked else 0)
    for offset in (0,8,16,24,32,40,48,56,64,72,80,88,96,104,112,120,224,232,240,248):
        old = struct.unpack_from('<Q',base[1],offset)[0]
        c.check('claim-public-field-'+str(offset),replace_root(base,1,at(base[1],offset,old^1)),status=-22)
    for offset in range(256,312,8):
        old = struct.unpack_from('<Q',base[1],offset)[0]
        c.check('claim-final-query-'+str(offset),replace_root(base,1,at(base[1],offset,old^1)),status=-22)
    for offset in (8512,8640,8760):
        old = struct.unpack_from('<Q',base[1],offset)[0]
        c.check('claim-duplicate-receipt-'+str(offset),replace_root(base,1,at(base[1],offset,old^1)),status=-22)
    for offset,value in ((4096,0),(4104,2),(4112,0),(4120,63)):
        c.check('book-header-'+str(offset),replace_root(base,2,at(base[2],offset,value)),status=-22)
    for name,value in (('below',LOW-PAGE),('end',HIGH),('unaligned',LOW+1),('overflow',U64)):
        c.check('book-frame-'+name,replace_root(base,2,at(base[2],4128+63*8,value)),status=-22)
    one = sorted(f['available'])[0]
    state = at(at(base[2],4128,one),4128+63*8,one)
    c.check('book-duplicate-distant-slots',replace_root(base,2,state),status=-22)
    used = f['pool']['used_metadata_bytes']
    pristine = f['pool']['packed_state']
    decoded = decode_metadata(pristine,-22)
    first = decoded['rows'][0]
    changes = [(0,0),(8,2),(16,0),(24,41),(32,used-1),
               (first['start'],0),(first['start']+8,0),(first['start']+16,LOW-1),
               (first['start']+24,1),(first['start']+32,127),
               (first['start']+40,1),(first['start']+48,1),(first['start']+56,1)]
    for offset,value in changes:
        bad = at(pristine,offset,value)
        c.check('pool-pristine-shape-'+str(offset),replace_root(base,0,replace_range(base[0],4416,bad)),status=-22)
    occupied = packed_metadata(f['regions'],[LOW])
    c.check('pool-pristine-has-accounted-owner',replace_root(base,0,replace_range(base[0],4416,occupied)),status=-22)


def owned_state_cases(c):
    f = fixture(); extras = sorted(f['available'])[:5]
    base = roots(f,[extras[0],0,extras[1],0,extras[2],0,extras[3],extras[4]],17)
    complete = f['initial'] | set(extras)
    for pa in sorted(f['initial']):
        c.check('missing-retained-initial-'+hex(pa),official_with_owners(base,f['regions'],complete-{pa}),status=-5)
    for pa in extras:
        c.check('missing-ledger-owner-'+hex(pa),official_with_owners(base,f['regions'],complete-{pa}),status=-5)
    unclaimed = sorted(f['available']-set(extras))[-1]
    c.check('extra-accounted-owner',official_with_owners(base,f['regions'],complete|{unclaimed}),status=-5)
    c.check('same-count-wrong-owner',official_with_owners(base,f['regions'],complete-{extras[0]}|{unclaimed}),status=-5)
    # A well-formed book may still name an initial retained frame or a policy-
    # admissible frame in a firmware/module hole. Both violate ownership.
    c.check('book-reuses-retained-page',replace_root(base,2,at(base[2],4128,min(f['initial']))),status=-5)
    c.check('book-page-outside-pool',replace_root(base,2,at(base[2],4128,HIGH-PAGE)),status=-5)
    used = f['pool']['used_metadata_bytes']
    decoded = decode_metadata(base[2][:used]); first=decoded['rows'][0]
    for label,offset,value in (
        ('magic',0,0),('version',8,2),('arenas',16,0),('first-offset',24,41),('end-offset',32,used-1),
        ('arena-magic',first['start'],0),('arena-pages',first['start']+8,0),
        ('arena-base',first['start']+16,LOW+PAGE),('reserved-count',first['start']+24,1),
        ('free-count',first['start']+32,128),('reserved0',first['start']+40,1),
        ('reserved1',first['start']+48,1),('reserved2',first['start']+56,1)):
        c.check('official-'+label,replace_root(base,2,at(base[2],offset,value)),status=-5)
        c.check('original-stage-'+label,replace_root(base,1,at(base[1],320+offset,value)),status=-5)
    for offset in (used,used+1,2048,4095):
        c.check('official-capacity-tail-'+str(offset),replace_root(base,2,octet(base[2],offset,0x80)),status=-5)
    original_extra = packed_metadata(f['regions'],f['initial']|{extras[0]})
    c.check('original-stage-extra-accounted-owner',replace_root(base,1,replace_range(base[1],320,original_extra)),status=-5)
    original_missing = packed_metadata(f['regions'],f['initial']-{min(f['initial'])})
    c.check('original-stage-missing-owner',replace_root(base,1,replace_range(base[1],320,original_missing)),status=-5)
    # All arenas are parsed even if every declared owner occurs in an earlier
    # arena. The last-arena padding bit is outside the six-page owner set.
    many = fixture([(LOW+i*8*PAGE,4*PAGE,1,1) for i in range(32)])
    many_roots = roots(many); mu=many['pool']['used_metadata_bytes']
    last = decode_metadata(many_roots[2][:mu])['rows'][-1]
    for index,stage in ((0,4416),(1,320),(2,0)):
        for label,offset in (('reserved',last['start']+56),('padding',last['end']-1)):
            data = octet(many_roots[index],stage+offset,0x80)
            c.check(f'last-arena-{index}-{label}',replace_root(many_roots,index,data),status=-22 if index==0 else -5)
    # A receipt arena index can be in range yet designate a different arena.
    claim = many_roots[1]
    claim = at(claim,176,1)
    claim = replace_range(claim,8512,claim[:256])
    c.check('claim-page-wrong-in-range-arena',replace_root(many_roots,1,claim),status=-5)
    # Malformed initial physical values remain ordinary numeric inputs. The
    # function checks membership; it never dereferences those physical values.
    for index in range(6):
        for label,offset,value in ((f'zero-page-{index}',128+index*8,0),
                                  (f'outside-index-{index}',176+index*8,32)):
            claim = at(base[1],offset,value)
            claim = replace_range(claim,8512,claim[:256])
            c.check('initial-owner-'+label,replace_root(base,1,claim),status=-5)
    for label,value in (('unaligned',LOW+1),('outside-window',HIGH),
                        ('duplicate',sorted(f['initial'])[1])):
        claim=at(base[1],128,value)
        claim=replace_range(claim,8512,claim[:256])
        c.check('initial-owner-'+label,replace_root(base,1,claim),status=-5)
    # Book admission precedes official metadata reconciliation.
    bad_owner = at(base[2],0,0)
    bad_book = at(bad_owner,4096,0)
    c.check('book-before-owned-metadata-precedence',replace_root(base,2,bad_book),status=-22)


def lifetime_cases(c):
    for number in range(4):
        rng = random.Random(SEED+number)
        f = fixture([(LOW+i*24*PAGE,(7,8,9,17,19,21,23,15)[i]*PAGE,1,1)
                     for i in range(8)],seed=number)
        available = set(f['available']); frames=[0]*64; generation=1
        transitions = maps = unmaps = reused = 0
        previously_owned = set()
        for step in range(40):
            before = roots(f,frames,generation)
            c.check(f'lifetime-{number}-{step}-live',before,status=0,phase='lifetime')
            occupied_slots = [i for i,pa in enumerate(frames) if pa]
            empty_slots = [i for i,pa in enumerate(frames) if not pa]
            following = frames.copy()
            if empty_slots and (not occupied_slots or rng.randrange(3)):
                slot = rng.choice(empty_slots)
                candidates = sorted(available-set(frames))
                pa = rng.choice(candidates)
                following[slot]=pa; maps+=1
                if pa in previously_owned: reused+=1
                previously_owned.add(pa)
            else:
                slot = rng.choice(occupied_slots)
                following[slot]=0; unmaps+=1
            proposed = roots(f,following,generation+1)
            c.check(f'lifetime-{number}-{step}-candidate',proposed,status=0,phase='lifetime')
            # A coordinator must commit metadata and its ledger coherently.
            # The terminal itself remains read-only for both mismatched cuts.
            only_metadata = proposed[2][:4096]+before[2][4096:]
            only_book = before[2][:4096]+proposed[2][4096:]
            c.check(f'lifetime-{number}-{step}-metadata-only',replace_root(before,2,only_metadata),status=-5,phase='lifetime')
            c.check(f'lifetime-{number}-{step}-book-only',replace_root(before,2,only_book),status=-5,phase='lifetime')
            frames,generation=following,generation+1; transitions+=1
        final = roots(f,[],generation+1)
        c.check(f'lifetime-{number}-all-anonymous-owners-removed',final,status=0,phase='lifetime')
        result=model(*final)
        assert result['owner_count']==6 and result['free_pages']==f['pool']['free_pages']-6
        c.lifetimes.append(dict(seed=SEED+number,authored_transitions=transitions,
            authored_maps=maps,authored_unmaps=unmaps,reused_physical_values=reused,
            final_anonymous_owners=0,initial_six_retained=True,
            native_allocator_calls=0,physical_pages_allocated=0,physical_pages_freed=0))


def main():
    import disk_init_anon_ownership_build_support as support
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path)
    parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--views-compiler-dir',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args(); output=args.output.resolve(); output.mkdir(parents=True,exist_ok=False)
    if args.build_report:
        built=support.verify(json.loads(args.build_report.read_text()))
    else:
        assert args.core_compiler and args.views_compiler_dir,'provide build report or both compiler paths'
        built=support.build(output/'native',args)
    report=dict(schema='heptakernel.disk-init-anon-ownership-qualification.v1',status='FAIL',output=str(output),
        native_build_report=support.identity(args.build_report or output/'native/report.json'),native_build=built,
        component_graph_only=True,actual_runtime_graph=False,default_mmap_integrated=False,
        guest_boots=0,syscalls_executed=0,native_allocator_calls=0,physical_pages_allocated=0,
        physical_pages_freed=0,physical_pages_zeroed=0,live_page_tables_modified=0,
        physical_policy_window=[LOW,HIGH],root_bytes=[POOL_BYTES,CLAIM_BYTES,OWNER_BYTES],
        full_linux_acceptance='HOLD')
    try:
        dependencies=[Path(__file__).resolve(),Path(pmm_reference.__file__).resolve(),
            Path(claim_reference.__file__).resolve(),ROOT/'tests/test_pmm_multi_arena.py']
        paths=sorted(set(support.source_paths()+dependencies))
        sources={str(path.relative_to(ROOT)):support.identity(path) for path in paths}
        for name,row in sources.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(Path(row['path']).read_bytes())
        report['source_inputs']=sources
        report['tools']=dict(python=support.identity(Path(sys.executable).resolve()))
        trace=output/'trace.jsonl.gz'
        with gzip.open(trace,'wt',encoding='utf-8') as stream:
            campaign=Campaign(built,support,stream)
            positive_cases(campaign);admission_cases(campaign);owned_state_cases(campaign);lifetime_cases(campaign)
        assert set(campaign.statuses)=={0,-22,-5}
        support.verify(built)
        for name,row in sources.items():
            assert support.identity(row['path'])==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        assert support.identity(report['tools']['python']['path'])==report['tools']['python']
        report.update(status='PASS',counts=dict(campaign.counts),native_status_counts=dict(campaign.statuses),
            phase_counts=dict(campaign.phases),authored_ownership_lifetimes=campaign.lifetimes,
            trace=support.identity(trace),all_source_tool_object_identities_reread=True,
            all_three_complete_readonly_roots_compared=True,all_canaries_retained=True,
            expected_metadata_from_independent_owner_set=True,
            original_claim_first_fit_not_replayed=True,
            provenance_scope='caller binds genuine pool and original claim; component reconciles supplied ownership only',
            lifecycle_scope='authored host snapshots; no allocator or physical operations')
    except BaseException as error:
        report['error']=repr(error)
        raise
    finally:
        support.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],counts=report['counts'],full_linux_acceptance='HOLD'),sort_keys=True))


if __name__=='__main__':
    main()
