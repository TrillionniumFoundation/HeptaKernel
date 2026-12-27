# SPDX-License-Identifier: GPL-2.0-only
"""Replay complete fixed ELF layout and initial-stack original-main traces."""
import gzip
import hashlib
import random
import struct
from pathlib import Path
import disk_init_fault_controls_matrix_support as roles

require = roles.require
sha = lambda raw: hashlib.sha256(raw).hexdigest()
WORDS = lambda *values: struct.pack('<' + 'Q' * len(values), *values)
DEFAULT = (0x40002000, 0x40000180, 0x40000040, 56, 2)
CONTROLS = (
    ('missing-initialization', b'  clear_end:usize = const() {"value":4096}', b'  clear_end:usize = const() {"value":0}'),
    ('short-initialization', b'  clear_end:usize = const() {"value":4096}', b'  clear_end:usize = const() {"value":3903}'),
    ('nonzero-initialization', b'  clear_zero:u8 = const() {"value":0}', b'  clear_zero:u8 = const() {"value":1}'),
    ('argc', b'  w_one:u64 = const() {"value":1}', b'  w_one:u64 = const() {"value":0}'),
    ('argv-pointer', b'  w_strings:u64 = const() {"value":4032}', b'  w_strings:u64 = const() {"value":4024}'),
    ('nul-terminator', b'  w_path_tail:u64 = const() {"value":116}', b'  w_path_tail:u64 = const() {"value":372}'),
)


def layout_catalog(observer):
    def row(label, image, metadata, status, lengths=None):
        roots = (image, metadata, b'\xa5' * 40)
        return label, roots, status, list(lengths or map(len, roots))
    for code in (256, 512, 4096):
        for data in (0, 1, 4096):
            image = observer.authored_image(code, data, 0x40000000 + code - 1)
            require(observer.admission_oracle.reference(image) == 0, 'Catalog ELF is not fully admitted')
            yield row(f'complete-elf-{code}-{data}', image, observer.header_metadata(image), 0)
    image = observer.authored_image(); metadata = observer.header_metadata(image)
    for word in range(4):
        changed = bytearray(metadata); changed[word * 8] ^= 1
        yield row(f'metadata-mismatch-{word}', image, bytes(changed), 2)
    for root, size in ((0,175),(0,65537),(1,31),(1,33),(2,39),(2,41)):
        lengths = [8192,32,40]; lengths[root] = size
        yield row(f'root-shape-{root}-{size}', image, metadata, 1, lengths)
    for label, offset, encoding, value in (
        ('dynamic',16,'H',3), ('code-flags',68,'I',4), ('code-memsz',104,'Q',4095),
        ('data-offset',128,'Q',8192), ('data-flags',124,'I',4), ('data-vaddr',136,'Q',0x40005000),
        ('data-memsz',160,'Q',8192), ('header-coverage',96,'Q',175)):
        changed = bytearray(image); struct.pack_into('<' + encoding, changed, offset, value)
        yield row(label, bytes(changed), metadata, 8)


def initial_stack_roots():
    rng = random.Random(0x4152475630)
    page = bytes(rng.randrange(1, 256) for _ in range(4096)); receipt = rng.randbytes(16)
    return rng, page, receipt


def stack_catalog(_observer=None):
    rng, page, receipt = initial_stack_roots()
    def row(label, request, status, lengths=None):
        roots = (request, page, receipt)
        return label, roots, status, list(lengths or map(len, roots))
    base = DEFAULT[0]
    accepted = [DEFAULT, (4096,8192,12288,56,1), ((1<<47)-4096,4096,8192,56,128),
        (base,DEFAULT[1],base-112,56,2), (base,DEFAULT[1],base-7168,56,128),
        (base,DEFAULT[1],base+4096,56,2), (base,4096,(1<<47)-8192,56,128)]
    for index, values in enumerate(accepted):
        yield row(f'accepted-boundary-{index}', WORDS(*values), 0)
    for index in range(16):
        values = (rng.randrange(2,0x10000)*4096, 0x40000180+rng.randrange(512), 0x40000040,56,rng.randrange(1,129))
        yield row(f'accepted-random-{index}', WORDS(*values), 0)
    yield row('existing-single-short-argv-model', WORDS(0x601000,0x4000b0,0x400040,56,2), 0)
    for field, values in ((0,(0,1,4095,4097,1<<47,(1<<64)-4096)),
        (1,(0,4095,1<<47,base,base+4095)),
        (2,(0,4095,(1<<47)-8192+1,(1<<64)-1,base-111,base+4095)),
        (3,(0,55,57)), (4,(0,129,(1<<64)-1))):
        for value in values:
            changed = list(DEFAULT); changed[field] = value
            yield row(f'field-{field}-{value}', WORDS(*changed), 3)
    request = WORDS(*DEFAULT)
    for size in (0,1,39,41):
        yield row(f'request-size-{size}', (request+bytes(41))[:size], 1)
    for root, sizes in ((1,(0,4095,4097)),(2,(0,15,17))):
        for size in sizes:
            lengths = [40,4096,16]; lengths[root] = size
            yield row(f'root-{root}-size-{size}', request, 2, lengths)
    yield row('request-shape-before-other-shapes', request, 1, (39,4095,15))


def expected(kind, before, status):
    if status:
        return before
    if kind == 'layout':
        return before[:2] + (WORDS(0x40002000,struct.unpack_from('<Q',before[0],24)[0],0x40000040,56,2),)
    require(kind == 'stack', 'Unknown original-main trace kind')
    base,entry,phdr,phent,phnum = struct.unpack('<5Q',before[0])
    page = bytearray(4096)
    page[3904:4032] = WORDS(1,base+4032,0,0,3,phdr,4,phent,5,phnum,6,4096,9,entry,0,0)
    page[4032:] = b'/bin/init\0'+bytes(54)
    return before[:1] + (bytes(page), WORDS(base+3904,192))


def allocation_ranges(ranges, lengths):
    require(type(ranges) is list and len(ranges) == len(lengths), 'Wrong root allocation count')
    for pair in ranges:
        require(type(pair) is list and len(pair) == 2 and all(type(v) is int for v in pair) and
            0 < pair[0] < pair[1] <= 1<<64, 'Invalid root allocation geometry')
    require(ranges == sorted(ranges) and all(a[1] <= b[0] for a,b in zip(ranges,ranges[1:])) and
        sorted(b-a for a,b in ranges) == sorted(n+64 for n in lengths), 'Incomplete or overlapping guarded roots')


def trace_row(kind, actual, wanted):
    label, before, status, lengths = wanted
    keys = ('inputs_sha256','outputs_sha256') if kind == 'layout' else ('input_sha256','output_sha256')
    require(set(actual) == {'label','status','root_lengths',*keys,'before_hex','after_hex','allocation_ranges'} and
        actual['label'] == label and type(actual['status']) is int and actual['status'] == status and
        actual['root_lengths'] == lengths and all(type(n) is int for n in actual['root_lengths']),
        'Missing, reordered or differently shaped original case')
    require(type(actual['before_hex']) is list and len(actual['before_hex']) == 3 and
        type(actual['after_hex']) is list and len(actual['after_hex']) == 3 and
        all(type(v) is str for v in actual['before_hex']+actual['after_hex']), 'Invalid complete root encoding')
    observed_before = tuple(bytes.fromhex(v) for v in actual['before_hex'])
    observed_after = tuple(bytes.fromhex(v) for v in actual['after_hex'])
    require(observed_before == before and observed_after == expected(kind, before, status) and
        actual[keys[0]] == [sha(v) for v in before] and actual[keys[1]] == [sha(v) for v in observed_after],
        'Complete original input/output root or semantic result differs')
    allocation_ranges(actual['allocation_ranges'], list(map(len,before)))
    return {k:actual[k] for k in ('label','status','root_lengths',*keys)}


def readback(kind, observer, report, directory):
    path = Path(directory)/'calls.jsonl.gz'
    require(report['trace'] == roles.identity(path), 'Original trace changed or moved')
    catalog = list((layout_catalog if kind == 'layout' else stack_catalog)(observer))
    count, successes, total = 0, 0, 0
    with gzip.open(path,'rb') as stream:
        for wanted in catalog:
            line = stream.readline()
            require(line and line.endswith(b'\n'), 'Truncated original trace')
            row = trace_row(kind, roles.strict_json(line), wanted)
            require(count < len(report['cases']) and report['cases'][count] == row, 'Case summary differs from full trace')
            count += 1; successes += wanted[2] == 0; total += sum(map(len,wanted[1]))
        require(stream.read() == b'' and len(report['cases']) == count, 'Extra original trace cases')
    require((count,successes) == ((27,9) if kind == 'layout' else (58,24)) and
        report['native_calls'] == count and report['accepted_calls'] == successes and
        report['complete_root_bytes_compared'] == total and
        all(type(report[k]) is int for k in ('native_calls','accepted_calls','complete_root_bytes_compared')),
        'Original native case totals differ')
    return dict(status='PASS',complete_payload_calls_replayed=count,complete_payload_bytes_replayed=total,
        successful_calls=successes,refused_calls=count-successes,saved_canary_bytes=0,new_native_calls=0)


def mutant_roots(name):
    _,page,receipt = initial_stack_roots(); before = (WORDS(*DEFAULT),page,receipt)
    good = expected('stack',before,0); changed = bytearray(good[1])
    if name == 'missing-initialization': changed[:3904] = page[:3904]
    elif name == 'short-initialization': changed[3903] = page[3903]
    elif name == 'nonzero-initialization': changed[:3904] = b'\1'*3904
    elif name == 'argc': struct.pack_into('<Q',changed,3904,0)
    elif name == 'argv-pointer': struct.pack_into('<Q',changed,3912,DEFAULT[0]+4024)
    elif name == 'nul-terminator': changed[4041] = 1
    else: raise ValueError('Unknown stack source mutation')
    return before, good, (before[0],bytes(changed),good[2])
