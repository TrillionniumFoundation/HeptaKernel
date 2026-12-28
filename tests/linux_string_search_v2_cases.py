#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-slice oracle and deterministic string-search corpus."""
from __future__ import annotations
import random
MASK = (1 << 64) - 1
MAXIMUM = (1 << 63) - 1
INVALID = (-256) & MASK
NAMES = ('strcmp', 'strncmp', 'strchr', 'strchrnul', 'strrchr')


def expected(name, roots, args):
    if any(len(root) > MAXIMUM for root in roots): return INVALID
    if name in NAMES[:2]:
        count = args[0] if name == 'strncmp' else None
        available = min(map(len, roots))
        limit = available if count is None else min(available, count)
        a, b = (root[:limit] for root in roots)
        first_nul = min((i for i in (a.find(b'\0'),b.find(b'\0')) if i >= 0),default=limit)
        a, b = a[:first_nul+1], b[:first_nul+1]
        if a != b: return (1 if a > b else -1) & MASK
        if first_nul < limit or (count is not None and limit == count): return 0
        return INVALID
    root, = roots
    value, = args
    zero = root.find(b'\0')
    span = root if zero < 0 else root[:zero+1]
    needle = bytes([value & 255])
    found = span.rfind(needle) if name == 'strrchr' else span.find(needle)
    if name == 'strrchr' and zero < 0: return INVALID
    if found >= 0: return found
    if zero < 0: return INVALID
    return zero if name == 'strchrnul' else MASK


def cases():
    rng = random.Random(0x5354525345415243)
    for a in range(256):
        for b in range(256):
            roots = [bytes([a,0,0xA5]),bytes([b,0,0x5A])]
            yield 'strcmp',roots,[],f'byte-pair-{a}-{b}'
            yield 'strncmp',roots,[1],f'byte-pair-{a}-{b}'
    payloads = (b'',b'\0',b'a',b'b',b'aa',b'ab',b'a\0',b'a\0x',b'a\0y',b'ab\0',b'a\x80\0',b'\xff\0',b'\0suffix')
    for a in payloads:
        for b in payloads:
            yield 'strcmp',[a,b],[],'short-boundaries'
            for n in sorted({0,1,2,3,len(a),len(b),max(len(a),len(b))+1,1<<32,1<<63,MASK}):
                yield 'strncmp',[a,b],[n],'short-boundaries-full-count'
    text = bytes(range(1,256))+bytes(range(255,0,-1))+b'\0hidden\xff'
    for byte in range(256):
        for alias in (byte,byte | (0xDEADBEEF << 32),byte | 0xFFFFFF00):
            for name in NAMES[2:]: yield name,[text],[alias],'all-characters-and-carriers'
    for root in payloads:
        for value in (0,1,97,98,120,128,255,256,257,1<<32,1<<63,MASK):
            for name in NAMES[2:]: yield name,[root],[value],'short-search-boundaries'
    for size in (0,1,7,8,15,16,17,31,63,64,65,255,4095,4096,4097,65536):
        a = b'q'*size+b'\0after-left'
        for b in (a,b'q'*size+b'r\0',b'q'*size+b'\0after-right',b'q'*max(size-1,0)+b'\x80\0'):
            yield 'strcmp',[a,b],[],'long-prefix'
            for n in sorted({0,size,size+1,size+2,MASK}): yield 'strncmp',[a,b],[n],'long-prefix-count'
        for root in (b'q'*size,b'q'*size+b'\0',b'x'+b'q'*size+b'x\0ignoredx'):
            for value in (0,113,120,255,MASK,1<<63):
                for name in NAMES[2:]: yield name,[root],[value],'long-search'
    for _ in range(1600):
        a = rng.randbytes(rng.randrange(1025))
        if rng.randrange(3): a += b'\0'
        b = bytearray(a)
        if b and rng.randrange(2): b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        if rng.randrange(4) == 0: b = b[:rng.randrange(len(b)+1)]
        yield 'strcmp',[a,bytes(b)],[],'deterministic-random'
        yield 'strncmp',[a,bytes(b)],[rng.choice((rng.randrange(2049),MASK))],'deterministic-random'
        value = rng.getrandbits(64)
        for name in NAMES[2:]: yield name,[a],[value],'deterministic-random'


def protected_cases():
    for size in (0,1,7,8,15,16,17,63,64,4095,4096):
        a = b'q'*size
        for roots in ([a,a],[a+b'\0',a+b'\0'],[a+b'\0',a+b'r'],[b'x',b'y'],[b'\0',b'\0']):
            yield 'strcmp',roots,[],'protected-compare'
            for n in sorted({0,size,size+1,MASK}): yield 'strncmp',roots,[n],'protected-count'
        for root in (a,a+b'\0',b'x'+a+b'x\0',b'x'):
            for value in (0,113,120,MASK):
                for name in NAMES[2:]: yield name,[root],[value],'protected-search'


def inaccessible_cases():
    for name in NAMES:
        arity = 2 if name in NAMES[:2] else 1
        for large in (1<<63,MASK):
            for root in range(arity):
                lengths = [1]*arity; lengths[root] = large
                yield name,lengths,[] if name == 'strcmp' else [MASK],INVALID
        if name == 'strncmp':
            for lengths in ((0,0),(0,1),(1,0),(1,1)): yield name,lengths,[0],0
            for lengths in ((0,0),(0,1),(1,0)): yield name,lengths,[1],INVALID
        elif name == 'strcmp':
            for lengths in ((0,0),(0,1),(1,0)): yield name,lengths,[],INVALID
        else: yield name,[0],[0],INVALID


def literal_controls():
    rows = [
        ('strcmp',[b'\xff\0',b'\x80\0'],[],1),
        ('strcmp',[b'\x80\0',b'\xff\0'],[],MASK),
        ('strcmp',[b'a\0X',b'a\0Y'],[],0),
        ('strcmp',[b'a',b'b'],[],MASK),('strcmp',[b'a',b'a'],[],INVALID),
        ('strcmp',[b'',b''],[],INVALID),('strncmp',[b'',b''],[0],0),
        ('strncmp',[b'a',b'a'],[1],0),('strncmp',[b'a',b'a'],[2],INVALID),
        ('strncmp',[b'a\0',b'a\0'],[MASK],0),('strncmp',[b'a',b'b'],[MASK],MASK),
        ('strncmp',[b'ab\0',b'ac\0'],[1],0),('strchr',[b'abac\0'],[97],0),
        ('strchr',[b'abac\0'],[0],4),('strchr',[b'ab\0x'],[120],MASK),
        ('strchr',[b'abc'],[97],0),('strchr',[b'abc'],[120],INVALID),
        ('strchrnul',[b'ab\0x'],[120],2),('strchrnul',[b'abc'],[98],1),
        ('strchrnul',[b'abc'],[120],INVALID),('strrchr',[b'abac\0a'],[97],2),
        ('strrchr',[b'abac\0'],[0],4),('strrchr',[b'abc'],[97],INVALID),
        ('strrchr',[b'ab\0x'],[120],MASK),('strrchr',[b'\xff\0'],[MASK],0),
        ('strchr',[b'\xff\0'],[MASK],0),('strchrnul',[b'\xff\0'],[1<<63],1),
    ]
    for name,roots,args,value in rows:
        if expected(name,roots,args) != value:
            raise ValueError(f'Independent literal differs: {name} {roots!r} {args}')
    return len(rows)


def alias_cases():
    for payload,left,right in ((b'abc\0',0,0),(b'aa\0',0,1),(b'\xff\0\x80\0',0,2),(b'abc\0',4,4)):
        yield 'strcmp',payload,left,right,[]
        for count in (0,1,2,MASK): yield 'strncmp',payload,left,right,[count]
