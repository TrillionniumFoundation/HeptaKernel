#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer-order specification and deterministic sort corpus."""
from itertools import product
import random
MASK64=(1<<64)-1
INVALID=(1<<64)-256
NAMES=("native_linux_sort_u64_v1","native_linux_sort_i64_v1")
CONTROLS=(
 ("signed-as-unsigned",NAMES[1],[0,1<<63,MASK64,1]),
 ("truncate-key32",NAMES[0],[(1<<32)|1,2,0]),
 ("omit-final-swap",NAMES[0],[1,2]),
)
def words(values):
    return b"".join((x&MASK64).to_bytes(8,"little") for x in values)
def values(raw):
    assert len(raw)%8==0
    return [int.from_bytes(raw[i:i+8],"little") for i in range(0,len(raw),8)]
def key(name,value):
    if name==NAMES[0]:return value
    if name==NAMES[1]:return value if value<1<<63 else value-(1<<64)
    raise ValueError("Unknown export")
def expected(name,payload,offset,count,declared_extent=None):
    extent=len(payload) if declared_extent is None else declared_extent
    if not (type(extent) is int and 0<=extent<1<<63 and
            type(offset) is int and 0<=offset<=extent and
            type(count) is int and 0<=count<1<<64 and count<=(extent-offset)//8):
        return INVALID,payload
    if count<2:return 0,payload
    if extent!=len(payload):raise ValueError("Cannot model an admitted artificial allocation")
    stop=offset+8*count
    ordered=sorted(values(payload[offset:stop]),key=lambda x:key(name,x))
    return 0,payload[:offset]+words(ordered)+payload[stop:]
def make(name,sequence,label,serial,offset=None,suffix=None):
    offset=serial%17 if offset is None else offset
    suffix=(serial*7)%19 if suffix is None else suffix
    before=bytes((i*29+serial+17)&255 for i in range(offset))
    after=bytes((i*13+serial+193)&255 for i in range(suffix))
    return dict(name=name,payload=before+words(sequence)+after,
                offset=offset,count=len(sequence),label=label,alignment=serial%8)
def cases():
    serial=0
    alphabet=(0,1,1<<63,MASK64)
    for length in range(6):
        for sequence in product(alphabet,repeat=length):
            for name in NAMES:
                yield make(name,sequence,"exhaustive-four-values-length-0-to-5",serial)
                serial+=1
    lengths=(0,1,2,3,4,5,6,7,8,9,15,16,17,31,32,33,63,64,65,127,128,129,
             255,256,257,511,512,513,1023,1024,1025,4096,8192)
    rng=random.Random(0x484941534f525431)
    for length in lengths:
        patterns=(
          ("ascending",list(range(length))),
          ("descending",list(range(length,0,-1))),
          ("same-key",[MASK64]*length),
          ("alternating-sign",[alphabet[i%4] for i in range(length)]),
          ("full-width",[rng.getrandbits(64) for _ in range(length)]))
        for label,sequence in patterns:
            for name in NAMES:
                yield make(name,sequence,"boundary-"+label,serial)
                serial+=1
    for i in range(512):
        length=rng.randrange(0,258)
        sequence=[rng.getrandbits(64) if i%3 else alphabet[rng.randrange(4)] for _ in range(length)]
        for name in NAMES:
            yield make(name,sequence,"seeded-full-width-and-duplicates",serial)
            serial+=1
    for length in (0,1,7,8,9,15,16,17,31,32,63,64,65,127):
        payload=bytes((i*23+length)&255 for i in range(length))
        shapes={(0,(length//8)+1),(0,1<<61),(0,MASK64),
                (length+1,0),(length+1,1),(1<<63,0),(MASK64,0),(MASK64,MASK64)}
        for offset,count in sorted(shapes):
            for name in NAMES:
                yield dict(name=name,payload=payload,offset=offset,count=count,
                           label="rejected-shape",alignment=serial%8)
                serial+=1
        for name in NAMES:
            yield dict(name=name,payload=payload,offset=length,count=0,
                       label="empty-at-end",alignment=serial%8)
            serial+=1
def guard_cases():
    for name in NAMES:
        for label,extent,offset,count,result in (
          ("inaccessible-empty",0,0,0,0),
          ("inaccessible-single",8,0,1,0),
          ("inaccessible-empty-at-end",17,17,0,0),
          ("inaccessible-short",7,0,1,INVALID),
          ("inaccessible-count-overflow",8,0,MASK64,INVALID),
          ("inaccessible-offset-overflow",8,MASK64,0,INVALID),
          ("inaccessible-length-high",1<<63,0,0,INVALID),
          ("inaccessible-length-max",MASK64,0,0,INVALID)):
            yield dict(name=name,label=label,kind="inaccessible",extent=extent,
                       offset=offset,count=count,expected_result=result)
        for count in (2,3,4,5,8,9,17,65):
            seq=[((i*0x9e3779b97f4a7c15)^(1<<63))&MASK64 for i in range(count-1,-1,-1)]
            prefix=count%7
            payload=bytes([0x43])*prefix+words(seq)
            yield dict(name=name,label="inaccessible-suffix-"+str(count),kind="tail",
                       payload=payload,offset=prefix,count=count)
def literal_checks():
    sample=words((MASK64,0,1<<63,(1<<63)-1))
    assert values(expected(NAMES[0],sample,0,4)[1])==[0,(1<<63)-1,1<<63,MASK64]
    assert values(expected(NAMES[1],sample,0,4)[1])==[1<<63,MASK64,0,(1<<63)-1]
    assert expected(NAMES[0],b"1234567",0,1)==(INVALID,b"1234567")
    assert expected(NAMES[1],b"",0,0)==(0,b"")
    assert expected(NAMES[0],b"X"*8,0,1)==(0,b"X"*8)
    assert expected(NAMES[0],b"",MASK64,0)[0]==INVALID
    return 6
