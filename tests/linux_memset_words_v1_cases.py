#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent integer/byte oracle and fixed word-fill boundary catalogs."""
import random
MASK=(1 << 64)-1
INVALID=(-256)&MASK

def model(bits,payload,offset,value,count):
    size=bits//8
    if len(payload)>(1 << 63)-1 or offset>len(payload) or count>(len(payload)-offset)//size:return INVALID,payload
    repeated=(value&((1 << bits)-1)).to_bytes(size,'little')*count
    return 0,payload[:offset]+repeated+payload[offset+len(repeated):]

def cases():
    rng=random.Random(0x484B574F524446)
    for bits in (16,32,64):
        width=bits//8
        for byte in range(256):
            for lane in range(width):yield bits,bytes(range(width*4+8)),lane,byte << (lane*8),3
        for length in range(4*width+2):
            payload=bytes((at*73+0xA5)&255 for at in range(length))
            for offset in sorted({0,1,width-1,width,length,length+1}):
                available=max(0,length-offset)//width
                for count in sorted({0,1,available,available+1,1 << 32,1 << 63,MASK}):
                    yield bits,payload,offset,0xFFEEDDCCBBAA9988,count
        for _ in range(256):
            length=rng.randrange(513);payload=rng.randbytes(length)
            offset=rng.choice((0,rng.randrange(length+1),length,length+1,1 << 32,1 << 63,MASK))
            count=rng.choice((0,rng.randrange(65),max(0,length-min(offset,length))//width,1 << 32,MASK))
            yield bits,payload,offset,rng.getrandbits(64),count
        for length in (4095,4096,4097,65536):
            payload=bytes([0xA5])*length
            for offset in (0,1,width-1,length):
                for count in sorted({0,(length-offset)//width,(length-offset)//width+1}):yield bits,payload,offset,MASK,count

def protected_cases():
    for bits in (16,32,64):
        width=bits//8
        for length in (0,1,width-1,width,width+1,31,32,4095,4096,4097):
            payload=bytes((at*31+0x45)&255 for at in range(length))
            for offset in sorted({0,1,width-1,length,length+1}):
                count=max(0,length-min(offset,length))//width
                for take in sorted({0,1,count,count+1,MASK}):yield bits,payload,offset,0x0123456789ABCDEF,take

def pointer_cases():
    for bits in (16,32,64):
        for extent in (1 << 63,MASK):
            for offset,count in ((0,0),(0,1),(extent,0)):yield bits,extent,offset,MASK,count,INVALID
        for offset,count,result in ((0,0,0),(0,1,INVALID),(1,0,INVALID),(MASK,0,INVALID)):
            yield bits,0,offset,MASK,count,result

CONTROLS=(
    ('wrong_word_endianness','  shift0:u64 = const() {"value":0}','  shift0:u64 = const() {"value":8}',16,bytes(8),0,0x1234,1),
    ('wrong_word_stride','  width:u64 = const() {"value":4}','  width:u64 = const() {"value":2}',32,bytes(16),0,0x12345678,2),
    ('ignored_destination_offset','  branch valid loop(root,offset,value,count) invalid()',
     '  wrong_offset:u64 = const() {"value":0}\n  branch valid loop(root,wrong_offset,value,count) invalid()',16,bytes(8),2,0x1234,2),
    ('reject_exact_capacity','  count_ok:bool = compare.le(count,available_words)',
     '  count_ok:bool = compare.lt(count,available_words)',16,bytes(8),0,0x1234,4))

def control_model(name,bits,payload,offset,value,count):
    if name=='reject_exact_capacity':return INVALID,payload
    data=bytearray(payload);width=bits//8;word=bytearray((value&((1 << bits)-1)).to_bytes(width,'little'));stride=width
    if name=='wrong_word_endianness':word[0]=word[1]
    elif name=='wrong_word_stride':stride=2
    elif name=='ignored_destination_offset':offset=0
    else:raise ValueError(name)
    for item in range(count):
        at=offset+item*stride;data[at:at+width]=word
    return 0,bytes(data)
