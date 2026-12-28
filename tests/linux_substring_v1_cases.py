#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-search model and demand-boundary classification."""
from itertools import product
import random
MASK=(1<<64)-1
INVALID=(-256)&MASK
SIGNATURES={'strstr':[6,6],'strnstr':[6,6,1]}
def model(name,roots,scalars):
    hay,needle=roots
    end=needle.find(b'\0')
    if end<0:return INVALID
    pattern=needle[:end]
    if not pattern:return 0
    if name=='strstr':
        boundary=hay.find(b'\0')
        if boundary<0:return INVALID
        found=hay[:boundary].find(pattern)
        return MASK if found<0 else found
    count,=scalars
    if count<len(pattern):return MASK
    found=hay[:count].find(pattern)
    if found>=0:return found
    if count<=len(hay):return MASK
    # Failed complete windows leave only partial suffixes that could require
    # an out-of-view read. A mismatch inside an available suffix is decisive.
    first=max(0,len(hay)-len(pattern)+1)
    last=min(len(hay),count-len(pattern))
    return INVALID if any(pattern.startswith(hay[i:]) for i in range(first,last+1)) else MASK

def fixed_facts():
    facts=[('strstr',[b'',b'\0'],[],0),('strstr',[b'x',b'x\0'],[],INVALID),
      ('strstr',[b'a\0b\0',b'b\0'],[],MASK),('strnstr',[b'a\0b\0',b'b\0'],[3],2),
      ('strnstr',[b'',b'a'],[0],INVALID),('strnstr',[b'',b'a\0'],[0],MASK),
      ('strnstr',[b'x',b'yzz\0'],[2],MASK),('strnstr',[b'x',b'yzz\0'],[3],MASK),
      ('strnstr',[b'x',b'xzz\0'],[3],INVALID),('strnstr',[b'x',b'x\0'],[1<<32],0),
      ('strnstr',[b'xx',b'y\0'],[MASK],INVALID),('strstr',[b'aaaab\0',b'aab\0'],[],2)]
    for name,roots,scalars,expected in facts:assert model(name,roots,scalars)==expected
    return len(facts)
def strings(maximum):
    for length in range(maximum+1):
        for word in product((0,97,98),repeat=length):yield bytes(word)
def cases():
    for hay in strings(4):
        for needle in strings(3):
            yield 'strstr',[hay,needle],[],False
            for count in sorted({0,1,len(hay),len(hay)+1,1<<32,MASK}):
                yield 'strnstr',[hay,needle],[count],False
    for byte in range(256):
        hay=bytes([byte,0,byte,byte,0])
        for needle in (bytes([byte,0]),bytes([byte,byte,0]),b'\0'):
            yield 'strstr',[hay,needle],[],False
            for count in (0,2,4,MASK):yield 'strnstr',[hay,needle],[count],False
    rng=random.Random(0x48535542535452)
    for _ in range(256):
        hay=rng.randbytes(rng.randrange(65));needle=rng.randbytes(rng.randrange(9))
        if rng.randrange(2):hay+=b'\0'
        if rng.randrange(2):needle+=b'\0'
        yield 'strstr',[hay,needle],[],False
        for count in sorted({0,len(hay),len(hay)+1,1<<63,MASK}):yield 'strnstr',[hay,needle],[count],False
    for length in (0,1,31,4095,4096,65536):
        for hay in (b'a'*length,b'a'*length+b'b\0'):
            yield 'strstr',[hay,hay],[],True
            for count in (0,len(hay),MASK):yield 'strnstr',[hay,hay],[count],True
            for needle in (b'\0',b'b\0',b'aaab\0',b'a'*31+b'b\0'):
                yield 'strstr',[hay,needle],[],False
                for count in sorted({0,len(hay),len(hay)+1,MASK}):yield 'strnstr',[hay,needle],[count],False

def protected_cases():
    for length in (0,1,7,8,15,16,4095,4096):
        for hay in (b'a'*length,b'a'*length+b'\0',b'\0'+b'b'*length):
            for needle in (b'',b'\0',b'a\0',b'ab\0',b'b\0'):
                yield 'strstr',[hay,needle],[],False
                for count in sorted({0,len(hay),len(hay)+1,MASK}):yield 'strnstr',[hay,needle],[count],False
            for name in SIGNATURES:yield name,[hay,hay],[] if name=='strstr' else [MASK],True

def pointer_cases():
    for name in SIGNATURES:
        args=[] if name=='strstr' else [0]
        for invalid in (1<<63,MASK):
            yield name,[invalid,0],args,INVALID
            yield name,[0,invalid],args,INVALID
        yield name,[0,0],args,INVALID

CONTROLS=(
 ('nul_limited_strnstr','  needs_nul:bool = compare.ne(select_terminated,select_zero)',
  '  needs_nul:bool = compare.eq(select_terminated,select_zero)','strnstr',[b'a\0b\0',b'b\0'],[3]),
 ('false_empty_pattern','  branch empty_pattern returned(zero) select_limit(',
  '  branch empty_pattern missing() select_limit(','strstr',[b'',b'\0'],[]),
 ('unterminated_haystack','  string_ready:bool = compare.ne(hay_length,string_invalid)',
  '  string_ready:bool = compare.eq(hay_length,hay_length)','strstr',[b'x',b'x\0'],[]),
 ('narrowed_count','  branch needs_nul measure_haystack(select_hay,select_needle,select_length) begin(select_hay,select_needle,select_length,select_count)',
  '  narrow:u32 = int.cast(select_count) {"mode":"wrap"}\n  narrow_wide:u64 = int.cast(narrow) {"mode":"wrap"}\n  branch needs_nul measure_haystack(select_hay,select_needle,select_length) begin(select_hay,select_needle,select_length,narrow_wide)',
  'strnstr',[b'x\0',b'x\0'],[1<<32]),
)
