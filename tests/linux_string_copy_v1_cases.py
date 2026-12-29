#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent byte-sequence model and fixed copy/concatenation catalogs."""
import random
MASK=(1<<64)-1
INVALID=(-256)&MASK
NAMES=('strcpy','stpcpy','strcat','strncat')

def model(name,source,destination,count):
    if name=='strncat' and count==0:return 0,destination
    start=destination.find(b'\0') if name in ('strcat','strncat') else 0
    if start<0:return INVALID,destination
    limit=min(len(source),count) if name=='strncat' else len(source)
    terminator=source.find(b'\0',0,limit)
    if terminator>=0:copied=terminator
    elif name=='strncat' and count<=len(source):copied=count
    else:return INVALID,destination
    if start+copied+1>len(destination):return INVALID,destination
    after=destination[:start]+source[:copied]+b'\0'+destination[start+copied+1:]
    return (copied if name=='stpcpy' else 0),after

def control_model(control,entry,source,destination,count):
    if control=='truncate-u64-count':return model(entry,source,destination,count&0xFFFFFFFF)
    if control=='overwrite-prefix':return model('strcpy',source,destination,None)
    result,after=model(entry,source,destination,count)
    if control=='stpcpy-return-start':return 0,after
    if control=='missing-nul':
        changed=bytearray(after);changed[source.index(0)]=91;return result,bytes(changed)
    raise ValueError(control)

def cases():
    for length in (*range(17),31,32,33,63,64):
        endings={-1}|(set(range(length)) if length<=5 else {0,length//2,length-1})
        for ending in sorted(endings):
            source=bytearray((index*37+19)%255+1 for index in range(length))
            if ending>=0:source[ending]=0
            for extent in sorted({0,1,max(0,length-1),length,length+1,length+7}):
                prefixes={-1}|({0,min(3,extent-1),extent-1} if extent else set())
                for prefix in sorted(prefixes):
                    destination=bytearray((index*53+61)%255+1 for index in range(extent))
                    if prefix>=0:destination[prefix]=0
                    for name in NAMES[:-1]:yield name,bytes(source),bytes(destination),None
                    for count in sorted({0,1,max(0,length-1),length,length+1,MASK}):
                        yield 'strncat',bytes(source),bytes(destination),count
    for byte in range(1,256):
        for name in NAMES:
            yield name,bytes([byte])*3+b'\0\xff',b'pre\0'+bytes([byte])*9,4 if name=='strncat' else None
    rng=random.Random(0x435059434154)
    for _ in range(256):
        sl,dl=rng.randrange(257),rng.randrange(513)
        source=bytearray(rng.randrange(1,256) for _ in range(sl))
        destination=bytearray(rng.randrange(1,256) for _ in range(dl))
        if sl and rng.randrange(4):source[rng.randrange(sl)]=0
        if dl and rng.randrange(4):destination[rng.randrange(dl)]=0
        count=rng.choice((0,1,sl,sl+1,1<<32,(1<<32)+1,1<<63,MASK))
        for name in NAMES:yield name,bytes(source),bytes(destination),count if name=='strncat' else None
    for length in (4095,4096,4097,65536):
        for ending in (-1,0,length//2,length-1):
            source=bytearray(b'\xf9'*length)
            if ending>=0:source[ending]=0
            for prefix in (0,5):
                destination=b'\x81'*prefix+b'\0'+b'\x87'*(length+7)
                for name in NAMES[:-1]:yield name,bytes(source),destination,None
                for count in (0,length-1,length,length+1,(1<<32)+1,MASK):
                    yield 'strncat',bytes(source),destination,count

def protected_cases():
    for length in (0,1,7,8,15,16,31,4095,4096,4097):
        for ended in (False,True):
            source=b'\x85'*length
            if ended and length:source=source[:-1]+b'\0'
            for destination in (b'',b'\0',b'\x91'*(length+1),b'x\0'+b'\x91'*length,b'\0'+b'\x91'*length):
                for name in NAMES[:-1]:yield name,source,destination,None
                for count in sorted({0,1,max(0,length-1),length,length+1,MASK}):
                    yield 'strncat',source,destination,count

def pointer_cases():
    for name in NAMES:
        for sl,dl in ((1<<63,4),(MASK,4),(4,1<<63),(4,MASK),(MASK,MASK)):
            yield name,sl,dl,1 if name=='strncat' else None,INVALID
        if name in ('strcpy','stpcpy'):
            yield name,0,4,None,INVALID
            yield name,0,0,None,INVALID
        else:
            yield name,4,0,1 if name=='strncat' else None,INVALID
            yield name,0,0,1 if name=='strncat' else None,INVALID
    for sl,dl in ((0,0),(4,4),(MASK,MASK),(1<<63,1<<63)):
        yield 'strncat',sl,dl,0,0
