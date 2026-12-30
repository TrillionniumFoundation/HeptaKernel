#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-integer model for complete bitmap copy, tail clearing and extension."""
from __future__ import annotations
from copy import deepcopy

MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
EXPORTS={
    'clear_tail':'native_linux_bitmap_copy_clear_tail64_v1',
    'extend':'native_linux_bitmap_copy_and_extend64_v1',
}


def case(name,operation,source,count=64,size=None,*,output=None,source_offset=0,source_length=None,
         output_offset=0,output_length=None):
    assert operation in EXPORTS
    if size is None:size=count
    assert operation!='clear_tail' or size==count
    source=bytes(source);output=bytes([0xA5])*24 if output is None else bytes(output)
    return dict(id=name,operation=operation,count=count,size=size,roots_hex=[source.hex(),output.hex()],
        views=[dict(root=0,offset=source_offset,length=len(source)-source_offset if source_length is None else source_length),
               dict(root=1,offset=output_offset,length=len(output)-output_offset if output_length is None else output_length)])


def metadata(source_length,output_length,raw_count,raw_size,*,raw_count_mode=False,raw_size_mode=False,strict_count_order=False):
    assert all(type(value) is int and 0<=value<=MASK for value in (source_length,output_length,raw_count,raw_size))
    count=raw_count if raw_count_mode else raw_count&U32
    size=raw_size if raw_size_mode else raw_size&U32
    source_bytes=((count+63)//64)*8;destination_bytes=((size+63)//64)*8
    if output_length>4096:stage='destination-cap'
    elif source_length>4096:stage='source-cap'
    elif count>32768:stage='count-bound'
    elif size>32768:stage='size-bound'
    elif (count>size if strict_count_order else source_bytes>destination_bytes):stage='word-order'
    elif destination_bytes>output_length:stage='destination-extent'
    elif source_bytes>source_length:stage='source-extent'
    else:stage='admitted'
    ok=stage=='admitted'
    return dict(admitted=ok,stage=stage,normalized_count=count,normalized_size=size,
                required_source_bytes=source_bytes if ok else None,
                required_destination_bytes=destination_bytes if ok else None)


def admitted(source_length,output_length,raw_count,raw_size):
    return metadata(source_length,output_length,raw_count,raw_size)['admitted']


def model(row,*,skip_clear=False,logical_clear_end=False,skip_copy=False,strict_count_order=False,
          raw_count_mode=False,raw_size_mode=False):
    assert row['operation'] in EXPORTS and all(type(row[key]) is int and 0<=row[key]<=MASK for key in ('count','size'))
    assert row['operation']!='clear_tail' or row['size']==row['count']
    roots=[bytes.fromhex(text) for text in row['roots_hex']]
    assert len(roots)==len(row['views'])==2
    for index,view in enumerate(row['views']):
        assert set(view)=={'root','offset','length'} and view['root']==index
        assert all(type(value) is int for value in view.values())
        assert 0<=view['offset']<=len(roots[index]) and 0<=view['length']<=len(roots[index])-view['offset']
    source,destination=row['views']
    info=metadata(source['length'],destination['length'],row['count'],row['size'],
                  raw_count_mode=raw_count_mode,raw_size_mode=raw_size_mode,strict_count_order=strict_count_order)
    changed=bytearray(roots[1])
    if info['admitted']:
        begin,length=destination['offset'],destination['length']
        value=int.from_bytes(roots[1][begin:begin+length],'little')
        copy_bytes=info['required_source_bytes'];copy_mask=(1<<(copy_bytes*8))-1
        if not skip_copy:
            original=int.from_bytes(roots[0][source['offset']:source['offset']+copy_bytes],'little')
            value=(value&~copy_mask)|original
        if not skip_clear:
            first=info['normalized_count']
            last=info['normalized_size'] if logical_clear_end else info['required_destination_bytes']*8
            assert last>=first, 'Only safe nonwrapping incorrect witnesses are admitted'
            clear_mask=((1<<last)-1)^((1<<first)-1)
            value&=~clear_mask
        changed[begin:begin+length]=value.to_bytes(length,'little')
    return dict(**info,return_u64=0 if info['admitted'] else BAD,
                roots_after_hex=[roots[0].hex(),changed.hex()],original_c_admitted=info['admitted'])


def cases():
    for operation in EXPORTS:
        for byte in range(256):
            for count in range(9):
                size=count if operation=='clear_tail' else 128
                yield case(f'byte-domain/{operation}/{byte}/{count}',operation,
                           bytes([byte])+b'\xFF'*15,count,size)
        sizes=(0,1,31,32,63,64,65,127,128,129,191,192)
        for count in range(130):
            for size in ((count,) if operation=='clear_tail' else sizes):
                source=bytes((i*37+count*11+5)&255 for i in range(32))
                yield case(f'word-edges/{operation}/{count}/{size}',operation,source,count,size,output=b'\xD3'*40)
        lengths=(0,1,7,8,9,15,16,17,23,24)
        pairs=tuple((count,count) for count in (0,1,64,65,128,129)) if operation=='clear_tail' else (
            (0,0),(0,1),(1,1),(64,1),(65,64),(1,65),(65,65),(129,129))
        for source_length in lengths:
            for output_length in lengths:
                for count,size in pairs:
                    yield case(f'extent/{operation}/{source_length}/{output_length}/{count}/{size}',
                        operation,bytes(range(32)),count,size,source_length=source_length,
                        output=b'\xA7'*32,output_length=output_length)
        for source_offset in range(8):
            for output_offset in range(8):
                size=65 if operation=='clear_tail' else 129
                yield case(f'views/{operation}/{source_offset}/{output_offset}',operation,
                    bytes(range(48)),65,size,source_offset=source_offset,source_length=24,
                    output=b'\xE9'*48,output_offset=output_offset,output_length=32)
        highs=(0,1<<32,1<<63,MASK&~U32)
        if operation=='clear_tail':
            for high in highs:
                for low in (0,1,63,64,65,32768,32769,U32):
                    count=high|low
                    yield case(f'carriers/{operation}/{count}',operation,b'\xB5'*4096,count,count,output=b'\xC9'*4096)
        else:
            for high_count,high_size in ((0,0),(1<<32,0),(0,1<<32),(1<<63,0),(0,1<<63),(MASK&~U32,MASK&~U32)):
                for low_count,low_size in ((0,0),(0,65),(1,65),(64,1),(65,64),(32768,32767),(32768,32768),(32769,32768),(1,U32)):
                    count,size=high_count|low_count,high_size|low_size
                    yield case(f'carriers/{operation}/{count}/{size}',operation,b'\xB5'*4096,count,size,output=b'\xC9'*4096)
        maximum_pairs=tuple((count,count) for count in (0,1,32767,32768,32769,U32)) if operation=='clear_tail' else (
            (0,0),(0,32768),(1,32767),(32767,32768),(32768,32767),(32768,32768),(32769,32768),(32768,32769))
        for count,size in maximum_pairs:
            for byte in (0,0x55,0xAA,0xFF):
                yield case(f'maximum/{operation}/{count}/{size}/{byte}',operation,
                    bytes([byte])*4096,count,size,output=b'\xDB'*4096)
        for source_length,output_length in ((4096,4096),(4097,4096),(4096,4097),(4097,4097)):
            for count in (0,1):
                yield case(f'caps/{operation}/{source_length}/{output_length}/{count}',operation,
                    b'\xFF'*source_length,count,count,output=b'\xEF'*output_length)


def protected_cases():
    counts=(0,1,7,8,31,32,63,64,65,127,128,129)
    for operation in EXPORTS:
        pairs=tuple((count,count) for count in counts) if operation=='clear_tail' else (
            *tuple((count,count) for count in counts),*tuple((count,count+64) for count in counts),
            (63,1),(64,1),(128,65),(65,64))
        for index,(count,size) in enumerate(pairs):
            source_bytes=((count+63)//64)*8;destination_bytes=((size+63)//64)*8
            yield case(f'protected/{operation}/{index}/{count}/{size}',operation,
                       b'\xB7'*source_bytes,count,size,output=b'\xD5'*destination_bytes)
            if source_bytes:
                yield case(f'protected/short-source/{operation}/{index}/{count}/{size}',operation,
                           b'\xB7'*(source_bytes-1),count,size,output=b'\xD5'*destination_bytes)
            if destination_bytes:
                yield case(f'protected/short-destination/{operation}/{index}/{count}/{size}',operation,
                           b'\xB7'*source_bytes,count,size,output=b'\xD5'*(destination_bytes-1))


def persistent_cases():
    states=[bytes(range(40)),b'\xD3'*40]
    plan=(('clear_tail',63,63,40),('extend',65,129,40),('extend',64,1,40),
          ('extend',65,64,40),('clear_tail',(1<<32)+1,(1<<32)+1,40),
          ('extend',0,128,40),('extend',0,0,40),('extend',1,(1<<32)+65,40),
          ('extend',129,193,7),('clear_tail',64,64,40))
    rows=[]
    changes={2:[dict(root=1,offset=39,value=0x73)],4:[dict(root=0,offset=0,value=0xB3)],
             7:[dict(root=1,offset=31,value=0x4A)]}
    for index,(operation,count,size,length) in enumerate(plan):
        updates=changes.get(index,[])
        for update in updates:
            raw=bytearray(states[update['root']]);raw[update['offset']]=update['value'];states[update['root']]=bytes(raw)
        row=case(f'retained/{index}',operation,states[0],count,size,output=states[1],output_length=length)
        row['caller_updates']=deepcopy(updates)
        rows.append(row);states=[bytes.fromhex(text) for text in model(row)['roots_after_hex']]
    return rows


def raw_pointer_cases():
    lengths=(0,7,4096,4097,(1<<63)-1,1<<63,MASK)
    for operation in EXPORTS:
        pairs=tuple((value,value) for value in (0,1,64,65,32769,U32,1<<32,(1<<32)+1,1<<63,MASK)) if operation=='clear_tail' else (
            (0,0),(0,1),(1,0),(1,1),(64,1),(65,64),(1,65),(32769,32768),(0,32769),
            (1<<32,1<<32),(1<<32,0),(0,1<<32),((1<<32)+1,1),(1,(1<<32)+65),
            (1<<63,0),(0,1<<63),(MASK,MASK),(MASK,0))
        for source_length in lengths:
            for output_length in lengths:
                for count,size in pairs:
                    ok=admitted(source_length,output_length,count,size)
                    if ok and (count&U32 or size&U32):continue
                    yield dict(id=f'raw/{operation}/{source_length}/{output_length}/{count}/{size}',
                        operation=operation,source_length=source_length,output_length=output_length,
                        count=count,size=size,expected_return=0 if ok else BAD)


def variants(source):
    items=(
        ('skips-tail-clear','  clear_count:u64 = int.sub.wrap(clear_end,clear_start)',
         '  clear_count:u64 = const() {"value":0}',
         case('incorrect/clear','clear_tail',b'\xFF'*8,1,1,output=b'\xA5'*16)),
        ('clears-only-logical-size','  clear_end:u64 = int.shl.checked(clear_extent,to_bits)',
         '  clear_end:u64 = int.cast(clear_size) {"mode":"wrap"}',
         case('incorrect/logical-end','extend',b'\xFF'*8,1,65,output=b'\xFF'*24)),
        ('skips-copy','  copy_result:u64 = call(copy_source,copy_destination,copy_count) {"function":"native_linux_bitmap_copy64_v1"}',
         '  copy_zero:u64 = const() {"value":0}\n  copy_result:u64 = call(copy_source,copy_destination,copy_zero) {"function":"native_linux_bitmap_copy64_v1"}',
         case('incorrect/copy','clear_tail',b'\x55'*8,64,64,output=b'\xA5'*16)),
        ('rejects-same-word-count','  extent_order:bool = compare.le(copy_bytes,size_bytes)',
         '  extent_order:bool = compare.le(word_count,word_size)',
         case('incorrect/same-word','extend',b'\xFF'*8,64,1,output=b'\xA5'*16)),
        ('raw-count','  normalized_count:u64 = bit.and(normal_raw_count,u32_mask)',
         '  normalized_count:u64 = int.cast(normal_raw_count) {"mode":"wrap"}',
         case('incorrect/count-carrier','clear_tail',b'\xFF'*8,(1<<32)+1,(1<<32)+1,output=b'\xA5'*16)),
        ('raw-size','  normalized_size:u64 = bit.and(normal_raw_size,u32_mask)',
         '  normalized_size:u64 = int.cast(normal_raw_size) {"mode":"wrap"}',
         case('incorrect/size-carrier','extend',b'\xFF'*8,1,(1<<32)+65,output=b'\xA5'*24)),
    )
    for name,before,after,witness in items:
        assert source.count(before)==1,name
        yield name,source.replace(before,after,1),witness


def incorrect_outcome(name,witness):
    flags={'skips-tail-clear':'skip_clear','clears-only-logical-size':'logical_clear_end',
           'skips-copy':'skip_copy','rejects-same-word-count':'strict_count_order',
           'raw-count':'raw_count_mode','raw-size':'raw_size_mode'}
    return model(deepcopy(witness),**{flags[name]:True})
