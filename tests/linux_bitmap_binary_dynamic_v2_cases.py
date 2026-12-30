#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-integer model and finite observations for dynamic Linux bitmap binary calls."""
from __future__ import annotations
from copy import deepcopy
from itertools import product

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
BAD = (-22) & MASK
EXPORTS = {op:'native_linux_bitmap_'+op+'64_v2' for op in ('and','or','xor','andnot')}


def case(name, operation='and', nbits=8, *, right_offset=16, destination=None,
         pair=None, offsets=(0,0), lengths=None):
    roots=[b'\xA5'*16 if destination is None else bytes(destination),
           bytes(range(32)) if pair is None else bytes(pair)]
    if lengths is None:lengths=tuple(len(raw)-offset for raw,offset in zip(roots,offsets))
    return dict(id=name,operation=operation,nbits=nbits,right_offset=right_offset,
                roots_hex=[raw.hex() for raw in roots],
                views=[dict(root=index,offset=offset,length=length)
                       for index,(offset,length) in enumerate(zip(offsets,lengths))])


def admission(lengths, raw_nbits, right_offset, *, variant=None):
    assert len(lengths)==2
    assert all(type(x) is int and 0<=x<=MASK for x in (*lengths,raw_nbits,right_offset))
    count=raw_nbits%4294967296
    if variant=='size-wrap32':required=(((count+63)%4294967296)//64)*8
    else:required=((count+63)//64)*8
    admitted=(count==0 or (required<=lengths[0] and required<=lengths[1] and
                          right_offset<=lengths[1] and required<=lengths[1]-right_offset))
    if variant=='legacy-capture-cap':admitted=admitted and lengths[0]<=4096 and lengths[1]<=8192
    if variant=='legacy-count-cap':admitted=admitted and count<=32768
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=required,
                required_bytes=required if admitted else None,no_access=not admitted or required==0)


def model(row, *, variant=None):
    roots=[bytes.fromhex(raw) for raw in row['roots_hex']];views=row['views']
    assert row['operation'] in EXPORTS and len(roots)==len(views)==2
    for i,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and view['root']==i
        assert all(type(x) is int for x in view.values())
        assert 0<=view['offset']<=len(roots[i]) and 0<=view['length']<=len(roots[i])-view['offset']
    shape=admission([v['length'] for v in views],row['nbits'],row['right_offset'],variant=variant)
    state=roots[0];value=0
    if shape['admitted']:
        size=shape['required_bytes'];start=views[1]['offset'];right=start+row['right_offset']
        if size:
            left=int.from_bytes(roots[1][start:start+size],'little')
            other=int.from_bytes(roots[1][right:right+size],'little')
            operation=row['operation']
            if variant=='or-uses-and' and operation=='or':operation='and'
            if variant=='xor-uses-or' and operation=='xor':operation='or'
            if variant=='andnot-uses-and' and operation=='andnot':operation='and'
            if operation=='and':value=left&other
            elif operation=='andnot':value=left&~other
            elif operation=='or':value=left|other
            else:value=left^other
            if row['operation'] in ('and','andnot') and variant!='and-keeps-padding':
                value &= (1<<shape['normalized_nbits'])-1
            at=views[0]['offset'];state=state[:at]+value.to_bytes(size,'little')+state[at+size:]
    status=(int(value!=0) if row['operation'] in ('and','andnot') else 0) if shape['admitted'] else BAD
    if variant=='drops-boolean-result' and shape['admitted']:status=0
    c_admitted=(shape['admitted'] and row['right_offset']<=views[1]['length'] and row['right_offset']%8==0)
    expected_c_return=(bool(value) if row['operation'] in ('and','andnot') else None) if c_admitted else None
    return dict(return_u64=status,roots_after_hex=[state.hex(),roots[1].hex()],
                original_c_admitted=c_admitted,expected_c_return=expected_c_return,**shape)


def cases():
    for operation in EXPORTS:
        for bits in range(259):
            required=((bits+63)//64)*8
            pair=bytes((i*29+bits*7+19)&255 for i in range(2*required+32))
            for tail in (0,1,7):
                yield case(f'boundary/{operation}/{bits}/{tail}',operation,bits,
                           right_offset=required,destination=b'\xA5'*(required+16),pair=pair,
                           lengths=(required+tail,2*required+tail))
        for bits in (1,63,64,65,511,512,513,32767,32768,32769,65535,65536,65537):
            required=((bits+63)//64)*8
            for role in (0,1):
                limit=required if role==0 else 2*required
                for length in sorted({0,limit-1,limit,limit+1}):
                    lengths=[required+8,2*required+8];lengths[role]=length
                    yield case(f'extent/{operation}/{bits}/{role}/{length}',operation,bits,
                               right_offset=required,destination=b'\xB3'*(required+8),
                               pair=bytes((i*13+37)&255 for i in range(2*required+8)),lengths=tuple(lengths))
        for bits in (0,1,63,64,65,129):
            for dst_offset,pair_offset in product(range(8),repeat=2):
                yield case(f'offset/{operation}/{bits}/{dst_offset}/{pair_offset}',operation,bits,
                           right_offset=16,destination=b'\xD3'*64,pair=bytes(range(96)),
                           offsets=(dst_offset,pair_offset),lengths=(32,64))
        for bits in (0,1,63,64,65,127,128,129):
            required=((bits+63)//64)*8
            for right in (0,1,7,8,15,16,23,24,31,32,33,63,64,65,1<<32,1<<63,MASK):
                yield case(f'right-offset/{operation}/{bits}/{right}',operation,bits,right_offset=right,
                           destination=b'\xC5'*32,pair=bytes((i*17+3)&255 for i in range(64)))
        for low in (0,1,63,64,65,129,32768,32769):
            required=((low+63)//64)*8
            for high in (0,1<<32,1<<63,MASK&~U32):
                yield case(f'carrier/{operation}/{low}/{high}',operation,high|low,right_offset=required,
                           destination=b'\xE5'*(required+8),pair=b'\x93'*required+b'\x6B'*(required+8))
        for low in range(0xFFFFFFB8,0x100000000):
            yield case(f'u32-maximum/{operation}/{low}',operation,low,right_offset=8,
                       destination=b'\xD7'*24,pair=b'\x6B'*40)
        for length in (4096,4097,8192,8193,65536,65537):
            bits=(length//8)*64;required=((bits+63)//64)*8
            yield case(f'large-capture/{operation}/{length}',operation,bits,right_offset=required,
                       destination=b'\xAB'*length,pair=bytes((i*37+11)&255 for i in range(2*required+8)))
        for bits in (8*1048576-1,8*1048576):
            size=1048576
            pair=bytes(range(256))*4096+bytes(reversed(range(256)))*4096+b'\xA6'*8
            yield case(f'one-mib/{operation}/{bits}',operation,bits,right_offset=size,
                       destination=b'\xD9'*(size+8),pair=pair)
        for bits in (0x7FFFFFFF,0x80000000,0xFFFFFF80,0xFFFFFFBF,0xFFFFFFC0,U32):
            yield case(f'large-extent-refusal/{operation}/{bits}',operation,bits,right_offset=32,
                       destination=b'\xA7'*64,pair=b'\x39'*128)
        for bits in (1,7,8,63,64,65,127,128,129):
            size=((bits+63)//64)*8
            active=(1<<bits)-1;padding=((1<<(size*8))-1)^active
            patterns=[(0,0),(active,0),(0,active),(active,active),(padding,padding),(active,padding)]
            for index,(left,right) in enumerate(patterns):
                yield case(f'boolean-padding/{operation}/{bits}/{index}',operation,bits,right_offset=size,
                           destination=b'\xF3'*(size+8),pair=left.to_bytes(size,'little')+right.to_bytes(size,'little'))


def protected_cases():
    for operation in EXPORTS:
        for bits in (0,1,7,8,31,32,63,64,65,127,128,129,32769,65537):
            required=((bits+63)//64)*8
            for right in sorted({0,required}):
                yield case(f'protected/exact/{operation}/{bits}/{right}',operation,bits,right_offset=right,
                           destination=b'\xE7'*required,pair=b'\x93'*(right+required))
            if required:
                yield case(f'protected/short-dst/{operation}/{bits}',operation,bits,right_offset=required,
                           destination=b'\xF1'*(required-1),pair=b'\x6B'*(2*required))
                yield case(f'protected/short-right/{operation}/{bits}',operation,bits,right_offset=required,
                           destination=b'\xF1'*required,pair=b'\x6B'*(2*required-1))
        for bits in range(0xFFFFFFC1,0x100000000):
            yield case(f'protected/upper-u32-refusal/{operation}/{bits}',operation,bits,right_offset=0,
                       destination=b'',pair=b'')


def persistent_cases():
    roots=[b'\xD7'*8208,bytes((i*31+17)&255 for i in range(16416))]
    plan=(('or',65,16,8208,16416),('and',32769,4104,8208,16416),
          ('xor',65537,8200,8208,16416),('andnot',65,16,7,16416),
          ('or',U32,0,8208,16416),('andnot',65537,8200,8208,16416),
          ('xor',0,MASK,0,0),('and',1,0,8208,16416),
          ('or',(1<<32)+65,8,8208,16416),('xor',0xFFFFFFC0,0,8208,16416),
          ('and',129,16392,8208,16416),('andnot',129,16392,8208,16415),
          ('or',129,16,8208,16416),('xor',129,16,8208,16416))
    result=[]
    for index,(operation,bits,right,dst_len,pair_len) in enumerate(plan):
        updates=[]
        if index in (3,8):updates=[dict(root=1,offset=0,value=0xA0+index),dict(root=0,offset=8207,value=0x40+index)]
        if index==10:updates=[dict(root=1,offset=16415,value=0x73)]
        for update in updates:
            raw=bytearray(roots[update['root']]);raw[update['offset']]=update['value'];roots[update['root']]=bytes(raw)
        row=case(f'retained/{index}',operation,bits,right_offset=right,destination=roots[0],pair=roots[1],lengths=(dst_len,pair_len))
        row['caller_updates']=updates;result.append(row)
        roots=[bytes.fromhex(raw) for raw in model(row)['roots_after_hex']]
    return result


def raw_pointer_cases():
    for operation in EXPORTS:
        for lengths in product((0,7,8,4097,536870912,1<<63,MASK),repeat=2):
            for count in (0,1,65,1<<32,(1<<32)+65,0xFFFFFFC0,0xFFFFFFC1,U32,MASK):
                for right in (0,8,1<<63,MASK):
                    shape=admission(lengths,count,right)
                    if not shape['no_access']:continue
                    yield dict(id=f'raw/{operation}/{lengths}/{count}/{right}',operation=operation,
                               lengths=list(lengths),nbits=count,right_offset=right,
                               expected_return=0 if shape['admitted'] else BAD,**shape)


def variants(source):
    names=('legacy-capture-cap','legacy-count-cap','size-wrap32','and-keeps-padding',
           'or-uses-and','xor-uses-or','andnot-uses-and','drops-boolean-result')
    simple_pair=b'\xA5'*16+b'\x3C'*16
    for name in names:
        changed=source
        if name in ('legacy-capture-cap','legacy-count-cap'):
            old='  branch start_empty zero() extent(pair,destination,start_nbits,raw_right_offset)'
            assert changed.count(old)==4
            if name=='legacy-count-cap':
                insert=('  start_limit:u64 = const() {"value":32768}\n'
                        '  start_allowed:bool = compare.le(start_nbits,start_limit)\n'
                        '  branch start_allowed capped(pair,destination,start_nbits,raw_right_offset,start_empty) invalid()\n')
            else:
                insert=('  start_dst_len:usize = buffer.len(destination)\n'
                        '  start_pool_len:usize = buffer.len(pair)\n'
                        '  start_dst_cap:usize = const() {"value":4096}\n'
                        '  start_pool_cap:usize = const() {"value":8192}\n'
                        '  start_dst_ok:bool = compare.le(start_dst_len,start_dst_cap)\n'
                        '  start_pool_ok:bool = compare.le(start_pool_len,start_pool_cap)\n'
                        '  branch start_dst_ok cap_pool(pair,destination,start_nbits,raw_right_offset,start_empty,start_pool_ok) invalid()\n'
                        'block cap_pool(cap_pool_pair:readbuf,cap_pool_dst:mutbuf,cap_pool_bits:u64,cap_pool_right:u64,cap_pool_empty:bool,cap_pool_ok:bool)\n'
                        '  branch cap_pool_ok capped(cap_pool_pair,cap_pool_dst,cap_pool_bits,cap_pool_right,cap_pool_empty) invalid()\n')
            # The scalar gate precedes the original zero-count branch and all pointer accesses.
            insert+=('block capped(capped_pair:readbuf,capped_dst:mutbuf,capped_bits:u64,capped_right:u64,capped_empty:bool)\n'
                     '  branch capped_empty zero() extent(capped_pair,capped_dst,capped_bits,capped_right)')
            changed=changed.replace(old,insert)
            witness=case('incorrect/'+name,'or',0 if name=='legacy-capture-cap' else 32769,
                         right_offset=4104,destination=b'\xA5'*4104,pair=b'\x39'*8208)
        elif name=='size-wrap32':
            old='  extent_words:u64 = int.shr.checked(extent_padded,extent_word_shift)'
            new=('  extent_narrow_mask:u64 = const() {"value":4294967295}\n'
                 '  extent_narrow:u64 = bit.and(extent_padded,extent_narrow_mask)\n'
                 '  extent_words:u64 = int.shr.checked(extent_narrow,extent_word_shift)')
            assert changed.count(old)==4;changed=changed.replace(old,new)
            witness=case('incorrect/size-wrap32','or',U32,right_offset=0)
        elif name=='and-keeps-padding':
            changed=changed.replace('  prepare_stop:usize = int.cast(prepare_whole) {"mode":"wrap"}',
                                    '  prepare_stop:usize = int.cast(prepare_required) {"mode":"wrap"}')
            changed=changed.replace('  prepare_mask:u64 = int.sub.wrap(prepare_upper,prepare_unit)',
                                    '  prepare_mask:u64 = const() {"value":0}')
            witness=case('incorrect/and-keeps-padding','and',1,right_offset=8,pair=b'\xFE'*16)
        elif name=='or-uses-and':
            begin=changed.index('fn native_linux_bitmap_or64_v2(');end=changed.index('\nend\n',begin)+5
            piece=changed[begin:end]
            for label in ('full_byte','partial_byte'):
                piece=piece.replace(f'{label}_combined:u64 = bit.or({label}_left_wide,{label}_right_wide)',
                                    f'{label}_combined:u64 = bit.and({label}_left_wide,{label}_right_wide)')
            changed=changed[:begin]+piece+changed[end:]
            witness=case('incorrect/or-uses-and','or',65,pair=simple_pair)
        elif name=='xor-uses-or':
            for label in ('full_byte','partial_byte'):
                changed=changed.replace(f'{label}_combined:u64 = int.sub.wrap({label}_either,{label}_both)',
                                        f'{label}_combined:u64 = bit.or({label}_left_wide,{label}_right_wide)')
            witness=case('incorrect/xor-uses-or','xor',65,pair=simple_pair)
        elif name=='andnot-uses-and':
            for label in ('full_byte','partial_byte'):
                changed=changed.replace(f'{label}_combined:u64 = bit.and({label}_left_wide,{label}_inverse)',
                                        f'{label}_combined:u64 = bit.and({label}_left_wide,{label}_right_wide)')
            witness=case('incorrect/andnot-uses-and','andnot',65,pair=simple_pair)
        else:
            assert changed.count('  one_value:u64 = const() {"value":1}')==2
            changed=changed.replace('  one_value:u64 = const() {"value":1}','  one_value:u64 = const() {"value":0}')
            witness=case('incorrect/drops-boolean-result','and',65,pair=simple_pair)
        assert changed!=source,name
        assert model(witness)!=model(witness,variant=name),name
        yield name,changed,deepcopy(witness)


def incorrect_outcome(name,witness):
    assert name in {'legacy-capture-cap','legacy-count-cap','size-wrap32','and-keeps-padding',
                    'or-uses-and','xor-uses-or','andnot-uses-and','drops-boolean-result'}
    return model(witness,variant=name)
