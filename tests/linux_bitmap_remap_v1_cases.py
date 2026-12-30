#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole-integer remap model with an exclusive destination and shared readonly pool."""
from __future__ import annotations
from copy import deepcopy
from itertools import product
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
EXPORTS={'remap':'native_linux_bitmap_remap64_v1'}
VARIANTS=('skips-initial-zero','identity-instead-of-remap','swaps-old-new','raw-nbits',
          'scans-padding','returns-one','shifts-source-position')

def pack_offsets(source,old,new):
    assert all(type(value) is int and 0<=value<=65535 for value in (source,old,new))
    return source|(old<<16)|(new<<32)

def case(name,nbits=8,*,source=None,old=None,new=None,destination=None,pool=None,
         offsets=None,view_offsets=(0,0),lengths=None,packed_offsets=None):
    destination=b'\xA5'*16 if destination is None else bytes(destination)
    if pool is None:
        source=b'\x93'+bytes(15) if source is None else bytes(source)
        old=b'\x35'+bytes(15) if old is None else bytes(old)
        new=b'\xC2'+bytes(15) if new is None else bytes(new)
        pool=source+old+new
        if offsets is None:offsets=(0,len(source),len(source)+len(old))
    else:
        assert source is old is new is None
        pool=bytes(pool)
        if offsets is None:offsets=(0,0,0)
    roots=(destination,pool)
    if lengths is None:lengths=tuple(len(root)-offset for root,offset in zip(roots,view_offsets,strict=True))
    assert len(view_offsets)==len(lengths)==2
    if packed_offsets is None:packed_offsets=pack_offsets(*offsets)
    return dict(id=name,operation='remap',nbits=nbits,packed_offsets=packed_offsets,
        roots_hex=[root.hex() for root in roots],
        views=[dict(root=index,offset=offset,length=length) for index,(offset,length) in enumerate(zip(view_offsets,lengths,strict=True))])

def admission(dst_length,pool_length,raw_nbits,packed_offsets,*,variant=None):
    assert all(type(value) is int and 0<=value<=MASK for value in (dst_length,pool_length,raw_nbits,packed_offsets))
    assert variant is None or variant in VARIANTS
    count=raw_nbits&U32;offsets=[(packed_offsets>>shift)&65535 for shift in (0,16,32)]
    reserved=packed_offsets>>48
    result=dict(admitted=False,normalized_nbits=count,offsets=offsets,reserved_bits=reserved,
        required_bytes=None,no_access=True,refusal_stage=None)
    if dst_length>4096:result['refusal_stage']='destination-cap';return result
    if pool_length>12288:result['refusal_stage']='pool-cap';return result
    if reserved:result['refusal_stage']='reserved-offset-bits';return result
    if count>32768:result['refusal_stage']='count';return result
    required=((count+63)//64)*8
    if dst_length<required:result['refusal_stage']='destination-extent';return result
    for name,offset in zip(('source','old','new'),offsets,strict=True):
        if offset>pool_length:result['refusal_stage']=name+'-offset';return result
        if required>pool_length-offset:result['refusal_stage']=name+'-extent';return result
    result.update(admitted=True,required_bytes=required,no_access=count==0)
    return result

def model(row,*,variant=None):
    assert row['operation']=='remap'
    roots=[bytes.fromhex(raw) for raw in row['roots_hex']];views=row['views']
    assert len(roots)==len(views)==2
    for index,view in enumerate(views):
        assert set(view)=={'root','offset','length'} and all(type(value) is int for value in view.values())
        assert view['root']==index and 0<=view['offset']<=len(roots[index])
        assert 0<=view['length']<=len(roots[index])-view['offset']
    shape=admission(views[0]['length'],views[1]['length'],row['nbits'],row['packed_offsets'],variant=variant)
    state=bytearray(roots[0]);status=0 if shape['admitted'] else BAD
    mapped=identity=collisions=source_bits=0
    if shape['admitted'] and shape['normalized_nbits']:
        count=shape['normalized_nbits']
        if variant=='raw-nbits':count=row['nbits']
        if variant=='scans-padding':count=((count+63)//64)*64
        if count>32768:status=BAD
        else:
            required=shape['required_bytes'];origin=views[1]['offset']
            values=[int.from_bytes(roots[1][origin+offset:origin+offset+required],'little') for offset in shape['offsets']]
            source,old,new=values
            if variant=='swaps-old-new':old,new=new,old
            old_positions=[bit for bit in range(count) if (old>>bit)&1]
            new_positions=[bit for bit in range(count) if (new>>bit)&1]
            ranks={bit:rank for rank,bit in enumerate(old_positions)}
            output=views[0]['offset']
            if variant!='skips-initial-zero':state[output:output+required]=bytes(required)
            for bit in range(count):
                if not ((source>>bit)&1):continue
                source_bits+=1;probe=bit+1 if variant=='shifts-source-position' else bit
                if variant=='identity-instead-of-remap' or probe not in ranks or not new_positions:
                    target=probe;identity+=1
                else:target=new_positions[ranks[probe]%len(new_positions)];mapped+=1
                if target>=32768 or ((target+1+63)//64)*8>views[0]['length']:
                    status=BAD;break
                address=output+target//8;mask=1<<(target%8)
                collisions+=bool(state[address]&mask);state[address]|=mask
            if variant=='returns-one' and status==0:status=1
    c_ok=shape['admitted'] and len({offset%8 for offset in shape['offsets']})==1
    return dict(return_u64=status,roots_after_hex=[state.hex(),roots[1].hex()],original_c_admitted=c_ok,
        source_set_bits=source_bits,remapped_source_bits=mapped,identity_source_bits=identity,
        destination_collisions=collisions,**shape)

def cases():
    for source,old,new in product(range(16),repeat=3):
        yield case(f'four-bit-domain/{source}/{old}/{new}',4,source=bytes([source|0xD0])+b'\xA6'*7,
            old=bytes([old|0xC0])+b'\x7B'*7,new=bytes([new|0xB0])+b'\xE3'*7,destination=b'\xF5'*16)
    for source in range(256):
        for index,(old,new) in enumerate(((0,255),(255,0),(255,128),(0x55,3),(0xA3,0xC2))):
            yield case(f'byte-source/{source}/{index}',8,source=bytes([source])+bytes(7),
                old=bytes([old])+bytes(7),new=bytes([new])+bytes(7))
    for count in range(131):
        required=((count+63)//64)*8
        for pattern in range(3):
            data=[bytes((i*(29+j*2)+count*(7+j)+pattern*31+3)&255 for i in range(required+8)) for j in range(3)]
            yield case(f'word-boundaries/{count}/{pattern}',count,source=data[0],old=data[1],new=data[2],destination=b'\xCD'*(required+8))
    for count in (0,1,63,64,65,127,128,129):
        required=((count+63)//64)*8
        for role in range(2):
            needed=required if role==0 else 64+required
            for length in sorted({0,max(0,needed-1),needed,needed+1}):
                lengths=[32,96];lengths[role]=length
                yield case(f'extent/{count}/{role}/{length}',count,source=bytes(range(32)),old=b'\x5B'*32,
                    new=b'\xA6'*32,destination=b'\xDB'*32,lengths=tuple(lengths))
    for count in (0,1,64,65,32768):
        for length in (0,7,8,24,4096,12288):
            data=b'' if length==0 else b'\x93'+bytes(length-1)
            for role in range(3):
                for offset in sorted({0,max(0,length-1),length,length+1,65535}):
                    offsets=[0,0,0];offsets[role]=offset
                    yield case(f'offset-range/{count}/{length}/{role}/{offset}',count,pool=data,
                        destination=b'\xB7'*4096,offsets=tuple(offsets))
    alias_offsets=((0,0,0),(0,0,16),(0,16,0),(16,0,0),(0,16,32),(32,16,0),
                   (0,8,16),(8,16,24),(1,9,17),(7,15,23),(0,1,2),(0,8,1))
    for count in (0,1,8,63,64,65,128,129):
        for offsets in alias_offsets:
            yield case(f'pool-alias/{count}/{offsets}',count,pool=bytes((i*37+0x63)&255 for i in range(64)),
                destination=b'\xEF'*32,offsets=offsets)
    for count in (0,1,63,64,65,129):
        for role in range(2):
            for offset in range(8):
                root_offsets=[0,0];root_offsets[role]=offset
                destination=b'\xB9'*root_offsets[0]+b'\xD7'*32+b'\xEA'*8
                pool=b'\xB3'*root_offsets[1]+bytes((i*19+7)&255 for i in range(96))+b'\xF2'*8
                yield case(f'view-offset/{count}/{role}/{offset}',count,destination=destination,pool=pool,
                    offsets=(0,32,64),view_offsets=tuple(root_offsets),lengths=(32,96))
    for raw in (0,1,65,32769,U32,1<<32,(1<<32)+1,(1<<32)+65,(1<<63)+64,MASK):
        yield case(f'raw-count/{raw}',raw,source=b'\x93'*24,old=b'\x6D'*24,new=b'\xA5'*24,destination=b'\xD7'*24)
    for high in (1<<48,1<<63,0xFFFF<<48):
        for count in (0,8,(1<<32)+8,32769):
            yield case(f'reserved/{high}/{count}',count,packed_offsets=pack_offsets(0,16,32)|high)
    for role in range(2):
        limit=4096 if role==0 else 12288
        for size in (limit,limit+1):
            roots=[b'\xD9'*16,b'\x93'*48];roots[role]=roots[role][:1]*size
            yield case(f'capture-cap/{role}/{size}',0,destination=roots[0],pool=roots[1],offsets=(0,0,0))
    for count in (511,512,513,4095,4096,32767,32768):
        required=((count+63)//64)*8
        selected=(1<<0)|(1<<(count//2))|(1<<(count-1))
        source=selected.to_bytes(required,'little')
        yield case(f'large/sparse/{count}',count,source=source,old=b'\xFF'*required,new=b'\x93'*required,destination=b'\xDA'*required)
        yield case(f'large/empty-new/{count}',count,source=source,old=b'\xFF'*required,new=bytes(required),destination=b'\xEB'*required)
        yield case(f'large/complete-identity/{count}',count,source=b'\xFF'*required,old=bytes(required),new=b'\xFF'*required,destination=b'\xB7'*required)
        yield case(f'large/empty-source/{count}',count,source=bytes(required),old=b'\xFF'*required,new=b'\xFF'*required,destination=b'\xF3'*required)

def protected_cases():
    for count in (0,1,7,8,31,32,63,64,65,127,128,129):
        required=((count+63)//64)*8
        yield case(f'protected/shared-exact/{count}',count,destination=b'\xE7'*required,pool=b'\x93'*required,offsets=(0,0,0))
        if not required:continue
        yield case(f'protected/disjoint-exact/{count}',count,destination=b'\xE7'*required,
            source=b'\x93'*required,old=b'\xA5'*required,new=b'\x6D'*required)
        yield case(f'protected/destination-short/{count}',count,destination=b'\xE7'*(required-1),pool=b'\x93'*required,offsets=(0,0,0))
        yield case(f'protected/pool-short/{count}',count,destination=b'\xE7'*required,pool=b'\x93'*(required-1),offsets=(0,0,0))
        for role in range(3):
            offsets=[0,required,2*required];offsets[role]=2*required+1
            yield case(f'protected/logical-range-short/{count}/{role}',count,destination=b'\xE7'*required,
                pool=b'\x93'*(3*required),offsets=tuple(offsets))

def raw_pointer_cases():
    packed_values=(0,pack_offsets(8,8,8),pack_offsets(0,1,2),pack_offsets(0,8,16),
        pack_offsets(65535,0,0),pack_offsets(0,65535,0),pack_offsets(0,0,65535),1<<48,1<<63,MASK)
    for dst_length,pool_length,count,packed in product((0,7,8,4096,4097,MASK),
        (0,7,8,24,12288,12289,MASK),(0,1,1<<32,(1<<32)+1,32769,MASK),packed_values):
        shape=admission(dst_length,pool_length,count,packed)
        if not shape['no_access']:continue
        yield dict(id=f'raw/{dst_length}/{pool_length}/{count}/{packed}',operation='remap',
            lengths=[dst_length,pool_length],nbits=count,packed_offsets=packed,
            expected_return=0 if shape['admitted'] else BAD,**shape)
    for role in range(2):
        lengths=[0,0];lengths[role]=1<<63;shape=admission(*lengths,0,0)
        yield dict(id=f'raw/exact-sign-width/{role}',operation='remap',lengths=lengths,
            nbits=0,packed_offsets=0,expected_return=BAD,**shape)

def persistent_cases():
    state=[b'\xD7'*32,bytes(range(32))+b'\x6D'*32+b'\x93'*32]
    plan=((64,32),(65,32),(65,7),(1,32),(0,32),((1<<32)+65,32),
          (128,32),(1,32),(63,32),(32769,32),(8,32),(0,0))
    rows=[]
    for index,(count,dst_length) in enumerate(plan):
        updates=[]
        if index in (3,8):updates=[dict(root=1,offset=0,value=0x80|index),
            dict(root=1,offset=33,value=0x34+index),dict(root=1,offset=64,value=0x51+index)]
        if index==10:updates.append(dict(root=0,offset=31,value=0x42))
        for update in updates:
            changed=bytearray(state[update['root']]);changed[update['offset']]=update['value'];state[update['root']]=bytes(changed)
        offsets=(0,33,64) if index==6 else (0,32,64)
        row=case(f'retained/{index}',count,destination=state[0],pool=state[1],offsets=offsets,lengths=(dst_length,96))
        row['caller_updates']=updates;rows.append(row)
        state=[bytes.fromhex(raw) for raw in model(row)['roots_after_hex']]
    return rows


def variants(source):
    start = source.index('fn bitmap_remap_engine(')
    end = source.index('fn native_linux_bitmap_bitremap32_v1(')
    prefix, main, providers = source[:start], source[start:end], source[end:]
    simple = case('incorrect/mapped-bit', 8, source=b'\x01'+bytes(7), old=b'\x01'+bytes(7), new=b'\x80'+bytes(7), destination=b'\xA5'*16)
    mapped = '  map_bit_mapped:u64 = call(map_bit_old,map_bit_new,map_bit_position,map_bit_nbits) {"function":"native_linux_bitmap_bitremap64_v1"}'
    changes = (
        ('skips-initial-zero', '  clear_status:u64 = call(clear_destination,clear_nbits) {"function":"native_linux_bitmap_zero64_v1"}', '  clear_status:u64 = const() {"value":0}', simple),
        ('identity-instead-of-remap', mapped, '  map_bit_mapped:u64 = int.cast(map_bit_position) {"mode":"wrap"}', simple),
        ('swaps-old-new', mapped, '  map_bit_mapped:u64 = call(map_bit_new,map_bit_old,map_bit_position,map_bit_nbits) {"function":"native_linux_bitmap_bitremap64_v1"}', simple),
        ('raw-nbits', '  normalize_nbits:u64 = bit.and(normalize_raw_nbits,normalize_mask)', '  normalize_nbits:u64 = int.cast(normalize_raw_nbits) {"mode":"wrap"}', dict(simple, id='incorrect/raw-nbits', nbits=(1 << 32)+8)),
        ('scans-padding', '  normalize_nbits:u64 = bit.and(normalize_raw_nbits,normalize_mask)', '  normalize_logical:u64 = bit.and(normalize_raw_nbits,normalize_mask)\n  normalize_padding:u64 = const() {"value":63}\n  normalize_padded:u64 = int.add.wrap(normalize_logical,normalize_padding)\n  normalize_word_mask:u64 = const() {"value":18446744073709551552}\n  normalize_nbits:u64 = bit.and(normalize_padded,normalize_word_mask)', case('incorrect/padding', 1, source=b'\x80'+bytes(7), old=bytes(8), new=bytes(8), destination=b'\xA5'*16)),
        ('returns-one', '  success_value:u64 = const() {"value":0}', '  success_value:u64 = const() {"value":1}', simple),
        ('shifts-source-position', mapped, '  map_bit_shifted_position:u64 = int.add.wrap(map_bit_position,map_bit_one)\n  map_bit_mapped:u64 = call(map_bit_old,map_bit_new,map_bit_shifted_position,map_bit_nbits) {"function":"native_linux_bitmap_bitremap64_v1"}', simple),
    )
    for name, old, new, witness in changes:
        assert main.count(old) == 1, name
        yield name, prefix+main.replace(old, new, 1)+providers, deepcopy(witness)


def incorrect_outcome(name, witness):
    assert name in {'skips-initial-zero', 'identity-instead-of-remap', 'swaps-old-new', 'raw-nbits', 'scans-padding', 'returns-one', 'shifts-source-position'}
    return model(witness, variant=name)
