#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-integer model of four readonly dynamic Linux bitmap relations."""
from __future__ import annotations
from copy import deepcopy
from itertools import product
MASK=(1<<64)-1
U32=(1<<32)-1
BAD=(-22)&MASK
EXPORTS={op:'native_linux_bitmap_'+op+'64_dynamic_v1' for op in ('equal','intersects','subset','or_equal')}


def case(name,operation='equal',nbits=8,*,pair=None,right_offset=16,third_offset=32,offset=0,length=None):
    root=bytes(range(96)) if pair is None else bytes(pair)
    if length is None:length=len(root)-offset
    return dict(id=name,operation=operation,nbits=nbits,right_offset=right_offset,third_offset=third_offset,
                roots_hex=[root.hex()],views=[dict(root=0,offset=offset,length=length)])


def admission(operation,length,raw_nbits,right_offset,third_offset,*,variant=None):
    assert operation in EXPORTS
    assert all(type(x) is int and 0<=x<=MASK for x in (length,raw_nbits,right_offset,third_offset))
    count=raw_nbits%4294967296;size=((count+63)//64)*8
    right=right_offset%4294967296 if variant=='right-offset-low32' else right_offset
    third=third_offset%4294967296 if variant=='third-offset-low32' else third_offset
    offsets=[0,right]+([third] if operation=='or_equal' else [])
    admitted=(count==0 or all(at<=length and size<=length-at for at in offsets))
    if variant=='legacy-capture-cap':admitted=admitted and length<=8192
    if variant=='legacy-count-cap':admitted=admitted and count<=32768
    return dict(admitted=admitted,normalized_nbits=count,computed_extent_bytes=size,
                required_bytes=size if admitted else None,no_access=not admitted or count==0,
                effective_right_offset=right,effective_third_offset=third)


def model(row,*,variant=None):
    assert len(row['roots_hex'])==len(row['views'])==1
    root=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    assert set(view)=={'root','offset','length'} and view['root']==0
    assert all(type(x) is int for x in view.values())
    assert 0<=view['offset']<=len(root) and 0<=view['length']<=len(root)-view['offset']
    op=row['operation'];shape=admission(op,view['length'],row['nbits'],row['right_offset'],row['third_offset'],variant=variant)
    value=None
    if shape['admitted']:
        n=shape['normalized_nbits'];size=shape['required_bytes'];base=view['offset']
        domain=((n+7)//8)*8 if variant=='unmasked-tail' else n
        mask=(1<<domain)-1
        left=int.from_bytes(root[base:base+size],'little')&mask
        at=base+shape['effective_right_offset'];right=int.from_bytes(root[at:at+size],'little')&mask
        if op=='equal':value=left==right
        elif op=='intersects':value=bool(left&right)
        elif op=='subset':value=((right&~left)==0 if variant=='subset-reversed' else (left&~right)==0)
        else:
            at=base+shape['effective_third_offset'];third=int.from_bytes(root[at:at+size],'little')&mask
            value=((left&right)==third if variant=='or-equal-uses-and' else (left|right)==third)
        if variant=='inverted-intersects' and op=='intersects':value=not value
    offsets=[0,row['right_offset']]+([row['third_offset']] if op=='or_equal' else [])
    c_admitted=shape['admitted'] and all(at<=view['length'] and at%8==0 for at in offsets)
    return dict(return_u64=int(value) if shape['admitted'] else BAD,roots_after_hex=[root.hex()],
                original_c_admitted=c_admitted,expected_c_return=value if c_admitted else None,**shape)


def separated(name,operation,bits,left,right,third,*,tail=0):
    size=((bits%4294967296+63)//64)*8
    return case(name,operation,bits,pair=left+right+third+b'\xA6'*tail,
                right_offset=size,third_offset=2*size,length=(3 if operation=='or_equal' else 2)*size+tail)


def cases():
    for operation in EXPORTS:
        for bits in range(259):
            size=((bits+63)//64)*8
            left=bytes((i*29+bits*7+19)&255 for i in range(size))
            right=bytes((i*73+bits*3+51)&255 for i in range(size))
            if operation=='equal':right=left if bits%2==0 else bytes([left[0]^1])+left[1:]
            if operation=='subset' and bits%2==0:right=bytes(a|b for a,b in zip(left,right))
            if operation=='intersects' and bits%2==0:right=bytes(255-a for a in left)
            third=bytes(a|b for a,b in zip(left,right))
            if operation=='or_equal' and bits%2:
                changed=bytearray(third);changed[(bits-1)//8]^=1<<((bits-1)%8);third=bytes(changed)
            for tail in (0,1,7):
                yield separated(f'boundary/{operation}/{bits}/{tail}',operation,bits,left,right,third,tail=tail)
        for bits in (1,63,64,65,511,512,513,32767,32768,32769,65535,65536,65537):
            size=((bits+63)//64)*8;arity=3 if operation=='or_equal' else 2
            for right in (0,size):
                third=2*size if operation=='or_equal' else MASK
                total=max(right,third if operation=='or_equal' else 0)+size
                for length in sorted({0,size-1,size,total-1,total,total+1}):
                    yield case(f'extent/{operation}/{bits}/{right}/{length}',operation,bits,
                               pair=bytes((i*13+37)&255 for i in range(arity*size+8)),
                               right_offset=right,third_offset=third,length=length)
        for bits in (0,1,63,64,65,129):
            for offset in range(8):
                yield case(f'offset/{operation}/{bits}/{offset}',operation,bits,pair=bytes(range(128)),
                           right_offset=24,third_offset=48,offset=offset,length=80)
        positions=(0,1,7,8,15,16,23,24,31,32,33,63,64,65,1<<32,1<<63,MASK)
        for bits in (0,1,63,64,65,129):
            for right in positions:
                thirds=(0,1,16,32,64,1<<32,1<<63,MASK) if operation=='or_equal' else (MASK,)
                for third in thirds:
                    yield case(f'alias-offset/{operation}/{bits}/{right}/{third}',operation,bits,
                               right_offset=right,third_offset=third,pair=bytes((i*17+3)&255 for i in range(64)))
        for low in (0,1,63,64,65,129,32768,32769):
            size=((low+63)//64)*8
            for high in (0,1<<32,1<<63,MASK&~U32):
                yield separated(f'carrier/{operation}/{low}/{high}',operation,high|low,b'\x93'*size,b'\x6B'*size,b'\xFB'*size,tail=8)
        for bits in range(0xFFFFFFB8,0x100000000):
            yield case(f'u32-maximum-refusal/{operation}/{bits}',operation,bits,right_offset=8,third_offset=16,pair=b'\x6B'*40)
        for length in (8192,8193,16384,16385,65536,65537):
            size=(length//24)*8;bits=size*8
            pool=bytes((i*37+11)&255 for i in range(length))
            yield case(f'large-capture/{operation}/{length}',operation,bits,pair=pool,right_offset=size,third_offset=2*size)
        for bits in (8*1048576-1,8*1048576):
            size=1048576;left=bytes(range(256))*4096
            right=left if operation in ('equal','subset') else bytes(255-x for x in left)
            third=bytes(a|b for a,b in zip(left,right))
            yield separated(f'one-mib/{operation}/{bits}',operation,bits,left,right,third,tail=8)
        for bits in (1,7,8,63,64,65,127,128,129):
            size=((bits+63)//64)*8;active=(1<<bits)-1;padding=((1<<(size*8))-1)^active
            for index,(left,right,third) in enumerate(((0,0,0),(active,0,active),(0,active,active),
                    (active,active,active),(padding,0,0),(0,padding,0),(0,0,padding),(active,padding,active))):
                yield separated(f'truth-padding/{operation}/{bits}/{index}',operation,bits,
                                left.to_bytes(size,'little'),right.to_bytes(size,'little'),third.to_bytes(size,'little'),tail=8)


def protected_cases():
    for operation in EXPORTS:
        for bits in (0,1,7,8,31,32,63,64,65,127,128,129,32769,65537):
            size=((bits+63)//64)*8
            geometry={(0,0),(size,0)}
            if operation=='or_equal':geometry|={(0,size),(size,2*size)}
            for right,third in sorted(geometry):
                total=max(right,third if operation=='or_equal' else 0)+size
                yield case(f'protected/exact/{operation}/{bits}/{right}/{third}',operation,bits,
                           pair=b'\x93'*total,right_offset=right,third_offset=third)
            if size:
                yield case(f'protected/short-left/{operation}/{bits}',operation,bits,pair=b'\x6B'*(size-1),right_offset=0,third_offset=0)
                yield case(f'protected/short-right/{operation}/{bits}',operation,bits,pair=b'\x6B'*(2*size-1),right_offset=size,third_offset=0)
                if operation=='or_equal':
                    yield case(f'protected/short-third/{operation}/{bits}',operation,bits,pair=b'\x6B'*(3*size-1),right_offset=size,third_offset=2*size)
        for bits in range(0xFFFFFFC1,0x100000000):
            yield case(f'protected/upper-u32-refusal/{operation}/{bits}',operation,bits,pair=b'',right_offset=0,third_offset=0)


def persistent_cases():
    root=bytes((i*31+17)&255 for i in range(24624))
    plan=(('equal',65,0,0,24624),('subset',32769,4104,0,24624),('or_equal',65537,8200,16400,24624),
          ('intersects',65,16,0,7),('equal',U32,0,0,24624),('or_equal',65537,0,0,24624),
          ('subset',0,MASK,MASK,0),('intersects',1,0,0,24624),('equal',(1<<32)+65,8,0,24624),
          ('or_equal',129,16,24601,24624),('subset',129,24600,MASK,24624),
          ('or_equal',129,16,24600,24623),('equal',129,0,0,24624),('intersects',129,16,0,24624))
    result=[]
    for index,(operation,bits,right,third,length) in enumerate(plan):
        updates=[]
        if index in (3,8):updates=[dict(root=0,offset=0,value=0xA0+index),dict(root=0,offset=24623,value=0x40+index)]
        if index==10:updates=[dict(root=0,offset=16,value=0x73)]
        raw=bytearray(root)
        for update in updates:raw[update['offset']]=update['value']
        root=bytes(raw)
        row=case(f'retained/{index}',operation,bits,pair=root,right_offset=right,third_offset=third,length=length)
        row['caller_updates']=updates;result.append(row)
    return result


def raw_pointer_cases():
    for operation in EXPORTS:
        for length in (0,7,8,8193,536870912,1<<63,MASK):
            for bits in (0,1,65,1<<32,(1<<32)+65,0xFFFFFFC0,0xFFFFFFC1,U32,MASK):
                for offsets in product((0,8,1<<63,MASK),repeat=2 if operation=='or_equal' else 1):
                    right=offsets[0];third=offsets[1] if operation=='or_equal' else MASK
                    shape=admission(operation,length,bits,right,third)
                    if not shape['no_access']:continue
                    expected=(0 if operation=='intersects' else 1) if shape['admitted'] else BAD
                    yield dict(id=f'raw/{operation}/{length}/{bits}/{right}/{third}',operation=operation,
                               lengths=[length],nbits=bits,right_offset=right,third_offset=third,expected_return=expected,**shape)


def variants(source):
    names=('legacy-capture-cap','legacy-count-cap','right-offset-low32','third-offset-low32',
           'unmasked-tail','subset-reversed','or-equal-uses-and','inverted-intersects')
    for name in names:
        changed=source
        if name in ('legacy-capture-cap','legacy-count-cap'):
            for op,export in EXPORTS.items():
                third='raw_third_offset' if op=='or_equal' else 'start_zero'
                old='  branch start_empty complete() extent(pair,start_nbits,raw_right_offset,'+third+')'
                if name=='legacy-capture-cap':
                    insert=('  start_length:usize = buffer.len(pair)\n'
                            '  start_limit:usize = const() {"value":8192}\n'
                            '  start_allowed:bool = compare.le(start_length,start_limit)\n')
                else:
                    insert=('  start_limit:u64 = const() {"value":32768}\n'
                            '  start_allowed:bool = compare.le(start_nbits,start_limit)\n')
                insert+=('  branch start_allowed capped(pair,start_nbits,raw_right_offset,'+third+',start_empty) invalid()\n'
                         'block capped(capped_pair:readbuf,capped_bits:u64,capped_right:u64,capped_third:u64,capped_empty:bool)\n'
                         '  branch capped_empty complete() extent(capped_pair,capped_bits,capped_right,capped_third)')
                start=changed.index('fn '+export+'(');end=changed.index('\nend\n',start)+5
                piece=changed[start:end];assert piece.count(old)==1
                changed=changed[:start]+piece.replace(old,insert)+changed[end:]
            witness=case('incorrect/'+name,'equal',0 if name=='legacy-capture-cap' else 32769,
                         pair=b'\xA5'*(8193 if name=='legacy-capture-cap' else 4104),right_offset=0,third_offset=0)
        elif name=='right-offset-low32':
            old='  start_empty:bool = compare.eq(start_nbits,start_zero)'
            assert changed.count(old)==4
            changed=changed.replace(old,old+'\n  start_narrow_right:u64 = bit.and(raw_right_offset,start_u32_mask)')
            changed=changed.replace('extent(pair,start_nbits,raw_right_offset,','extent(pair,start_nbits,start_narrow_right,')
            witness=case('incorrect/right-offset-low32','equal',65,right_offset=1<<32)
        elif name=='third-offset-low32':
            export=EXPORTS['or_equal'];start=changed.index('fn '+export+'(');end=changed.index('\nend\n',start)+5
            piece=changed[start:end];old='  start_empty:bool = compare.eq(start_nbits,start_zero)'
            assert piece.count(old)==1
            piece=piece.replace(old,old+'\n  start_narrow_third:u64 = bit.and(raw_third_offset,start_u32_mask)')
            piece=piece.replace('extent(pair,start_nbits,raw_right_offset,raw_third_offset)',
                                'extent(pair,start_nbits,raw_right_offset,start_narrow_third)')
            changed=changed[:start]+piece+changed[end:]
            witness=case('incorrect/third-offset-low32','or_equal',1,pair=b'\0'*96,third_offset=(1<<32)+32)
        elif name=='unmasked-tail':
            old='  partial_byte_masked:u64 = bit.and(partial_byte_observed,partial_byte_mask)'
            assert changed.count(old)==4
            changed=changed.replace(old,'  partial_byte_masked:u64 = int.cast(partial_byte_observed) {"mode":"wrap"}')
            witness=case('incorrect/unmasked-tail','equal',1,pair=b'\x80'+b'\0'*15,right_offset=8)
        elif name=='subset-reversed':
            for label in ('full_byte','partial_byte'):
                old=f'{label}_observed:u64 = int.sub.wrap({label}_left,{label}_common)'
                assert changed.count(old)==1
                changed=changed.replace(old,f'{label}_observed:u64 = int.sub.wrap({label}_right_value,{label}_common)')
            witness=case('incorrect/subset-reversed','subset',8,pair=b'\1'+b'\0'*7+b'\3'+b'\0'*7,right_offset=8)
        elif name=='or-equal-uses-and':
            for label in ('full_byte','partial_byte'):
                old=f'{label}_merged:u64 = bit.or({label}_left,{label}_right_value)'
                assert changed.count(old)==1
                changed=changed.replace(old,f'{label}_merged:u64 = bit.and({label}_left,{label}_right_value)')
            witness=case('incorrect/or-equal-uses-and','or_equal',2,pair=b'\1'+b'\0'*7+b'\2'+b'\0'*7+b'\3'+b'\0'*7,right_offset=8,third_offset=16)
        else:
            export=EXPORTS['intersects'];start=changed.index('fn '+export+'(');end=changed.index('\nend\n',start)+5
            piece=changed[start:end]
            assert piece.count('  witness_value:u64 = const() {"value":1}')==1
            assert piece.count('  complete_value:u64 = const() {"value":0}')==1
            piece=piece.replace('  witness_value:u64 = const() {"value":1}','  witness_value:u64 = const() {"value":0}')
            piece=piece.replace('  complete_value:u64 = const() {"value":0}','  complete_value:u64 = const() {"value":1}')
            changed=changed[:start]+piece+changed[end:]
            witness=case('incorrect/inverted-intersects','intersects',0,pair=b'',right_offset=0,third_offset=0)
        assert changed!=source,name
        assert model(witness)!=model(witness,variant=name),name
        yield name,changed,deepcopy(witness)


def incorrect_outcome(name,witness):
    assert name in {'legacy-capture-cap','legacy-count-cap','right-offset-low32','third-offset-low32',
                    'unmasked-tail','subset-reversed','or-equal-uses-and','inverted-intersects'}
    return model(witness,variant=name)
