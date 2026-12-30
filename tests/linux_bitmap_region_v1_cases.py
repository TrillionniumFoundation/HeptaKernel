#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-integer model for power-of-two bitmap region ownership."""
MASK=(1<<64)-1
U32=(1<<32)-1
INVALID=(-22)&MASK
BUSY=(-16)&MASK
NO_MEMORY=(-12)&MASK
EXPORTS={name:'native_linux_bitmap_'+name+'_region64_v1' for name in ('find_free','allocate','release')}
VARIANTS=('find-does-not-allocate','find-ignores-alignment','allocate-ignores-busy',
          'release-clears-from-zero','raw-argument','raw-order','no-space-as-busy')


def case(name,operation,bitmap,argument,order,*,offset=0,length=None):
    bitmap=bytes(bitmap)
    return dict(id=name,operation=operation,argument=argument,order=order,roots_hex=[bitmap.hex()],
        views=[dict(root=0,offset=offset,length=len(bitmap)-offset if length is None else length)])


def admission(operation,length,argument,order,*,variant=None):
    assert operation in EXPORTS
    assert all(type(v) is int and 0<=v<=MASK for v in (length,argument,order))
    arg=argument if variant=='raw-argument' else argument&U32
    normalized_order=order if variant=='raw-order' else order&U32
    result=dict(admitted=False,argument=arg,order=normalized_order,span=None,scan_end=None,required_bytes=None,
                no_access=False,refusal_stage=None)
    if length>4096:result['refusal_stage']='capture-cap';return result
    if normalized_order>31:result['refusal_stage']='order';return result
    if arg>32768:result['refusal_stage']='argument';return result
    span=1<<normalized_order
    end=(arg//span)*span if operation=='find_free' else arg+span
    result.update(span=span,scan_end=end)
    if end>32768:result['refusal_stage']='range-end';return result
    required=((end+63)//64)*8
    result['required_bytes']=required
    if required>length:result['refusal_stage']='whole-word-extent';return result
    result.update(admitted=True,no_access=end==0)
    return result


def model(row,*,variant=None):
    assert variant is None or variant in VARIANTS
    assert len(row['roots_hex'])==len(row['views'])==1
    root=bytes.fromhex(row['roots_hex'][0]);view=row['views'][0]
    assert set(view)=={'root','offset','length'} and view['root']==0
    assert 0<=view['offset']<=len(root) and 0<=view['length']<=len(root)-view['offset']
    shape=admission(row['operation'],view['length'],row['argument'],row['order'],variant=variant)
    output=bytearray(root);status=INVALID;candidates=0;selected=None
    if shape['admitted']:
        begin=view['offset'];extent=shape['required_bytes'];span=shape['span'];argument=shape['argument']
        value=int.from_bytes(root[begin:begin+extent],'little')
        if row['operation']=='find_free':
            status=BUSY if variant=='no-space-as-busy' else NO_MEMORY
            step=1 if variant=='find-ignores-alignment' else span
            for start in range(0,shape['scan_end']-span+1,step):
                candidates+=1;region_mask=((1<<span)-1)<<start
                if not value&region_mask:
                    selected=start;status=start
                    if variant!='find-does-not-allocate':value|=region_mask
                    break
        elif row['operation']=='allocate':
            region_mask=((1<<span)-1)<<argument
            if value&region_mask and variant!='allocate-ignores-busy':status=BUSY
            else:value|=region_mask;status=0;selected=argument
        else:
            start=0 if variant=='release-clears-from-zero' else argument
            value&=~(((1<<span)-1)<<start);status=0;selected=argument
        output[begin:begin+extent]=value.to_bytes(extent,'little')
    return dict(return_u64=status,roots_after_hex=[output.hex()],admitted=shape['admitted'],
        original_c_admitted=shape['admitted'],shape=shape,scan_candidates=candidates,selected=selected,
        original_c_return_kind='void' if row['operation']=='release' else 'int')


def cases():
    for operation in EXPORTS:
        for byte in range(256):
            for order in range(4):
                argument=8 if operation=='find_free' else (byte+order)%9
                yield case(f'byte/{operation}/{byte}/{order}',operation,bytes([byte])+b'\xA5'*15,argument,order)
    for operation in EXPORTS:
        for argument in (0,1,7,8,15,16,31,32,63,64,65,127,128,129,255,256,32767,32768,32769,U32):
            for order in (0,1,3,5,6,7,8,14,15,16,31,32,U32):
                for value in (0,255):
                    yield case(f'boundary/{operation}/{argument}/{order}/{value}',operation,bytes([value])*4096,argument,order)
    for high in (1<<32,1<<63,MASK&~U32):
        for operation in EXPORTS:
            for arg,order in ((0,0),(1,0),(63,1),(64,6),(65,6),(128,6)):
                yield case(f'carrier/{high}/{operation}/{arg}/{order}',operation,b'\0'*32,high|arg,high|order)
    for operation in EXPORTS:
        for length in (0,1,7,8,9,15,16,17,31,32,4096,4097):
            for argument,order in ((0,0),(0,15),(1,0),(63,1),(64,6),(65,6),(128,7)):
                yield case(f'extent/{operation}/{length}/{argument}/{order}',operation,b'\x55'*4097,argument,order,length=length)
    for offset in range(8):
        for operation in EXPORTS:
            for arg,order in ((1,0),(7,3),(63,1),(65,6),(128,5)):
                yield case(f'offset/{offset}/{operation}/{arg}/{order}',operation,b'\xD3'*offset+b'\0'*32+b'\xA5'*8,
                    arg,order,offset=offset,length=32)
    for bits,order in ((0,15),(1,6),(63,6),(65,6),(127,6),(129,7)):
        needed=(((bits//(1<<order))*(1<<order)+63)//64)*8
        yield case(f'only-scanned-prefix/{bits}/{order}','find_free',b'\0'*needed,bits,order)
    for index,bitmap in enumerate((b'\x01\x00',b'\x11\x00',b'\xFF\x0F',b'\xFF\xFF')):
        yield case(f'alignment/{index}','find_free',bitmap+b'\xA5'*6,16,2)


def protected_cases():
    for operation in EXPORTS:
        for argument,order in ((0,0),(0,15),(0,31),(1,0),(7,2),(63,1),(64,6),(65,6),(128,7),(32768,15),(32768,31)):
            shape=admission(operation,4096,argument,order)
            if not shape['admitted']:continue
            for value in (0,255):
                length=shape['required_bytes']
                yield case(f'protected/{operation}/{argument}/{order}/{value}',operation,bytes([value])*length,argument,order)
                if length:
                    yield case(f'protected/short/{operation}/{argument}/{order}/{value}',operation,
                               bytes([value])*(length-1),argument,order)


def raw_pointer_cases():
    for operation in EXPORTS:
        for length in (0,1,7,8,4096,4097,MASK):
            for argument in (0,1,63,64,(1<<32)+65,32769,MASK):
                for order in (0,6,(1<<32)+6,15,16,31,32,MASK):
                    shape=admission(operation,length,argument,order)
                    if shape['admitted'] and not shape['no_access']:continue
                    yield dict(id=f'raw/{operation}/{length}/{argument}/{order}',operation=operation,length=length,
                        argument=argument,order=order,expected_return=NO_MEMORY if shape['admitted'] else INVALID)


def persistent_cases():
    root=b'\0'*24;rows=[]
    plan=(('find_free',128,3),('find_free',128,3),('allocate',4,2),('release',0,3),
          ('find_free',128,4),('allocate',64,6),('release',9,1),('allocate',9,1),
          ('find_free',65,6),('release',64,6),('find_free',(1<<32)+128,(1<<32)+6),('find_free',0,0))
    for index,(operation,arg,order) in enumerate(plan):
        row=case(f'retained/{index}',operation,root,arg,order);row['caller_updates']=[]
        if index in (4,10):
            changed=bytearray(root);changed[2]^=1;root=bytes(changed)
            row['roots_hex']=[root.hex()];row['caller_updates']=[dict(root=0,offset=2,value=changed[2])]
        rows.append(row);root=bytes.fromhex(model(row)['roots_after_hex'][0])
    return rows


def variants(source):
    items=(
      ('find-does-not-allocate',
       '  find_commit_status:u64 = call(find_commit_bitmap,find_commit_position,find_commit_span) {"function":"native_linux_bitmap_set64_v1"}',
       '  find_commit_status:u64 = call(find_commit_bitmap,find_commit_position,find_commit_zero) {"function":"native_linux_bitmap_set64_v1"}',
       case('incorrect/find-commit','find_free',b'\0'*8,8,1)),
      ('find-ignores-alignment','  find_advance_next:u64 = int.add.wrap(find_advance_position,find_advance_span)',
       '  find_advance_next:u64 = int.add.wrap(find_advance_position,find_advance_one)',
       case('incorrect/find-alignment','find_free',b'\x11\0'+b'\0'*6,16,2)),
      ('allocate-ignores-busy','  allocate_probe_free:bool = compare.eq(allocate_probe_occupied,allocate_probe_zero)',
       '  allocate_probe_free:bool = compare.eq(allocate_probe_occupied,allocate_probe_occupied)',
       case('incorrect/busy','allocate',b'\x02'+b'\0'*7,0,2)),
      ('release-clears-from-zero',
       '  release_status:u64 = call(release_bitmap,release_argument,release_span) {"function":"native_linux_bitmap_clear64_v1"}',
       '  release_status:u64 = call(release_bitmap,release_zero,release_span) {"function":"native_linux_bitmap_clear64_v1"}',
       case('incorrect/release-start','release',b'\xFF'*16,65,1)),
      ('raw-argument','  normalize_argument:u64 = bit.and(normalize_raw_argument,normalize_mask)',
       '  normalize_argument:u64 = int.cast(normalize_raw_argument) {"mode":"wrap"}',
       case('incorrect/argument-carrier','find_free',b'\0'*8,(1<<32)+16,2)),
      ('raw-order','  normalize_order:u64 = bit.and(normalize_raw_order,normalize_mask)',
       '  normalize_order:u64 = int.cast(normalize_raw_order) {"mode":"wrap"}',
       case('incorrect/order-carrier','allocate',b'\0'*8,0,(1<<32)+2)),
      ('no-space-as-busy','  no_space_value:u64 = const() {"value":18446744073709551604}',
       '  no_space_value:u64 = const() {"value":18446744073709551600}',
       case('incorrect/no-space','find_free',b'\xFF'*8,8,2)),
    )
    assert tuple(row[0] for row in items)==VARIANTS
    for name,before,after,witness in items:
        assert source.count(before)==1,name
        yield name,source.replace(before,after,1),witness


def incorrect_outcome(name,witness):return model(witness,variant=name)
