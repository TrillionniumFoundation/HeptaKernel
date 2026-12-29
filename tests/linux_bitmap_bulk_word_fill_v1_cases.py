#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain every old case and independently model bounded bitmap operations."""
from __future__ import annotations
import linux_bitmap_bulk_native_cases as legacy

MASK=(1<<64)-1
INVALID=(1<<64)-22
ALIGNMENTS=tuple(range(8))


def model(entry,arguments):
    width=32 if '32_' in entry else 64
    operation=entry.split('bitmap_',1)[1].split(str(width),1)[0]
    buffers=[bytes(x) for x in arguments[:-1]];count=arguments[-1]&0xffffffff
    invalid=any(len(data)>4096 for data in buffers)
    quotient,remainder=divmod(count,width)
    required=(quotient+int(remainder!=0))*(width//8)
    invalid=invalid or count>32768 or any(required>len(data) for data in buffers)
    if invalid:return INVALID,buffers
    result=bytearray(buffers[-1])
    for index in range(required):
        result[index]=(buffers[0][index] if operation=='copy' else 255 if operation=='fill' else 0)
    return 0,[*buffers[:-1],bytes(result)]


def original_cases():
    rows=legacy.selected_cases()
    if len(rows)!=3006:raise ValueError('Complete original catalog changed')
    for row in rows:
        result,buffers=model(row['entry'],row['args'])
        old_result,old_args=legacy.expected(row)
        if result!=old_result or buffers!=[bytes(x) for x in old_args[:-1]]:
            raise ValueError('Independent model differs from original model')
        yield row


def make(label,entry,length,count,source_length=None):
    initial=bytes((85+37*i)%256 for i in range(length))
    arguments=[initial,count]
    if '_copy' in entry:
        size=length if source_length is None else source_length
        source=bytes((170+19*i)%256 for i in range(size))
        arguments.insert(0,source)
    return dict(id=entry+'/'+label,label=entry+'/'+label,entry=entry,args=arguments)


def protected_cases():
    for entry in legacy.EXPORTS:
        width=32 if '32_' in entry else 64;word_bytes=width//8
        for length in sorted({0,1,word_bytes-1,word_bytes,word_bytes+1,4095,4096,4097}):
            for count in (0,1,width-1,width,width+1,32768,32769,(1<<32)+1):
                yield make(f'protected/{length}/{count}',entry,length,count)
        if '_copy' in entry:
            for source_length in (0,word_bytes-1,4097):
                for count in (0,1,width,width+1,32768,(1<<32)+1):
                    yield make(f'protected-source/{source_length}/{count}',entry,16,count,source_length)


def pointer_cases():
    for entry in legacy.EXPORTS:
        for extent in (0,4096,4097,1<<32,1<<63,MASK):
            for raw in (0,1<<32):
                lengths=[0,extent] if '_copy' in entry else [extent]
                yield entry,lengths,raw,0 if extent<=4096 else INVALID
                if '_copy' in entry:
                    yield entry,[extent,0],raw,0 if extent<=4096 else INVALID
        yield entry,([0,0] if '_copy' in entry else [0]),1,INVALID


CONTROLS=('byte_count_to_word_provider','wrong_word_provider','fill_byte_instead_of_word','provider_stride')


def control_case(name):
    if name=='byte_count_to_word_provider':return make(name,'native_linux_bitmap_zero32_v1',32,1)
    if name=='wrong_word_provider':return make(name,'native_linux_bitmap_zero64_v1',32,1)
    if name=='fill_byte_instead_of_word':return make(name,'native_linux_bitmap_fill32_v1',16,33)
    if name=='provider_stride':return make(name,'native_linux_bitmap_zero32_v1',16,33)
    raise ValueError(name)


def mutate(name,caller,provider):
    entry=control_case(name)['entry']
    def scoped(source,function,old,new):
        start=source.index('fn '+function+'(');end=source.index('\nend\n',start)+5
        body=source[start:end]
        if body.count(old)!=1:raise ValueError('Mutation not unique: '+name)
        return source[:start]+body.replace(old,new)+source[end:]
    if name=='byte_count_to_word_provider':
        caller=scoped(caller,entry,'delegate(ex_destination,ex_words)','delegate(ex_destination,ex_required)')
    elif name=='wrong_word_provider':
        caller=scoped(caller,entry,'"function":"native_linux_memset64_v1"','"function":"native_linux_memset32_v1"')
    elif name=='fill_byte_instead_of_word':
        caller=scoped(caller,entry,'provider_value:u64 = const() {"value":18446744073709551615}',
                      'provider_value:u64 = const() {"value":255}')
    elif name=='provider_stride':
        provider=scoped(provider,'native_linux_memset32_v1','width:u64 = const() {"value":4}',
                        'width:u64 = const() {"value":2}')
    else:raise ValueError(name)
    return caller,provider


def control_model(name):
    case=control_case(name);data=bytearray(case['args'][0])
    if name=='byte_count_to_word_provider':data[:16]=bytes(16)
    elif name=='wrong_word_provider':data[:4]=bytes(4)
    elif name=='fill_byte_instead_of_word':data[:8]=bytes.fromhex('ff000000ff000000')
    elif name=='provider_stride':
        for index in range(2):data[index*2:index*2+4]=bytes(4)
    else:raise ValueError(name)
    return 0,[bytes(data)]
