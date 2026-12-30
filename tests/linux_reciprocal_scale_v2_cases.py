#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Preserve every existing scalar case for direct original-C comparison."""
from __future__ import annotations
from copy import deepcopy
import linux_reciprocal_scale_native_cases as original
import linux_reciprocal_scale_v1_reference as independent

MASK=(1<<64)-1
U32=(1<<32)-1
EXPORT='native_linux_reciprocal_scale_v1'
EXPORTS={'scale':EXPORT}


def case(name,left,right):
    assert isinstance(name,str) and name
    assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
    return dict(id=name,entry=EXPORT,left=left,right=right)


def model(row):
    assert set(row)=={'id','entry','left','right'} and row['entry']==EXPORT
    left,right=row['left'],row['right']
    assert all(type(value) is int and 0<=value<=MASK for value in (left,right))
    result=independent.expected(EXPORT,left,right)
    assert type(result) is int and 0<=result<=U32-1
    return dict(return_u64=result,original_c_args=[left%(1<<32),right%(1<<32)],
                original_c_return_u32=result)


def cases():
    rows=original.selected_cases()
    assert len(rows)==8097 and len({r['id'] for r in rows})==8097
    for row in rows:
        assert row['entry']==EXPORT and row['output_index'] is None and len(row['args'])==2
        yield case(row['id'],*row['args'])


def variants(source):
    changes={
        'left-not-normalized':('normalized_left:u64 = bit.and(left,word_mask)',
            'normalized_left:u64 = int.cast(left) {"mode":"wrap"}'),
        'right-not-normalized':('normalized_right:u64 = bit.and(right,word_mask)',
            'normalized_right:u64 = int.cast(right) {"mode":"wrap"}'),
        'shift31':('shift:u64 = const() {"value":32}','shift:u64 = const() {"value":31}'),
        'shift33':('shift:u64 = const() {"value":32}','shift:u64 = const() {"value":33}'),
        'return-low32':('result:u64 = int.shr.checked(product,shift)','result:u64 = bit.and(product,word_mask)'),
        'add-instead-of-multiply':('product:u64 = int.mul.wrap(normalized_left,normalized_right)',
            'product:u64 = int.add.wrap(normalized_left,normalized_right)'),
        'product-wrap32':('result:u64 = int.shr.checked(product,shift)',
            'wrapped_product:u64 = bit.and(product,word_mask)\n  result:u64 = int.shr.checked(wrapped_product,shift)'),
        'result-high-bit-dropped':('result:u64 = int.shr.checked(product,shift)',
            'full_result:u64 = int.shr.checked(product,shift)\n  low31_mask:u64 = const() {"value":2147483647}\n  result:u64 = bit.and(full_result,low31_mask)'),
    }
    for name,(old,new) in changes.items():
        assert source.count(old)==1,name
        if name=='left-not-normalized':
            witness=case('incorrect/'+name,(1<<32)+1,U32)
        elif name=='right-not-normalized':
            witness=case('incorrect/'+name,U32,(1<<32)+1)
        else:
            witness=case('incorrect/'+name,U32,U32)
        yield name,source.replace(old,new),deepcopy(witness)


def incorrect_outcome(name,witness):
    assert name in {'left-not-normalized','right-not-normalized','shift31','shift33','return-low32',
                    'add-instead-of-multiply','product-wrap32','result-high-bit-dropped'}
    left=witness['left'] if name=='left-not-normalized' else witness['left']%(1<<32)
    right=witness['right'] if name=='right-not-normalized' else witness['right']%(1<<32)
    product=((left+right) if name=='add-instead-of-multiply' else (left*right))&MASK
    if name=='product-wrap32':product&=U32
    value=product&U32 if name=='return-low32' else product>>(31 if name=='shift31' else 33 if name=='shift33' else 32)
    if name=='result-high-bit-dropped':value&=0x7fffffff
    result=model(witness)
    result['return_u64']=value
    return result
