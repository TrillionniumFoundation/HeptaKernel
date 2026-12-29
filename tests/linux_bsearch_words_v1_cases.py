#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic readonly 64-bit search cases and a non-pivot bisect oracle."""
from __future__ import annotations
from bisect import bisect_left, bisect_right
from itertools import combinations_with_replacement
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")

MASK=(1<<64)-1
MAX_VIEW=(1<<63)-1
NOT_FOUND=MASK
INVALID=(1<<64)-256
NAMES=("native_linux_bsearch_u64_v1","native_linux_bsearch_i64_v1")
BOUNDARIES=(0,1,2,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<32)+1,
            (1<<63)-2,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK)
CONTROLS=(
    ("signed-as-unsigned",NAMES[1],(1<<63,MASK,0,1),1<<63,NOT_FOUND),
    ("truncate-key32",NAMES[0],((1<<32)+1,),1,0),
    ("skip-single",NAMES[0],(9,),9,NOT_FOUND),
)
def integer(value):
    assert type(value) is int and 0<=value<=MASK
    return value
def ordered_value(name,value):
    integer(value)
    assert name in NAMES
    return value-(1<<64) if name==NAMES[1] and value>=1<<63 else value
def words(items):
    return b"".join((int(value)&MASK).to_bytes(8,"little") for value in items)
def values(raw):
    assert len(raw)%8==0
    return [int.from_bytes(raw[i:i+8],"little") for i in range(0,len(raw),8)]
def sorted_words(name,items):
    return sorted((int(x)&MASK for x in items),key=lambda x:ordered_value(name,x))
def make(name,items,key,label,alignment=0,offset=0,suffix=0):
    assert type(alignment) is int and 0<=alignment<8
    assert type(offset) is int and offset>=0
    ordered=sorted_words(name,items)
    prefix=bytes((0x71+13*i)%256 for i in range(offset))
    tail=bytes((0xd3+17*i)%256 for i in range(suffix))
    payload=prefix+words(ordered)+tail
    return dict(name=name,key=int(key)&MASK,label=label,alignment=alignment,
                offset=offset,count=len(ordered),length=len(payload),payload=payload)
def model(name,payload,key,length,offset,count):
    """Allowed equal-index interval; deliberately does not reproduce a pivot."""
    assert name in NAMES and isinstance(payload,bytes)
    for value in (key,length,offset,count):integer(value)
    if length>MAX_VIEW or offset>length or count>(length-offset)//8:
        return dict(admitted=False,result=INVALID,equal_range=None)
    if count==0:
        return dict(admitted=True,result=NOT_FOUND,equal_range=[0,0])
    assert offset+count*8<=len(payload),"Admitted fixture lacks resident input bytes"
    actual=values(payload[offset:offset+count*8])
    keys=[ordered_value(name,v) for v in actual]
    assert keys==sorted(keys),"Caller-supplied subrange is not sorted"
    query=ordered_value(name,key)
    left,right=bisect_left(keys,query),bisect_right(keys,query)
    return dict(admitted=True,result=NOT_FOUND if left==right else None,
                equal_range=[left,right])
def expected(case):
    return model(case["name"],case["payload"],case["key"],case["length"],
                 case["offset"],case["count"])
def legal(result,expectation):
    integer(result)
    if expectation["result"] is not None:
        return result==expectation["result"]
    low,high=expectation["equal_range"]
    return low<=result<high
def unique(items):
    return list(dict.fromkeys(int(v)&MASK for v in items))
def queries(name,items):
    ordered=sorted_words(name,items)
    if not ordered:return [0,1<<63,MASK]
    return unique((ordered[0],ordered[len(ordered)//2],ordered[-1],
                   ordered[0]-1,ordered[-1]+1,0,1<<63,MASK))
def cases():
    # Every root alignment and every subrange byte alignment, with odd/even
    # pivot sizes, empty/singleton views, full-width words and repeated keys.
    for name in NAMES:
        for alignment in range(8):
            for offset in range(8):
                for count in (0,1,2,3,7,8,15,16,17,31,32,33):
                    items=[BOUNDARIES[(i//2+offset+alignment)%len(BOUNDARIES)]
                           for i in range(count)]
                    for key in queries(name,items):
                        yield make(name,items,key,"all-alignments-and-offsets",
                                   alignment,offset,(alignment+3*offset+count)%17)
    # Exhaust all small multisets over three widely separated values; querying
    # neighbors distinguishes absent and present values around duplicate runs.
    for name in NAMES:
        alphabet=(0,1<<63,MASK)
        for count in range(5):
            for index,items in enumerate(combinations_with_replacement(alphabet,count)):
                for key in unique((*alphabet,1,(1<<63)-1,(1<<63)+1,MASK-1)):
                    yield make(name,items,key,"small-multisets",index%8,
                               (index+count)%8,(index+2*count)%11)
    # Non-power-of-two and power-of-two boundaries through 8192 words.
    for name in NAMES:
        for count in (63,64,65,127,128,129,255,256,257,511,512,513,
                      1023,1024,1025,4095,4096,4097,8191,8192):
            items=[((i*0x9e3779b97f4a7c15)^(i<<33))&MASK for i in range(count)]
            for key in queries(name,items):
                yield make(name,items,key,"long-full-width",count%8,
                           (count//8)%8,count%13)
        for count in (1,2,3,31,32,33,1024,8192):
            for value in (0,1<<63,MASK):
                for key in unique((value,value-1,value+1)):
                    yield make(name,[value]*count,key,"all-equal",
                               count%8,(count+value)%8,count%5)
    # Explicit input shapes whose unsigned add/multiply alternatives would
    # wrap. All refused ordinary cases retain a real short host allocation.
    for name in NAMES:
        for alignment in range(8):
            for size in (0,1,7,8,9,16,73):
                payload=bytes((i*19+0x37)%256 for i in range(size))
                shapes=[
                    (size,size+1,0),(size,MASK,0),(size,0,size//8+1),
                    (size,0,1<<61),(size,0,MASK),(size,1<<63,1),
                    (1<<63,0,0),(MASK,0,0),(MASK,MASK,0),
                    (MAX_VIEW,0,1<<60),(MAX_VIEW,MAX_VIEW,1),
                    (MAX_VIEW,MAX_VIEW-7,1),
                ]
                for shape_index,(length,offset,count) in enumerate(shapes):
                    case=dict(name=name,key=BOUNDARIES[shape_index%len(BOUNDARIES)],
                              label="refused-overflow-shape",alignment=alignment,
                              offset=offset,count=count,length=length,payload=payload)
                    assert expected(case)["result"]==INVALID
                    yield case
def guard_cases():
    # The payload's last byte is immediately before PROT_NONE. Accessible
    # pages are PROT_READ throughout the target call; their full bytes persist.
    for name in NAMES:
        for count in (0,1,2,3,7,8,31,32,33,511,512,513,8192):
            items=[BOUNDARIES[(i//2+count)%len(BOUNDARIES)] for i in range(count)]
            for query_index,key in enumerate(queries(name,items)):
                case=make(name,items,key,"readonly-protected-end",0,
                          query_index%8,0)
                case["kind"]="readonly-end"
                yield case
        for label,length,offset,count in (
            ("empty-inaccessible",0,0,0),
            ("empty-end-inaccessible",7,7,0),
            ("empty-max-inaccessible",MAX_VIEW,MAX_VIEW,0),
            ("short-one-refusal",7,0,1),
            ("offset-refusal",0,1,0),
            ("length-high-bit-refusal",1<<63,0,0),
            ("length-max-refusal",MASK,0,0),
            ("count-overflow-refusal",0,0,1<<61),
            ("wrap-offset-refusal",1,MASK,1),
        ):
            yield dict(name=name,key=MASK,label=label,alignment=0,
                       offset=offset,count=count,length=length,payload=b"",
                       kind="inaccessible")
def control_case(variant,name,items,key):
    return make(name,items,key,"compiled-incorrect-"+variant,7,3,9)
def literal_checks():
    # Manually fixed answers qualify the distinct bisect/order and shape model.
    checks=[]
    for name,items,key,wanted in (
        (NAMES[0],[],0,NOT_FOUND),(NAMES[0],[9],9,0),
        (NAMES[0],[9],8,NOT_FOUND),(NAMES[0],[(1<<32)+1],1,NOT_FOUND),
        (NAMES[0],[0,1<<63,MASK],MASK,2),
        (NAMES[1],[1<<63,MASK,0,1],1<<63,0),
        (NAMES[1],[1<<63,MASK,0,1],MASK,1),
        (NAMES[1],[1<<63,MASK,0,1],1,3),
    ):
        case=make(name,items,key,"literal",0,0,0)
        answer=expected(case)
        assert legal(wanted,answer)
        if answer["result"] is None:assert answer["equal_range"]==[wanted,wanted+1]
        checks.append(dict(name=name,items=[x&MASK for x in items],key=key,
                           result=wanted,model=answer))
    duplicate=make(NAMES[0],[1,2,2,2,3],2,"literal-duplicates")
    assert expected(duplicate)==dict(admitted=True,result=None,equal_range=[1,4])
    checks.append(dict(name="duplicate-range",model=expected(duplicate)))
    for length,offset,count in ((8,9,0),(8,0,2),(1<<63,0,0),(0,0,1<<61)):
        answer=model(NAMES[0],b"",0,length,offset,count)
        assert answer==dict(admitted=False,result=INVALID,equal_range=None)
        checks.append(dict(name="shape",length=length,offset=offset,count=count,model=answer))
    return checks
if __name__=="__main__":
    import json
    from collections import Counter
    rows=list(cases());protected=list(guard_cases())
    print(json.dumps(dict(literals=len(literal_checks()),ordinary=len(rows),
                          protected=len(protected),families=dict(Counter(r["label"] for r in rows))),
                     sort_keys=True))
