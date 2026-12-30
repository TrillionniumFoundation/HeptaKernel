#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Native transport cases for the unchanged bounded glob language model."""
from __future__ import annotations
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import linux_glob_v1_cases as original
EXPORT=original.EXPORT
BAD=original.BAD
MAX_VIEW=original.MAX_VIEW
MASK=original.MASK64
ROLES=('pattern','string')
FIELDS={'id','family','export','roots','offsets','lengths','literal_return'}

def require(value,message):
    if not value:raise ValueError(message)

def case(identifier,family,pattern,string,*,offsets=(0,0),lengths=None,literal=None):
    roots={'pattern':pattern.hex(),'string':string.hex()}
    lengths=[len(raw)-offset for raw,offset in zip((pattern,string),offsets,strict=True)] if lengths is None else lengths
    return dict(id=identifier,family=family,export=EXPORT,roots=roots,
                offsets=dict(zip(ROLES,offsets,strict=True)),lengths=dict(zip(ROLES,lengths,strict=True)),literal_return=literal)

def from_original(row):
    roots=[bytes.fromhex(row['roots'][role]) for role in ROLES]
    lengths=[row.get('declared_lengths',{}).get(role,len(raw)) for role,raw in zip(ROLES,roots,strict=True)]
    return case(row['id'],row['family'],*roots,lengths=lengths,literal=row.get('literal_return'))

def expected(row):
    require(type(row) is dict and set(row)==FIELDS and row['export']==EXPORT,'Exact native case schema required')
    require(all(type(row[key]) is str and row[key] for key in ('id','family')),'Case identity required')
    for key in ('roots','offsets','lengths'):require(set(row[key])==set(ROLES),'Exact two-root inventory required')
    views=[]
    for role in ROLES:
        text=row['roots'][role];raw=bytes.fromhex(text)
        require(type(text) is str and raw.hex()==text,'Canonical complete input root required')
        offset=row['offsets'][role];length=row['lengths'][role]
        require(type(offset) is int and 0<=offset<=len(raw),'View offset escapes complete root')
        original.u64(length);views.append(raw[offset:])
    result=original.model(*views,row['lengths']['pattern'],row['lengths']['string'])
    if row['literal_return'] is not None:require(result==row['literal_return'],'Explicit literal differs: '+row['id'])
    return dict(return_code=result,original_entries=int(result!=BAD),roots_after=dict(row['roots']))

def plan(group,row,*,variant='correct',wrong=None,reuse=None,updates=None):
    return dict(group=group,case=row,variant=variant,wrong_return=wrong,reuse=reuse,
                caller_updates={} if updates is None else updates)

def geometry_cases():
    rows=[]
    for old in original.boundary_cases()+original.literal_cases():
        logical=[bytes.fromhex(old['roots'][role]) for role in ROLES]
        for shift in range(8):
            offsets=(shift,(shift*3+1)%8)
            roots=[bytes([0x91+i])*offset+raw+b'\x00\xa5\xff' for i,(offset,raw) in enumerate(zip(offsets,logical,strict=True))]
            rows.append(case('geometry/'+old['id']+'/'+str(shift),'enclosing-roots-independent-logical-ends',*roots,
                             offsets=offsets,lengths=list(map(len,logical)),literal=old['literal_return']))
    return rows

def unsigned_range_cases():
    rows=[]
    definitions=((b'[\x01-\xff]\0',1),(b'[!\x01-\xff]\0',0),
                 (b'[\xff-\x01]\0',0),(b'[!\xff-\x01]\0',1))
    for variant,(pattern,result) in enumerate(definitions):
        for value in range(256):
            rows.append(case('unsigned-range/'+str(variant)+'/'+str(value),'unsigned-range-membership',
                             pattern,bytes([value,0]),literal=result if value else 0))
    return rows

def resident_cases():
    return [
        case('resident/trailing-star-wide-roots','resident-extent-over-4096',b'*\0'+b'['*8192,b'x'*8194,literal=1),
        case('resident/questions-4097','resident-long-complete-scan',b'?'*4097+b'\0',b'x'*4097+b'\0',literal=1),
        case('resident/literal-8193','resident-long-complete-scan',b'abc'*2731+b'\0',b'abc'*2731+b'\0',literal=1),
        case('resident/literal-final-mismatch','resident-long-complete-scan',b'a'*8193+b'\0',b'a'*8192+b'b\0',literal=0),
        case('resident/long-class','resident-complete-class-scan',b'['+b'a'*4097+b']\0',b'a\0',literal=1),
        case('resident/long-unterminated-class','resident-class-shortage',b'['+b'a'*4097,b'a\0',literal=BAD),
        case('resident/last-star-match','resident-backtracking',b'*'+b'a'*63+b'b\0',b'a'*1023+b'b\0',literal=1),
        case('resident/last-star-miss','resident-backtracking',b'*'+b'a'*63+b'b\0',b'a'*1023+b'c\0',literal=0),
        case('resident/replaced-star-checkpoint','resident-backtracking',b'*a*b*c\0',b'x'*511+b'a'+b'y'*511+b'b'+b'z'*511+b'c\0',literal=1),
    ]

def persistent_plan():
    rows=[];pattern=b'[a'+b'\xa5'*14;string=b'a\0'+b'\x5a'*14
    for step in range(4):
        updates={}
        if step==1:pattern=b'[a]\0'+b'\xa5'*12;updates={'pattern':pattern.hex()}
        if step==3:
            pattern=b'*\0'+b'\xa5'*14;string=b'x'*16;updates=dict(pattern=pattern.hex(),string=string.hex())
        lengths=(2,16) if step==0 else (MASK,16) if step==2 else (16,16)
        row=case('source-reuse/'+str(step),'frozen-source-reuse',pattern,string,lengths=lengths,literal=(BAD,1,BAD,1)[step])
        rows.append(plan('persistent',row,reuse='frozen-source-reuse',updates=updates))
    pattern=b'a'+b'\x91'*31;string=b'b'+b'\x92'*31
    steps=[(None,None,1,1,0),(None,None,0,1,BAD),(b'*\0',None,2,1,1),(None,None,1,1,BAD),
           (b'?',b'\0',1,1,0),(b'[',None,1,1,0),(None,b'a',1,1,BAD),
           (b'[a]\0',None,3,1,BAD),(None,b'a\0',4,2,1),(b'[!a]\0',None,5,2,0),
           (None,None,1<<63,2,BAD),(b'\\\0',b'\0',2,1,1)]
    for index,(p,s,pl,sl,value) in enumerate(steps):
        updates={}
        if p is not None:pattern=p+b'\x91'*(32-len(p));updates['pattern']=pattern.hex()
        if s is not None:string=s+b'\x92'*(32-len(s));updates['string']=string.hex()
        row=case('counter-reuse/'+str(index),'retained-admission-counter-reset',pattern,string,lengths=(pl,sl),literal=value)
        rows.append(plan('persistent',row,reuse='retained-admission-counter-reset',updates=updates))
    return rows

def ordinary_plan():
    rows=[]
    for group,cases in (('ordinary',original.ordinary_cases()),('boundary',original.boundary_cases()),
                        ('shape',original.invalid_shape_cases())):
        rows.extend(plan(group,from_original(row)) for row in cases)
    for group,cases in (('geometry',geometry_cases()),('unsigned-range',unsigned_range_cases()),('resident',resident_cases())):
        rows.extend(plan(group,row) for row in cases)
    rows.extend(persistent_plan())
    for row in original.controls():
        rows.append(plan('incorrect',from_original(row),variant=row['variant'],wrong=row['wrong_return_code']))
    return rows

def protected_plan():
    rows=[plan('protected-boundary',from_original(row)) for row in original.boundary_cases()]
    rows.extend(plan('protected-semantics',from_original(row)) for row in original.literal_cases())
    rows.extend(plan('protected-shape',case('protected-shape/'+str(index),'no-access-shape',b'',b'',
                                           lengths=lengths,literal=BAD))
                for index,lengths in enumerate(((1<<63,0),(0,1<<63),(MASK,MASK))))
    rows.extend(plan('protected-resident',row) for row in resident_cases()[:6])
    return rows

def preflight():
    source=original.literal_checks();rows=ordinary_plan()+protected_plan();counts={}
    for row in rows:
        value=expected(row['case'])
        counts[row['group']]=counts.get(row['group'],0)+1
        if row['variant']!='correct':require(value['return_code']!=row['wrong_return'],'Incorrect witness not distinct')
        case_row=row['case'];views=[]
        if any(length>MAX_VIEW for length in case_row['lengths'].values()):continue
        for role in ROLES:
            raw=bytes.fromhex(case_row['roots'][role]);offset=case_row['offsets'][role]
            views.append(raw[offset:offset+case_row['lengths'][role]])
        if all(b'\0' in raw for raw in views):
            require(value['return_code']==original.regular_expression_model(*views),'Separate regex oracle disagrees')
    return dict(status='PASS_MODEL_ONLY',ordinary_cases=len(ordinary_plan()),protected_cases=len(protected_plan()),
                groups=counts,fixed_source_literals=source,new_hia_compilers=0,new_native_calls=0,new_original_c_calls=0)
