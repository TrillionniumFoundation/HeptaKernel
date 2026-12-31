#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Timecounter native transport and saved-record contract; no target at import."""
from __future__ import annotations
import copy
import ctypes as C
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import linux_timecounter_v1_cases as catalog
import linux_timecounter_v1_reference as original
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
MASK=(1<<64)-1
C_NAMES=dict(zip(catalog.EXPORTS,original.EXPORTS,strict=True))
TRACE_INITIAL=bytes([0xD6])*16

def require(value,message):
    if not value: raise ValueError(message)

def same(left,right):
    return json.dumps(left,sort_keys=True,separators=(',',':'),allow_nan=False)==json.dumps(right,sort_keys=True,separators=(',',':'),allow_nan=False)

def word(value):
    require(type(value) is int and 0<=value<=MASK,'Exact unsigned64 word required')
    return value

def argument_words(side,case,addresses,*,trace_address=None,raw=False,called=True):
    operation=case['operation']; signature(side,operation)
    if side=='original_c' and not called: return None
    if raw:
        require(side=='hia','Raw C pointer calls are forbidden'); catalog.raw_result(case)
        result=[0,word(case['lengths'][0]),0,word(case['lengths'][1])]
    else:
        require(type(addresses) is dict and len(case['views'])==2,'Complete root-address mapping required')
        pointers=[]
        for view in case['views']:
            role=view['root']; require(type(role) is int and role in addresses,'Missing root address')
            base=word(addresses[role]); offset=word(view['offset'])
            require(base>0 and offset<=MASK-base,'Pointer addition is not a valid captured address')
            pointers.append(base+offset)
        if side=='original_c':
            require(word(trace_address)>0,'Real callback trace pointer required')
            return ([pointers[0],pointers[1],trace_address] if operation=='init' else
                    [pointers[0],word(case['cycle']),trace_address])
        result=[pointers[0],word(case['views'][0]['length']),pointers[1],word(case['views'][1]['length'])]
    if operation!='init': result.append(word(case['cycle']))
    return result

def updated_roots(roots_hex,updates):
    roots=[bytearray.fromhex(x) for x in roots_hex]
    for change in updates:
        require(type(change) is dict and set(change)=={'root','offset','bytes_hex'},'Wrong caller update schema')
        role=change['root']; offset=change['offset']; raw=bytes.fromhex(change['bytes_hex'])
        require(type(role) is int and 0<=role<len(roots) and type(offset) is int and 0<=offset<=len(roots[role]) and
                len(raw)<=len(roots[role])-offset and raw.hex()==change['bytes_hex'],'Caller assignment outside canonical root')
        roots[role][offset:offset+len(raw)]=raw
    return [bytes(x).hex() for x in roots]

def _alignment_offsets(rows):
    require(bool(rows),'Empty allocation plan')
    count=len(rows[0]['roots_hex']); offsets=[None]*count
    for case in rows:
        require(len(case['roots_hex'])==count,'Retained owner inventory changed')
        for view in case['views']:
            role=view['root']; offset=word(view['offset'])
            require(type(role) is int and 0<=role<count,'Invalid view owner')
            if offsets[role] is None: offsets[role]=offset
            else: require(offsets[role]%8==offset%8,'Retained C alignment phase changed')
    return [0 if x is None else x for x in offsets]

def plan(source,protected=False):
    if protected:
        for row in catalog.protected_cases():
            yield {'group':'protected','variant':'correct','case':row,'alignment_offsets':_alignment_offsets([row])}
        for row in catalog.raw_pointer_cases():
            yield {'group':'raw-pointer','variant':'correct','case':row,'alignment_offsets':[]}
        return
    for row in catalog.cases():
        yield {'group':'ordinary','variant':'correct','case':row,'alignment_offsets':_alignment_offsets([row])}
    for session in catalog.persistent_sessions():
        alignment=_alignment_offsets(session['steps'])
        for row in session['steps']:
            yield {'group':'persistent','variant':'correct','case':row,'alignment_offsets':alignment.copy()}
    for name,_,row in catalog.variants(source):
        yield {'group':'incorrect','variant':name,'case':row,'alignment_offsets':_alignment_offsets([row])}

def outcomes(spec,c_before_roots_hex=None):
    case=spec['case']
    if spec['group']=='raw-pointer':
        correct={**catalog.raw_result(case),'admitted':False,'roots_after_hex':[],
                 'timestamp_u64':None,'callback_count':None,'callback_return':None}
        return correct,correct,None
    correct=catalog.model(case)
    wanted=correct if spec['variant']=='correct' else catalog.incorrect_outcome(spec['variant'],case)
    original_expected=catalog.model(case,roots_hex=c_before_roots_hex)
    require(original_expected['original_c_admitted'] is correct['original_c_admitted'],'C input admission differs from the retained contract')
    if spec['variant']!='correct':
        require(not same((wanted['return_u64'],wanted['roots_after_hex']),(correct['return_u64'],correct['roots_after_hex'])),
                'Wrong source has no distinguishing witness')
    return correct,wanted,original_expected

def signature(side,operation):
    require(side in ('hia','original_c') and operation in catalog.EXPORTS,'Unknown side/operation')
    if side=='original_c': return {'entry':C_NAMES[operation],**original.c_signatures()[C_NAMES[operation]]}
    pointer='const-void-pointer' if operation in ('init','cyc2time') else 'void-pointer'
    params=[pointer,'unsigned-size_t64','void-pointer','unsigned-size_t64']
    if operation!='init': params.append('unsigned-u64')
    return {'entry':catalog.EXPORTS[operation],'parameters':params,'result':'unsigned-u64'}

def ctypes_signature(side,operation):
    row=signature(side,operation)
    mapping={'const-void-pointer':C.c_void_p,'void-pointer':C.c_void_p,
             'unsigned-size_t64':C.c_uint64,'unsigned-u64':C.c_uint64,
             'unsigned-long-long64':C.c_ulonglong,'void':None}
    return [mapping[x] for x in row['parameters']],mapping[row['result']]

def hia_exports():
    return {catalog.EXPORTS['init']:{'parameters':[6,7]},
            catalog.EXPORTS['read']:{'parameters':[7,7,1]},
            catalog.EXPORTS['cyc2time']:{'parameters':[6,7,1]}}

def c_exports():
    return {C_NAMES[op]:ctypes_signature('original_c',op) for op in catalog.EXPORTS}

def verify_function(function,side,operation):
    args,result=ctypes_signature(side,operation)
    require(type(function.argtypes) is list and function.argtypes==args and function.restype is result,
            'Actual ctypes argument/result declaration changed')

def typed_return(side,operation,value):
    row=signature(side,operation)
    if row['result']=='void': require(value is None,'Actual C void must remain None')
    else: word(value)
    return value

def readonly_roles(case,c_reference):
    op=case['operation']; first,second=case['views']
    if c_reference:
        mutable={second['root']} if op=='init' else ({first['root']} if op=='read' else set())
    else:
        mutable={second['root']}|({first['root']} if op=='read' else set())
    return set(range(len(case['roots_hex'])))-mutable

class Buffers:
    def __init__(self,spec,index,*,c_reference=False,protected=False):
        audit.deny_subject_execution('timecounter-buffer-allocation')
        self.index=word(index); self.c_reference=c_reference; self.protected=protected
        self.spec=copy.deepcopy(spec); self.raw=spec['group']=='raw-pointer'
        self.roots={}; self.trace=None
        require(type(c_reference) is bool and type(protected) is bool,'Exact transport booleans required')
        if self.raw:
            require(not c_reference,'No raw C transport'); catalog.raw_result(spec['case'])
            require(spec['alignment_offsets']==[],'Raw transport has no alignment owners')
            return
        case=spec['case']; offsets=spec['alignment_offsets']
        values=[bytes.fromhex(x) for x in case['roots_hex']]
        require(len(values)==len(offsets) and len(values) in (2,3),'Wrong complete owner inventory')
        readonly=readonly_roles(case,c_reference)
        try:
            for role,logical in enumerate(values):
                self.roots[role]=self._allocate(logical,role,word(offsets[role]),role in readonly)
            if c_reference: self.trace=self._allocate(TRACE_INITIAL,len(values),0,False)
        except BaseException as error:
            failures=[]
            for row in [*self.roots.values(),*([self.trace] if self.trace is not None else [])]:
                try: row['owned'].close()
                except BaseException as cleanup: failures.append(repr(cleanup))
            if failures: error.add_note('Allocation cleanup failures: '+repr(failures))
            raise

    def _allocate(self,logical,role,alignment_offset,readonly):
        extra=7 if self.c_reference else 0
        pad=(len(logical)+extra-alignment_offset)%8 if extra and self.protected else 0
        payload=bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        owned=transport.Allocation(payload,self.index,role,protected=self.protected,readonly=readonly)
        if extra and not self.protected:
            pad=(-owned.address-alignment_offset)%8
            owned.update(bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad))
        if self.c_reference: require((owned.address+pad+alignment_offset)%8==0,'Original-C word projection alignment')
        return {'owned':owned,'padding':pad,'length':len(logical),'role':role}

    def logical_roots(self):
        return [row['owned'].body()[row['padding']:row['padding']+row['length']].hex() for row in self.roots.values()]

    def trace_hex(self):
        if self.trace is None: return None
        row=self.trace
        return row['owned'].body()[row['padding']:row['padding']+16].hex()

    @staticmethod
    def _observation(row):
        return {'role':row['role'],'description':row['owned'].description(),
                'logical_offset':row['padding'],'logical_bytes':row['length'],
                'complete_hex':row['owned'].complete().hex()}

    def memory(self):
        return {'allocation_index':self.index,'c_reference':self.c_reference,'raw':self.raw,
                'alignment_offsets':copy.deepcopy(self.spec['alignment_offsets']),
                'roots':[self._observation(x) for x in self.roots.values()],
                'trace':None if self.trace is None else self._observation(self.trace)}

    def arguments(self,called=True):
        addresses={role:row['owned'].address+row['padding'] for role,row in self.roots.items()}
        trace_address=None if self.trace is None else self.trace['owned'].address+self.trace['padding']
        return argument_words('original_c' if self.c_reference else 'hia',self.spec['case'],addresses,
                              trace_address=trace_address,raw=self.raw,called=called)

    def apply_updates(self,spec):
        require(not self.raw and not self.protected and spec['group']=='persistent' and self.spec['group']=='persistent',
                'Caller updates only belong to retained ordinary owners')
        old=self.spec['case']; case=spec['case']
        require(case['retained_group']==old['retained_group'] and case['step']==old['step']+1,
                'Retained session/step changed')
        require(same(spec['alignment_offsets'],self.spec['alignment_offsets']) and
                [len(bytes.fromhex(x)) for x in case['roots_hex']]==[row['length'] for row in self.roots.values()],
                'Retained complete root geometry changed')
        expected=updated_roots(self.logical_roots(),case['caller_updates'])
        for change in case['caller_updates']:
            row=self.roots[change['root']]; raw=bytes.fromhex(change['bytes_hex'])
            if raw: C.memmove(row['owned'].address+row['padding']+change['offset'],raw,len(raw))
        require(self.logical_roots()==expected,'Actual explicit caller assignment changed other bytes')
        self.spec=copy.deepcopy(spec)

    def close(self):
        failures=[]
        for row in [*self.roots.values(),*([self.trace] if self.trace is not None else [])]:
            try: row['owned'].close()
            except BaseException as error: failures.append(repr(error))
        require(not failures,'Complete owner cleanup failed: '+repr(failures))

def verify_memory(memory,case,logical_roots,index,*,protected,c_reference,raw,alignment_offsets,trace_hex):
    require(type(memory) is dict and set(memory)=={'allocation_index','c_reference','raw','alignment_offsets','roots','trace'},
            'Wrong complete memory schema')
    require(type(index) is int and type(memory['allocation_index']) is int and memory['allocation_index']==index>=0,
            'Allocation generation differs')
    require(memory['c_reference'] is c_reference and memory['raw'] is raw and
            same(memory['alignment_offsets'],alignment_offsets),'Transport identity/alignment plan differs')
    require(type(memory['roots']) is list and type(logical_roots) is list,'Complete root lists required')
    if raw:
        require(not c_reference and memory['roots']==logical_roots==alignment_offsets==[] and memory['trace'] is None and trace_hex is None,
                'Raw shape-only case fabricated backing or trace')
        return {},None,[]
    require(len(logical_roots)==len(memory['roots'])==len(alignment_offsets) in (2,3),'Wrong complete root inventory')
    if c_reference:
        require(type(trace_hex) is str and len(bytes.fromhex(trace_hex))==16 and bytes.fromhex(trace_hex).hex()==trace_hex,
                'Complete callback trace bytes required')
        require(type(memory['trace']) is dict,'Real C callback trace owner missing')
    else: require(memory['trace'] is None and trace_hex is None,'HIA has no callback trace owner')
    readonly=readonly_roles(case,c_reference); addresses={}; spans=[]; trace_address=None
    pairs=[(role,item,logical_roots[role],alignment_offsets[role],role in readonly)
           for role,item in enumerate(memory['roots'])]
    if c_reference: pairs.append((len(logical_roots),memory['trace'],trace_hex,0,False))
    for role,item,encoded,alignment,read_only in pairs:
        require(type(item) is dict and set(item)=={'role','description','logical_offset','logical_bytes','complete_hex'},
                'Wrong owner observation schema')
        logical=bytes.fromhex(encoded)
        require(logical.hex()==encoded and type(item['role']) is int and item['role']==role and
                type(item['logical_bytes']) is int and item['logical_bytes']==len(logical) and
                type(item['logical_offset']) is int,'Owner role/logical extent differs')
        desc=item['description']
        require(type(desc) is dict and set(desc)=={'base','body_address','offset','length','bytes','protected','readonly_mapping','exact_root_end_prot_none'}
                and all(type(desc[k]) is int for k in ('base','body_address','offset','length','bytes')),'Wrong full allocation description')
        extra=7 if c_reference else 0; length=len(logical)+extra
        if protected:
            size=((length+64+4095)//4096)*4096; offset=size-length
            require(desc['base']%4096==0,'Protected accessible mapping is not page aligned')
        else:
            offset=64+(index*3+role*5)%16; size=offset+length+64
        require(0<desc['base']<desc['base']+size<1<<64 and desc['body_address']==desc['base']+offset and
                desc['offset']==offset and desc['length']==length and desc['bytes']==size,'Complete allocation geometry differs')
        span=(desc['base']-4096,desc['base']+size+4096) if protected else (desc['base'],desc['base']+size)
        require(0<span[0]<span[1]<1<<64 and all(span[1]<=a or b<=span[0] for a,b in spans),'Complete physical owners/guard pages overlap')
        spans.append(span)
        pad=(-desc['body_address']-word(alignment))%8 if c_reference else 0
        require(item['logical_offset']==pad,'Original-C alignment padding differs')
        expected=bytes([0x91+role])*offset+bytes([0xC7])*pad+logical+bytes([0xC7])*(extra-pad)
        if not protected: expected+=bytes([0xB1+role])*64
        require(item['complete_hex']==expected.hex(),'Whole owner bytes/guards/alignment padding changed')
        require(desc['protected'] is protected and desc['exact_root_end_prot_none'] is protected and
                desc['readonly_mapping'] is (protected and read_only),'Actual mapping protection differs')
        address=desc['body_address']+pad
        if role==len(logical_roots): trace_address=address
        else: addresses[role]=address
    return addresses,trace_address,spans

def _side_identity(observed,side,operation,binding,called):
    require(type(observed) is dict and set(observed)=={'called','entry','signature','argv','before','after','value','library_before','library_after'},
            'Wrong complete side observation schema')
    declared=signature(side,operation)
    require(observed['called'] is called and observed['entry']==declared['entry'] and
            same(observed['signature'],declared),'Actual side/entry/signature differs')
    require(same(observed['library_before'],binding) and same(observed['library_after'],binding),
            'Actual sealed library binding changed')
    if called: typed_return(side,operation,observed['value'])
    else: require(observed['argv'] is None and observed['value'] is None,'Skipped C fabricated an argument or result')

def _memory_identity(before,after):
    for field in ('allocation_index','c_reference','raw','alignment_offsets'):
        require(same(before[field],after[field]),'Whole allocation identity changed during call')
    require(len(before['roots'])==len(after['roots']),'Physical owner count changed')
    pairs=list(zip(before['roots'],after['roots'],strict=True))
    require((before['trace'] is None)==(after['trace'] is None),'Callback trace owner appeared or disappeared')
    if before['trace'] is not None: pairs.append((before['trace'],after['trace']))
    for old,new in pairs:
        for key in ('role','description','logical_offset','logical_bytes'):
            require(same(old[key],new[key]),'Physical allocation moved or changed geometry')

def logical_roots_from_memory(memory):
    result=[]
    for item in memory['roots']:
        start=item['description']['offset']+item['logical_offset']
        raw=bytes.fromhex(item['complete_hex'])
        result.append(raw[start:start+item['logical_bytes']].hex())
    return result

def trace_from_memory(memory):
    item=memory['trace']
    if item is None: return None
    start=item['description']['offset']+item['logical_offset']
    return bytes.fromhex(item['complete_hex'])[start:start+item['logical_bytes']].hex()

def verify_row(row,spec,index,libraries,c_before_roots_hex,c_trace_before_hex,*,protected=False,allocation_index=None):
    require(type(row) is dict and set(row)=={'index','spec','c_before_roots_hex','c_trace_before_hex','hia','original_c'},
            'Wrong saved row schema')
    require(type(index) is int and type(row['index']) is int and row['index']==index>=0 and same(row['spec'],spec),
            'Saved row index or complete planned stimulus differs')
    require(type(spec) is dict and set(spec)=={'group','variant','case','alignment_offsets'} and
            type(protected) is bool,'Wrong complete plan/protection schema')
    require(spec['group'] in ('ordinary','persistent','incorrect','protected','raw-pointer') and
            (protected is (spec['group'] in ('protected','raw-pointer'))),'Planned protected worker differs')
    allocation_index=index if allocation_index is None else allocation_index
    case=spec['case']; op=case['operation']; raw=spec['group']=='raw-pointer'
    require(op in catalog.EXPORTS and case['entry']==catalog.EXPORTS[op],'Planned HIA entry differs')
    require(type(libraries) is dict and spec['variant'] in libraries and 'original_c' in libraries,
            'Immutable loaded-library binding inventory required')
    require(same(row['c_before_roots_hex'],c_before_roots_hex) and same(row['c_trace_before_hex'],c_trace_before_hex),
            'Actual C owner/trace continuation was replaced')
    correct,wanted,c_expected=outcomes(spec,c_before_roots_hex)
    h=row['hia']; _side_identity(h,'hia',op,libraries[spec['variant']],True)
    before=[] if raw else case['roots_hex']; after=wanted['roots_after_hex']
    hargs,htrace,hspans=verify_memory(h['before'],case,before,allocation_index,protected=protected,
        c_reference=False,raw=raw,alignment_offsets=spec['alignment_offsets'],trace_hex=None)
    verify_memory(h['after'],case,after,allocation_index,protected=protected,
        c_reference=False,raw=raw,alignment_offsets=spec['alignment_offsets'],trace_hex=None)
    _memory_identity(h['before'],h['after'])
    require(same(h['argv'],argument_words('hia',case,hargs,raw=raw)) and
            same(h['value'],wanted['return_u64']),'Actual full HIA words or return differ')
    if raw:
        require(row['original_c'] is None and c_before_roots_hex is None and c_trace_before_hex is None,
                'Raw NULL no-access case fabricated C observations')
        return {'correct':correct,'wanted':wanted,'c_expected':None}
    require(type(c_before_roots_hex) is list and len(c_before_roots_hex)==len(before),'Complete actual C before owners required')
    called=c_expected['original_c_admitted']; c=row['original_c']
    _side_identity(c,'original_c',op,libraries['original_c'],called)
    cargs,ctrace,cspans=verify_memory(c['before'],case,c_before_roots_hex,allocation_index,protected=protected,
        c_reference=True,raw=False,alignment_offsets=spec['alignment_offsets'],trace_hex=c_trace_before_hex)
    trace_after=(catalog.packed(*c_expected['original_c_trace_words']).hex() if called else c_trace_before_hex)
    verify_memory(c['after'],case,c_expected['original_c_roots_after_hex'],allocation_index,protected=protected,
        c_reference=True,raw=False,alignment_offsets=spec['alignment_offsets'],trace_hex=trace_after)
    _memory_identity(c['before'],c['after'])
    require(all(b<=x or y<=a for a,b in hspans for x,y in cspans),'HIA and C physical owners/trace/guards overlap')
    require(same(c['argv'],argument_words('original_c',case,cargs,trace_address=ctrace,called=called)) and
            same(c['value'],c_expected['original_c_return']),'Actual C words/full unsigned return differ')
    if called:
        require(all(word(x)%8==0 for x in ([c['argv'][0],c['argv'][1],c['argv'][2]] if op=='init' else
                                          [c['argv'][0],c['argv'][2]])),'Actual C word pointers are unaligned')
    if called and spec['variant']=='correct' and op!='init':
        second=case['views'][1]; actual=bytes.fromhex(logical_roots_from_memory(h['after'])[second['root']])
        require(int.from_bytes(actual[second['offset']:second['offset']+8],'little')==c['value'],
                'Published HIA timestamp differs from actual original-C full scalar')
    return {'correct':correct,'wanted':wanted,'c_expected':c_expected}

def verify_retained_transition(previous,row):
    old=previous['spec']['case']; case=row['spec']['case']
    require(previous['spec']['group']==row['spec']['group']=='persistent' and
            old['retained_group']==case['retained_group'] and type(case['step']) is int and
            case['step']==old['step']+1 and row['index']==previous['index']+1,
            'Retained session/step order changed')
    require(previous['spec']['variant']==row['spec']['variant']=='correct' and
            same(previous['spec']['alignment_offsets'],row['spec']['alignment_offsets']),
            'Retained source or alignment phase changed')
    for side in ('hia','original_c'):
        old_side=previous[side]; new_side=row[side]
        require(old_side is not None and new_side is not None,'Retained side observations missing')
        require(same(old_side['library_after'],new_side['library_before']),'Retained sealed library identity changed')
        _memory_identity(old_side['after'],new_side['before'])
        expected=updated_roots(logical_roots_from_memory(old_side['after']),case['caller_updates'])
        require(same(logical_roots_from_memory(new_side['before']),expected),'Retained actual previous state/caller updates replaced')
        if side=='original_c':
            require(same(row['c_before_roots_hex'],expected) and
                    row['c_trace_before_hex']==trace_from_memory(old_side['after'])==trace_from_memory(new_side['before']),
                    'Retained C owner or actual trace history reset')
