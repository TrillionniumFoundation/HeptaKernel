#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent ordinary-buffer qualification of the exact heap shadow stage.

Physical addresses and PTEs are scalar data in owned buffers. No hardware page
table is published, no privileged entry or guest runs, and no memory fault or
machine-code mutation is used. Compiled controls alter bounded ordinary HIA
numeric decisions/output values only, in separate output objects.
"""
from __future__ import annotations
import argparse,ctypes as C,gzip,hashlib,json,secrets,struct,sys
from collections import Counter
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Heap-shadow qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_brk_shadow_build_support as native
sha,identity,elf=native.sha,native.identity,native.elf
MASK=(1<<64)-1
PAGE=4096
BASE=0x40008000
END=BASE+64*PAGE
PHYS_LOW=0xc01000
PHYS_HIGH=0x4000000
FLAGS=(1<<63)|7
STATE_MAGIC=int.from_bytes(b'HIABRK01','little')
PLAN_MAGIC=int.from_bytes(b'HIABRP01','little')
BOOK_MAGIC=int.from_bytes(b'HKVM0001','little')
SIZES=(1280,32,4096)
GUARD=64


def word(raw,offset):
    return struct.unpack_from('<Q',raw,offset)[0]


def replace_word(raw,offset,value):
    result=bytearray(raw);struct.pack_into('<Q',result,offset,value&MASK)
    return bytes(result)


def page_end(value):
    return ((value+PAGE-1)//PAGE)*PAGE


def state_valid(raw):
    magic,version,epoch,minimum,current,limit,low,high=struct.unpack('<8Q',raw)
    return (magic==STATE_MAGIC and version==1 and 1<=epoch<=MASK
        and minimum==low==BASE and high==END and minimum<=current<=limit<=high)


def plan_words(state,requested):
    """Unbounded-integer model: byte checks precede page geometry."""
    assert state_valid(state) and 0<=requested<=MASK
    _,_,epoch,minimum,current,limit,low,high=struct.unpack('<8Q',state)
    if requested==0:
        decision,target=0,current
    elif requested<minimum or requested>limit or (epoch==MASK and requested!=current):
        decision,target=4,current
    else:
        target=requested
        old_end,new_end=page_end(current),page_end(target)
        decision=1 if old_end==new_end else 2 if new_end>old_end else 3
    old_end,new_end=page_end(current),page_end(target)
    changed=abs(new_end-old_end)
    first=min(old_end,new_end) if changed else 0
    return (PLAN_MAGIC,1,requested,decision,target,old_end,new_end,first,changed,
        changed//PAGE,epoch,minimum,current,limit,low,high)


def book_valid(raw,pages,generation):
    header=struct.unpack_from('<4Q',raw)
    frames=struct.unpack_from('<64Q',raw,32)
    return (header==(BOOK_MAGIC,1,generation,64) and 1<=generation<=MASK and 0<=pages<=64
        and all(PHYS_LOW<=value<PHYS_HIGH and value%PAGE==0 for value in frames[:pages])
        and len(set(frames[:pages]))==pages and all(value==0 for value in frames[pages:]))


def model(request):
    state=request[:64]
    if not state_valid(state):return None,'state'
    requested=word(request,80)
    plan=plan_words(state,requested)
    if request[64:192]!=struct.pack('<16Q',*plan):return None,'plan'
    old_book,new_book=request[192:736],request[736:1280]
    old_generation=word(old_book,16)
    if plan[9] and old_generation==MASK:return None,'generation-exhausted'
    new_generation=old_generation+(1 if plan[9] else 0)
    old_pages=(plan[5]-BASE)//PAGE;new_pages=(plan[6]-BASE)//PAGE
    if not book_valid(old_book,old_pages,old_generation):return None,'old-book'
    if not book_valid(new_book,new_pages,new_generation):return None,'new-book'
    before=struct.unpack_from('<64Q',old_book,32)
    after=struct.unpack_from('<64Q',new_book,32)
    first=(plan[7]-BASE)//PAGE if plan[9] else 0
    changed=range(first,first+plan[9])
    for index,(old,new) in enumerate(zip(before,after,strict=True)):
        if index in changed:
            if not ((plan[3]==2 and old==0 and new!=0) or (plan[3]==3 and old!=0 and new==0)):
                return None,'changed-slot'
        elif old!=new:return None,'retained-slot'
    reply=struct.pack('<4Q',0,plan[4],first,plan[9])
    table=[0]*512
    for index,value in enumerate(after):
        table[8+index]=value|FLAGS if value else 0
    return dict(reply=reply,shadow=struct.pack('<512Q',*table),decision=plan[3],
        old_pages=old_pages,new_pages=new_pages,first=first,pages=plan[9],target=plan[4]),'admitted'


def prediction(before,lengths):
    assert len(before)==len(lengths)==3
    assert all(len(raw)>=size and 0<=length<=len(raw)
        for raw,size,length in zip(before,SIZES,lengths,strict=True))
    after=list(map(bytes,before))
    if tuple(lengths)!=SIZES:return MASK-21,after,'shape',None
    result,reason=model(before[0][:1280])
    if result is None:return MASK-4,after,reason,None
    after[1]=result['reply']+after[1][32:]
    after[2]=result['shadow']+after[2][4096:]
    return 0,after,reason,result


def state_bytes(current,*,limit=END,epoch=7):
    assert BASE<=current<=limit<=END and 1<=epoch<=MASK
    return struct.pack('<8Q',STATE_MAGIC,1,epoch,BASE,current,limit,BASE,END)


def frames(seed,label,style):
    if style=='low':return [PHYS_LOW+index*PAGE for index in range(64)]
    if style=='high':return [PHYS_HIGH-(index+1)*PAGE for index in range(64)]
    assert style=='spread'
    count=(PHYS_HIGH-PHYS_LOW)//PAGE
    random_words=struct.unpack('<64Q',hashlib.shake_256(seed+label.encode()).digest(512))
    selected=[];used=set()
    for value in random_words:
        slot=value%count
        while slot in used:slot=(slot+1)%count
        used.add(slot);selected.append(PHYS_LOW+slot*PAGE)
    assert len(selected)==len(set(selected))==64
    return selected


def book(pages,generation,physical):
    assert 0<=pages<=64 and len(physical)==64
    return struct.pack('<68Q',BOOK_MAGIC,1,generation&MASK,64,*physical[:pages],*([0]*(64-pages)))


def request_bytes(current,requested,physical,*,limit=END,epoch=7,generation=19):
    state=state_bytes(current,limit=limit,epoch=epoch);plan=plan_words(state,requested)
    old_pages=(plan[5]-BASE)//PAGE;new_pages=(plan[6]-BASE)//PAGE
    new_generation=generation+(1 if plan[9] else 0)
    return state+struct.pack('<16Q',*plan)+book(old_pages,generation,physical)+book(new_pages,new_generation,physical)


def dirty(seed,name,size):
    return hashlib.shake_256(seed+name.encode()).digest(size)


def case(seed,name,request,*,category,lengths=SIZES,kind='original-campaign',groups=(None,None,None),outputs=None,control=None):
    admitted,_=model(request)
    if outputs is None:
        outputs=([bytes(value^255 for value in admitted['reply']),bytes(value^255 for value in admitted['shadow'])]
            if admitted is not None else [dirty(seed,name+'-reply',32),dirty(seed,name+'-shadow',4096)])
    before=[]
    for index,(raw,size,length) in enumerate(zip((request,*outputs),SIZES,lengths,strict=True)):
        amount=max(size,length);assert size<=len(raw)<=amount
        before.append(bytes(raw)+dirty(seed,name+f'-extra-{index}',amount-len(raw)))
    return dict(id=name,kind=kind,category=category,lengths=tuple(lengths),before=before,
        groups=tuple(groups),control=control)


def campaign(seed):
    rows=[]
    for style in ('low','high','spread'):
        physical=frames(seed,'matrix-'+style,style)
        for old_pages in range(65):
            new_counts=sorted({0,old_pages,64,max(0,old_pages-1),min(64,old_pages+1)})
            for new_pages in new_counts:
                label=f'{style}-{old_pages}-to-{new_pages}'
                request=request_bytes(BASE+old_pages*PAGE,BASE+new_pages*PAGE,physical,
                    generation=1 if style=='low' else (1<<32)+7 if style=='high' else MASK-1)
                rows.append(case(seed,label,request,category='exact-span-boundary'))
    physical=frames(seed,'byte-boundaries','spread')
    for page in range(65):
        center=BASE+page*PAGE
        for offset in (-1,0,1):
            current=center+offset
            if not BASE<=current<=END:continue
            requested=min(END,current+1) if offset<=0 else max(BASE,current-1)
            rows.append(case(seed,f'byte-{page}-{offset}',request_bytes(current,requested,physical),category='byte-page-boundary'))
    for epoch in (1,(1<<32)+1,MASK-1,MASK):
        for generation in (1,(1<<32)+1,MASK-1,MASK):
            for name,current,requested,limit in (
                ('query',BASE+PAGE+5,0,END),('same',BASE+PAGE+5,BASE+PAGE+6,END),
                ('equal',BASE+PAGE+5,BASE+PAGE+5,END),('grow',BASE,BASE+1,END),
                ('shrink',BASE+2*PAGE,BASE,END),('below',BASE+PAGE,BASE-1,END),
                ('above',BASE+PAGE,END+1,END),('u64',BASE+PAGE,MASK,END),
                ('byte-limit',BASE+PAGE,BASE+PAGE+34,BASE+PAGE+33),
            ):
                rows.append(case(seed,f'epochs-{epoch}-{generation}-{name}',
                    request_bytes(current,requested,physical,limit=limit,epoch=epoch,generation=generation),
                    category='independent-generation-and-full-width-bounds'))
    base_request=request_bytes(BASE+PAGE+3,BASE+3*PAGE+9,frames(seed,'mutation','low'))
    for bit in range(64*8):
        raw=bytearray(base_request);raw[bit//8]^=1<<(bit%8)
        rows.append(case(seed,f'state-bit-{bit}',bytes(raw),category='complete-state-bit-refusal'))
    for bit in range(128*8):
        raw=bytearray(base_request);raw[64+bit//8]^=1<<(bit%8)
        rows.append(case(seed,f'plan-bit-{bit}',bytes(raw),category='complete-plan-bit-refusal'))
    for region,base_offset in (('old',192),('new',736)):
        for field in range(4):
            original=word(base_request,base_offset+8*field)
            for value in sorted({0,1,63,64,128,1<<32,1<<63,MASK,original^(1<<63)}-{original}):
                rows.append(case(seed,f'{region}-header-{field}-{value}',
                    replace_word(base_request,base_offset+8*field,value),category='book-header-refusal'))
        for slot in range(64):
            at=base_offset+32+slot*8;original=word(base_request,at)
            replacement=0 if original else PHYS_LOW+70*PAGE
            rows.append(case(seed,f'{region}-slot-hole-{slot}',replace_word(base_request,at,replacement),category='all-book-slot-shapes'))
        for slot in (0,1):
            for value in (PHYS_LOW-PAGE,PHYS_LOW-1,PHYS_LOW+1,PHYS_HIGH,PHYS_HIGH+PAGE,1<<63,MASK):
                rows.append(case(seed,f'{region}-physical-{slot}-{value}',replace_word(base_request,base_offset+32+slot*8,value),category='physical-scalar-boundaries'))
    full=request_bytes(END,END,frames(seed,'full','low'))
    for region,base_offset in (('old',192),('new',736)):
        for slot in range(1,64):
            duplicate=replace_word(full,base_offset+32+slot*8,PHYS_LOW)
            rows.append(case(seed,f'{region}-duplicate-{slot}',duplicate,category='every-live-slot-uniqueness'))
    for slot in range(64):
        remapped=replace_word(full,736+32+slot*8,PHYS_LOW+(100+slot)*PAGE)
        rows.append(case(seed,f'retained-remap-{slot}',remapped,category='every-unchanged-slot-retained'))
    for old_pages,new_pages in ((0,1),(1,0),(63,64),(64,63)):
        valid=request_bytes(BASE+old_pages*PAGE,BASE+new_pages*PAGE,physical,generation=7)
        for at,value in ((208,0),(208,MASK),(752,0),(752,7),(752,9),(752,(1<<32)+8)):
            rows.append(case(seed,f'generation-{old_pages}-{new_pages}-{at}-{value}',replace_word(valid,at,value),category='changed-book-generation'))
    shapes=[]
    for index,size in enumerate(SIZES):
        for length in (0,1,size-1,size+1,size+8):
            chosen=list(SIZES);chosen[index]=length;shapes.append(tuple(chosen))
    shapes.extend(((0,0,0),(1279,31,4095),(1281,33,4097)))
    assert len(shapes)==len(set(shapes))==18
    for index,lengths in enumerate(shapes):
        rows.append(case(seed,f'shape-{index}',base_request,lengths=lengths,category='fully-allocated-shape-refusal'))
    for index,request in enumerate((replace_word(base_request,64+120,0),replace_word(base_request,752,0))):
        outputs=[dirty(seed,f'retry-{index}-reply',32),dirty(seed,f'retry-{index}-shadow',4096)]
        groups=(None,f'retry-{index}/reply',f'retry-{index}/shadow')
        rows.append(case(seed,f'retry-{index}-bad',request,category='same-allocation-retry',outputs=outputs,groups=groups))
        rows.append(case(seed,f'retry-{index}-good',base_request,category='same-allocation-retry',outputs=outputs,groups=groups))
    current=BASE;epoch=1;generation=1
    outputs=[dirty(seed,'sequence-reply',32),dirty(seed,'sequence-shadow',4096)]
    groups=(None,'sequence/reply','sequence/shadow')
    for index,requested in enumerate((0,BASE+1,BASE+PAGE+1,END,END-1,BASE+2*PAGE+17,BASE,BASE-1,MASK,0)):
        request=request_bytes(current,requested,physical,epoch=epoch,generation=generation)
        row=case(seed,f'sequence-{index}',request,category='same-allocation-staging-sequence',outputs=outputs,groups=groups)
        rows.append(row);result,wanted,reason,detail=prediction(row['before'],row['lengths']);assert result==0
        outputs=wanted[1:]
        if detail['pages']:generation+=1
        if detail['target']!=current:epoch+=1
        current=detail['target']
    return rows


CONTROL_SPECS=(
    dict(name='last-plan-word-unchecked',old='  match_words:u64 = const() {"value":16}\n',
        new='  match_words:u64 = const() {"value":15}\n',witness='last-plan-word'),
    dict(name='changed-generation-not-advanced',old='  route_v55:u64 = select(route_v47,route_v54,route_v49)\n',
        new='  route_v55:u64 = select(route_v47,route_v49,route_v49)\n',witness='stale-generation'),
    dict(name='retained-slot-comparison-omitted',old='  route_v197:bool = compare.eq(route_v171,route_v175)\n',
        new='  route_v197:bool = compare.eq(route_v171,route_v171)\n',witness='retained-slot'),
    dict(name='nx-flag-omitted',old='  route_v223:u64 = const() {"value":9223372036854775815}\n',
        new='  route_v223:u64 = const() {"value":7}\n',witness='growth-one'),
    dict(name='last-heap-entry-omitted',old='  route_v208:u64 = const() {"value":72}\n',
        new='  route_v208:u64 = const() {"value":71}\n',witness='growth-full'),
    dict(name='retained-frame-number-admitted',old='  route_v137:u64 = const() {"value":12587008}\n',
        new='  route_v137:u64 = const() {"value":12582912}\n',witness='low-physical'),
    dict(name='nonheap-output-not-zero',old='  route_v211:u64 = const() {"value":0}\n',
        new='  route_v211:u64 = const() {"value":1}\n',witness='empty'),
    dict(name='duplicate-frame-number-admitted',old='  route_v158:bool = compare.ne(hs_book__previous__value,route_v157)\n',
        new='  route_v158:bool = compare.eq(hs_book__previous__value,hs_book__previous__value)\n',witness='duplicate'),
)


def control_request(seed,kind):
    physical=frames(seed,'control','low')
    if kind=='empty':return request_bytes(BASE,0,physical,generation=7)
    if kind=='growth-full':return request_bytes(BASE,END,physical,generation=7)
    if kind=='retained-slot':
        raw=request_bytes(BASE+2*PAGE,BASE+3*PAGE,physical,generation=7)
        return replace_word(raw,768,PHYS_LOW+100*PAGE)
    if kind=='duplicate':
        raw=request_bytes(BASE,BASE+2*PAGE,physical,generation=7)
        return replace_word(raw,768+8,PHYS_LOW)
    raw=request_bytes(BASE,BASE+1,physical,generation=7)
    if kind=='growth-one':return raw
    if kind=='last-plan-word':return replace_word(raw,64+120,END^8)
    if kind=='stale-generation':return replace_word(raw,752,7)
    if kind=='low-physical':return replace_word(raw,768,PHYS_LOW-PAGE)
    raise AssertionError(kind)


def all_cases(seed):
    rows=campaign(seed)
    for spec in CONTROL_SPECS:
        request=control_request(seed,spec['witness'])
        for kind in ('original-control-witness','compiled-control'):
            rows.append(case(seed,kind+'/'+spec['name'],request,category='bounded-ordinary-source-control',
                kind=kind,control=spec['name']))
    assert len(rows)==len({row['id'] for row in rows})
    return rows


class Root:
    def __init__(self,raw):
        data=self.guarded(raw);self.owner=C.create_string_buffer(data,len(data))
        self.pointer=C.addressof(self.owner)+GUARD;self.size=len(raw)
    @staticmethod
    def guarded(raw):return b'\x5d'*GUARD+bytes(raw)+b'\xc2'*GUARD
    def read(self):
        raw=self.owner.raw
        assert len(raw)==self.size+2*GUARD and raw[:GUARD]==b'\x5d'*GUARD and raw[-GUARD:]==b'\xc2'*GUARD
        return raw[GUARD:-GUARD]


def metadata(row):
    return {key:[raw.hex() for raw in value] if key=='before' else value for key,value in row.items()}


def load_entry(path):
    path=Path(path);library=C.CDLL(str(path));function=getattr(library,native.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64]
    function.restype=C.c_uint64
    parsed=elf(path.read_bytes());section=parsed['sections']['.text'];before=identity(path)
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    def reread():
        assert identity(path)==before
        assert C.string_at(base+section['address'],section['size'])==section['data']
    reread()
    return library,function,reread


def control_source(original,spec):
    old,new=spec['old'].encode(),spec['new'].encode()
    assert original.count(old)==1,(spec['name'],'source anchor must be unique')
    changed=original.replace(old,new)
    assert changed!=original and changed.count(new)>=1
    assert all(token not in changed for token in (b'x86.',b'buffer.address',b'borrow.address',b'\nimport '))
    return changed


def build_controls(output,built):
    controls={};original=native.SOURCE.read_bytes()
    for spec in CONTROL_SPECS:
        directory=output/'controls'/spec['name'];directory.mkdir(parents=True)
        source=control_source(original,spec)
        caller=native.compile_source(directory/'objects',Path(built['compilers']['disjoint']['path']),source,name='control')
        assert caller['source_sha256']==sha(source) and caller['empty_PATH_identical_compiles']==2
        native.inspect_caller(caller)
        admission=directory/'admission';admission.mkdir()
        graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),admission,
            [Path(caller['path'])],exported=native.EXPORT,expected_object_sha256=[caller['object_sha256']])
        gate=graph['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['code'])==(1,1,0,0)
        stack=native.measure_stack(graph['linked']['path']);assert stack['required_stack_bytes']<=65536
        controls[spec['name']]=dict(spec=spec,caller=caller,graph=graph,
            shared_library=identity(graph['linked']['path']),stack=stack,
            native_text_binding=native.text_binding(caller,graph['linked']['path']),
            ordinary_numeric_control_only=True,runtime_qualified=False,
            artifacts={str(p.relative_to(directory)):identity(p) for p in sorted(directory.rglob('*')) if p.is_file()})
    return controls


def verify_controls(controls):
    assert set(controls)=={spec['name'] for spec in CONTROL_SPECS}
    original=native.SOURCE.read_bytes()
    for spec in CONTROL_SPECS:
        row=controls[spec['name']];assert row['spec']==spec
        wanted=control_source(original,spec)
        caller=row['caller'];native.inspect_caller(caller)
        assert Path(caller['path']).with_suffix('.hepta').read_bytes()==wanted
        assert caller['source_sha256']==sha(wanted)
        for artifact in row['artifacts'].values():assert identity(artifact['path'])==artifact
        assert row['shared_library']==identity(row['graph']['linked']['path'])
        assert row['native_text_binding']==native.text_binding(caller,row['shared_library']['path'])
        assert row['stack']==native.measure_stack(row['shared_library']['path'])


def replay(output):
    output=Path(output);seed=(output/'seed.bin').read_bytes();assert len(seed)==32
    rows=all_cases(seed)
    inventory=json.loads((output/'case-inventory.json').read_bytes())
    assert inventory==json.loads(json.dumps([metadata(row) for row in rows]))
    journal=[json.loads(line) for line in (output/'attempts.jsonl').read_text().splitlines()]
    with gzip.open(output/'calls.jsonl.gz','rt',encoding='utf-8') as stream:
        trace=[json.loads(line) for line in stream]
    assert len(rows)==len(trace) and len(journal)==2*len(rows)
    kinds=Counter();categories=Counter();statuses=Counter();reasons=Counter();decisions=Counter()
    groups={};payload_bytes=guard_bytes=0;first_slots=set();span_pages=set();controls=[]
    for index,(row,entry) in enumerate(zip(rows,trace,strict=True)):
        assert entry['metadata']==inventory[index] and entry['normal_return'] is True
        assert journal[2*index]==dict(stage='before_call',index=index,id=row['id'],kind=row['kind'])
        assert journal[2*index+1]==dict(stage='returned',index=index,id=row['id'],kind=row['kind'],result=entry['result'])
        before=list(map(bytes.fromhex,entry['before_guarded_hex']))
        after=list(map(bytes.fromhex,entry['after_guarded_hex']))
        assert before==list(map(Root.guarded,row['before']))
        observed=[]
        for old,new in zip(before,after,strict=True):
            assert len(new)==len(old) and new[:GUARD]==b'\x5d'*GUARD and new[-GUARD:]==b'\xc2'*GUARD
            observed.append(new[GUARD:-GUARD])
        assert observed[0]==row['before'][0]
        expected,wanted,reason,detail=prediction(row['before'],row['lengths'])
        equal=entry['result']==expected and observed==wanted
        assert entry['equal_to_model']==equal
        if row['kind']=='compiled-control':
            assert not equal,row['id'];controls.append(row['control'])
        else:
            assert equal,row['id']
            statuses['success' if expected==0 else 'shape_refused' if expected==MASK-21 else 'integrity_refused']+=1
            reasons[reason]+=1
            if expected:assert observed==row['before']
            if detail is not None:
                decisions[('query','same_page','grow','shrink','refused')[detail['decision']]]+=1
                table=struct.unpack('<512Q',observed[2][:4096])
                assert all(value==0 for value in table[:8]+table[72:])
                assert sum(value!=0 for value in table)==detail['new_pages']
                if detail['pages']:
                    first_slots.add(detail['first']);span_pages.add(detail['pages'])
        for group,old,new in zip(row['groups'],before,after,strict=True):
            if group is not None:
                if group in groups:assert groups[group]==old
                groups[group]=new
        kinds[row['kind']]+=1;categories[row['category']]+=1
        payload_bytes+=sum(map(len,observed));guard_bytes+=6*GUARD
    assert set(decisions)=={'query','same_page','grow','shrink','refused'}
    assert first_slots==set(range(64)) and span_pages==set(range(1,65))
    assert sorted(controls)==sorted(spec['name'] for spec in CONTROL_SPECS)
    assert kinds['compiled-control']==kinds['original-control-witness']==len(CONTROL_SPECS)
    return dict(normal_return_calls=len(rows),kinds=dict(sorted(kinds.items())),categories=dict(sorted(categories.items())),
        original_statuses=dict(sorted(statuses.items())),modeled_original_reasons=dict(sorted(reasons.items())),
        admitted_plan_decisions=dict(sorted(decisions.items())),first_changed_slots=sorted(first_slots),
        changed_page_counts=sorted(span_pages),detected_compiled_controls=controls,same_allocation_groups=len(groups),
        complete_payload_bytes_compared=payload_bytes,complete_guard_bytes_compared=guard_bytes,
        complete_original_refusal_preservation=True,complete_request_preservation=True,
        exact_seeded_inventory_replayed=True,complete_attempt_return_journal_replayed=True,
        native_calls_added=0,physical_backend_calls_added=0,guest_executions_added=0)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-brk-shadow-host.v1',status='FAIL',output=str(output),
        runtime_qualified=False,physical_ownership_qualified=False,physical_commit_qualified=False,
        syscall_12_qualified=False,hardware_page_table_written=False,full_runtime_stack_qualified=False,
        linux_brk_calls=0,physical_backend_calls=0,privileged_host_executions=0,guest_executions=0,
        deliberate_memory_faults=0,invalid_memory_probes=0,protected_memory_probes=0,machine_code_mutations=0,
        full_linux_acceptance='HOLD',attempted_calls=0,normal_return_calls=0,compiled_controls={})
    try:
        assert C.sizeof(C.c_void_p)==C.sizeof(C.c_uint64)==8
        built=native.verify(json.loads(args.native_report.read_bytes()))
        report['native_report']=identity(args.native_report.resolve())
        source_inputs={str(path.relative_to(ROOT)):identity(path) for path in native.source_paths()}
        for name,row in source_inputs.items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];target.write_bytes(raw)
        report['source_inputs']=source_inputs;report['python']=identity(Path(sys.executable).resolve())
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed);rows=all_cases(seed)
        native.write_json(output/'case-inventory.json',[metadata(row) for row in rows])
        report['compiled_controls']=build_controls(output,built)
        libraries={};functions={};rereads={}
        libraries['original'],functions['original'],rereads['original']=load_entry(built['shared_library']['path'])
        for name,row in report['compiled_controls'].items():
            libraries[name],functions[name],rereads[name]=load_entry(row['shared_library']['path'])
        groups={}
        with gzip.open(output/'calls.jsonl.gz','wt',encoding='utf-8',compresslevel=6) as trace,\
                (output/'attempts.jsonl').open('w') as journal:
            for index,row in enumerate(rows):
                roots=[]
                for group,raw in zip(row['groups'],row['before'],strict=True):
                    root=groups.get(group) if group is not None else None
                    if root is None:
                        root=Root(raw)
                        if group is not None:groups[group]=root
                    assert root.read()==raw;roots.append(root)
                intervals=sorted((root.pointer-GUARD,root.pointer+root.size+GUARD) for root in roots)
                assert all(left[1]<=right[0] for left,right in zip(intervals,intervals[1:]))
                old=[root.owner.raw for root in roots]
                journal.write(json.dumps(dict(stage='before_call',index=index,id=row['id'],kind=row['kind']))+'\n');journal.flush()
                report['attempted_calls']+=1
                function=functions[row['control'] if row['kind']=='compiled-control' else 'original']
                result=int(function(roots[0].pointer,row['lengths'][0],roots[1].pointer,row['lengths'][1],roots[2].pointer,row['lengths'][2]))
                report['normal_return_calls']+=1
                journal.write(json.dumps(dict(stage='returned',index=index,id=row['id'],kind=row['kind'],result=result))+'\n');journal.flush()
                expected,wanted,reason,detail=prediction(row['before'],row['lengths'])
                observed=[root.read() for root in roots];after=[root.owner.raw for root in roots]
                assert observed[0]==row['before'][0],row['id']
                equal=result==expected and observed==wanted
                trace.write(json.dumps(dict(metadata=metadata(row),normal_return=True,result=result,equal_to_model=equal,
                    before_guarded_hex=[raw.hex() for raw in old],after_guarded_hex=[raw.hex() for raw in after]),sort_keys=True)+'\n')
                assert equal==(row['kind']!='compiled-control'),(row['id'],result,expected,reason)
        for reread in rereads.values():reread()
        native.verify(built);verify_controls(report['compiled_controls'])
        for name,row in source_inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        report['replay']=replay(output)
        assert report['attempted_calls']==report['normal_return_calls']==report['replay']['normal_return_calls']
        report['native_text_binding']=native.text_binding(built['caller'],built['shared_library']['path'])
        report['source_input_count']=len(source_inputs)
        report['artifacts']={name:identity(output/name) for name in ('seed.bin','case-inventory.json','attempts.jsonl','calls.jsonl.gz')}
        report['status']='PASS'
    except BaseException as error:
        report['error']=repr(error);raise
    finally:native.write_json(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],normal_return_calls=report['normal_return_calls'],
        kinds=report['replay']['kinds'],source_inputs=report['source_input_count'],
        compiled_controls=len(report['compiled_controls']),runtime_qualified=False)))


if __name__=='__main__':main()
