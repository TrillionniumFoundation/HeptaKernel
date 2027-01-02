#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent saved-byte replay for the owner-v2 CPL3 directory seam.

The unchanged directory reference functions run in private namespaces with the
existing independent owner-v2 planner model. No legacy ownership bytes are
manufactured, no HIA subject is loaded, and no guest or compiler runs here.
Whole-call committed prefixes retain the original helper semantics. A direct
terminal refusal is compared with its own complete pre-call snapshot.
"""
from __future__ import annotations
import hashlib
import struct
import sys
import types
from pathlib import Path

if not __debug__ or sys.flags.optimize:
    raise SystemExit('CPL3 directory replay requires assertions')

import directory_workspace327_fd_guest_v1_observer as fd_phase
import directory_workspace327_lease_guest_v1_observer as lease_phase
import default_task_domain_usercopy_plan_v1_reference as domain
import ext2_dir_whole_call_reference as original_whole
import ext2_dir_owned_copyout_reference as original_copy
import ext2_dir_fd_owner_reference as directory

MASK = (1 << 64) - 1
PAGE = 4096
CONTEXT_BYTES, CONTEXT_STRIDE = 122880, 126976
CONTEXTS_BYTES, IMAGES_BYTES = 253952, 57344
WORKSPACE_BYTES, LOGICAL_BYTES = 1339392, 1336192
FRAME_BYTES, RAW_BYTES, HEADER_BYTES = 49152, 160, 320
SYSTEM_REQUEST, SYSTEM_PLAN, SYSTEM_STAGE = 79448, 79512, 66016
MAGIC = int.from_bytes(b'D3CPL301', 'little')
BLOCKS = (('lease_before',256), ('lease_after',256),
          ('contexts',CONTEXTS_BYTES), ('images',IMAGES_BYTES),
          ('workspace',WORKSPACE_BYTES), ('frames',FRAME_BYTES),
          ('raw_before',RAW_BYTES), ('raw_after',RAW_BYTES),
          ('direct_plan',192), ('direct_request',64))
RECORD = HEADER_BYTES + sum(n for _, n in BLOCKS)
COUNTERS = ('capture_entries','callback_returns','lease_calls','fd_calls',
            'whole_calls','terminal_calls','plan_calls','vm_calls')
COUNTER_WORDS = (15,16,24,25,26,27,28,29)
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def word(raw, offset=0):
    assert type(offset) is int and 0 <= offset <= len(raw)-8
    return struct.unpack_from('<Q', raw, offset)[0]


def put(raw, offset, *values):
    assert 0 <= offset <= len(raw)-8*len(values)
    assert all(type(v) is int and 0 <= v <= MASK for v in values)
    struct.pack_into('<'+'Q'*len(values), raw, offset, *values)


def raw_bytes(value, length=None):
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, (bytearray, memoryview)):
        raw = bytes(value)
    elif isinstance(value, Path):
        raw = value.read_bytes()
    elif isinstance(value, str):
        if length is not None and len(value) == 2*length:
            try:
                raw = bytes.fromhex(value)
            except ValueError:
                raw = Path(value).read_bytes()
        else:
            raw = Path(value).read_bytes()
    else:
        raise TypeError('Expected complete bytes, a hex record, or an artifact path')
    if length is not None:
        assert len(raw) == length, ('complete extent', len(raw), length)
    return raw


def parse(trace):
    data = raw_bytes(trace)
    assert data and len(data) % RECORD == 0, ('whole trace records', len(data), RECORD)
    result = []
    for index in range(len(data)//RECORD):
        at = index*RECORD
        h = struct.unpack_from('<40Q', data, at)
        assert h[:3] == (MAGIC,1,index), ('event identity',index)
        assert h[3] in range(11) and h[4] in (0,1), ('event kind/task',index)
        assert h[17:22] == (RAW_BYTES,CONTEXTS_BYTES,IMAGES_BYTES,WORKSPACE_BYTES,FRAME_BYTES)
        assert h[30:32] == (192,64)
        assert h[38:] == (0,0), ('reserved observation words',index)
        if h[3] not in (9,10):
            assert h[32:38] == (0,)*6, ('unexpected terminal arguments',index)
        cursor = at+HEADER_BYTES
        row = dict(index=index,header=h,kind=h[3],task=h[4],entry=h[5],
                   result=h[6],expected_token=h[7],operation=h[8],cr3=h[9],
                   cr0=h[10],cr4=h[11],efer=h[12],rflags=h[13],raw_pointer=h[14],
                   arguments=h[32:38],
                   counters=dict(zip(COUNTERS,(h[i] for i in COUNTER_WORDS),strict=True)))
        for name,n in BLOCKS:
            row[name] = data[cursor:cursor+n]
            assert len(row[name]) == n
            cursor += n
        assert cursor == at+RECORD
        assert h[22] == word(row['lease_before'],64)
        assert h[23] == word(row['lease_after'],64)
        result.append(row)
    return data,result


def table_relation(before, after):
    """Only hardware-monotone A/D changes in existing present entries."""
    assert len(before) == len(after) == IMAGES_BYTES
    changed = 0
    for task in (0,1):
        at = task*28672
        for index in range(3072):
            old,new = word(before,at+8*index),word(after,at+8*index)
            leaf = (1024 <= index < 1536 and bool(old & 128)) or 1536 <= index < 2048 or index >= 2560
            allowed = (96 if leaf else 32) if old & 1 else 0
            assert old & (MASK^allowed) == new & (MASK^allowed), ('page-table bits',task,index)
            assert old | new == new, ('non-monotone page-table bits',task,index)
            changed += old != new
        assert before[at+24576:at+28672] == after[at+24576:at+28672], ('image receipt/tail',task)
    return changed


def _private_module(module, **replacements):
    """Keep every original function code object; change only explicit providers."""
    namespace = dict(vars(module))
    for name,value in vars(module).items():
        if isinstance(value,types.FunctionType) and value.__globals__ is vars(module):
            clone = types.FunctionType(value.__code__,namespace,name,value.__defaults__,value.__closure__)
            clone.__kwdefaults__ = value.__kwdefaults__
            clone.__annotations__ = value.__annotations__
            namespace[name] = clone
            assert clone.__code__ is value.__code__
    namespace.update(replacements)
    return types.SimpleNamespace(**namespace)


class _DomainPlanner:
    @staticmethod
    def model(request, owners, plan):
        code,after,detail = domain.predict('plan',(request,owners,plan))
        output = after[2]
        result = dict(status=code,output=output,detail=detail)
        if code == 0:
            n = word(output,48)
            result.update(prefix=word(output,40),
                segments=[struct.unpack_from('<8Q',output,64+64*i) for i in range(n)])
        return result

    @staticmethod
    def owner_model(owners):
        code,_ = domain.admission(owners[57344:57408],owners)
        if code:
            return None
        return dict(initial=[word(owners,41088+8*i) for i in range(6)],
                    anonymous=[word(owners,8224+8*i) for i in range(64)])


def apply_domain_plan(plan, stage, memory, *, copy_bytes=None):
    """Compute complete destination page values from admitted owner-v2 records."""
    assert len(plan)==192 and len(stage)==4096
    magic,version,direction,address,count,prefix,segments,generation = struct.unpack_from('<8Q',plan)
    assert magic==int.from_bytes(b'HKDCP001','little') and version==1 and direction==1
    assert 0 <= prefix <= count <= 4096 and 0 <= segments <= 2 and generation >= 1
    amount=prefix if copy_bytes is None else copy_bytes
    assert type(amount) is int and 0 <= amount <= prefix
    pages={page:bytearray(payload) for page,payload in memory.items()}
    assert all(type(page) is int and page%4096==0 and len(payload)==4096 for page,payload in pages.items())
    stores=[];written=0
    for index in range(segments):
        virtual,physical,offset,length,source,kind,slot,pte = struct.unpack_from('<8Q',plan,64+index*64)
        assert physical in pages and physical%4096==0 and virtual%4096==0
        assert source==written and 0<length<=4096-offset and 0<=offset<4096
        assert (pte&0x000ffffffffff000)==physical and pte&7==7
        n=min(length,max(0,amount-source))
        if n:
            pages[physical][offset:offset+n]=stage[source:source+n]
            stores.append(dict(virtual=virtual+offset,physical=physical+offset,
                               bytes=n,payload=stage[source:source+n]))
        written+=length
    assert written==prefix
    assert not any(plan[64+segments*64:192])
    return {page:bytes(payload) for page,payload in pages.items()},stores


def references():
    """Compose independent models without changing shared module globals."""
    base=_private_module(original_copy,usercopy=_DomainPlanner,apply_plan=apply_domain_plan)
    whole=_private_module(original_whole,base=base,usercopy=_DomainPlanner,
        physical_pages=base.physical_pages,read_virtual=base.read_virtual)
    assert whole.copy.__code__ is original_whole.copy.__code__
    assert whole.drive.__code__ is original_whole.drive.__code__
    assert base._transfer.__code__ is original_copy._transfer.__code__
    assert (base.REQUEST,base.PLAN,base.STAGE)==(SYSTEM_REQUEST,SYSTEM_PLAN,SYSTEM_STAGE)
    return whole


def context_at(contexts, task):
    assert task in (0,1) and len(contexts)==CONTEXTS_BYTES
    at=task*CONTEXT_STRIDE
    return contexts[at:at+CONTEXT_BYTES]


def replace_context(contexts, task, changed):
    assert len(changed)==CONTEXT_BYTES
    value=bytearray(contexts);at=task*CONTEXT_STRIDE
    value[at:at+CONTEXT_BYTES]=changed
    return bytes(value)


def frame_addresses(contexts):
    addresses=tuple(word(context_at(contexts,task),41088+8*role)
                    for task in (0,1) for role in range(6))
    assert len(set(addresses))==12
    assert all(p%4096==0 for p in addresses)
    assert all(0xc01000<=p<0x2000000 for p in addresses[:6])
    assert all(0x2000000<=p<0x4000000 for p in addresses[6:])
    return addresses


def frame_map(contexts, frames):
    assert len(frames)==FRAME_BYTES
    return {page:frames[index*4096:(index+1)*4096]
            for index,page in enumerate(frame_addresses(contexts))}


def frame_blob(contexts, pages):
    assert set(pages)==set(frame_addresses(contexts))
    return b''.join(raw_bytes(pages[p],4096) for p in frame_addresses(contexts))


def initialized_frames():
    return b''.join(struct.pack('<512Q',*(0x5245414c00000000+(task<<20)+(role<<12)+q for q in range(512)))
                    for task in (0,1) for role in range(6))


def expected_vm(config, snapshot, context):
    code,after,detail=domain.paging.predict('check',(config,context[:65600],snapshot))
    assert code==0 and after==(config,context[:65600],snapshot), ('original paging admission',detail)
    return domain.initial_vm(config,context)


def expected_bind(config, context):
    code,after,detail=domain.predict('bind',(config,context))
    assert code==0 and after[0]==config, ('original config binding',detail)
    return after[1]


def mode(row):
    assert row['cr0']&0x80010001==0x80010001
    assert row['cr4']&0x21020==0x20
    assert row['efer']&0xd00==0xd00
    assert row['rflags']&0x600==0


def schedule():
    """The fixed guest experiment, not a schedule inferred from observation."""
    rows=[]
    def add(kind,task,entry,result,token,operation,root):
        rows.append((kind,task,entry,result&MASK,token,operation,root))
    add(0,1,0,0,16,0,1)
    for task in (0,1):
        add(2,task,task,0,16,0,1)
        add(3,task,task,0,16,0,1)
    add(1,1,0,0,16,1,1);add(0,1,1,0,19,0,1)
    for entry in (0,1):
        add(1,1,0,0,19,2,1);add(4,1,entry,0,19,0,1)
    for control in range(8):
        length=192+(1<<32) if control==4 else 192
        root=0 if control==1 else 1
        add(8,1,control,0,19,0,1)
        add(9,1,control,0,19,length,root)
        add(10,1,control,-22 if control in (0,4,5) else -5,19,length,root)
    add(0,1,3,0,19,0,1)
    for _ in range(2):
        add(1,1,0,0,19,2,1);add(5,1,217,0,19,0,1)
    add(6,1,1,0,19,0,1)
    add(1,1,0,-11,19,2,0);add(1,1,0,0,19,3,1);add(1,1,0,0,20,1,0)
    add(0,0,2,0,21,0,0)
    add(1,0,0,0,21,2,0);add(5,0,217,0,21,0,0)
    add(1,0,0,0,21,2,0);add(4,0,2,0,21,0,0);add(5,0,8,0,21,0,0)
    add(1,0,0,0,21,2,0);add(5,0,217,0,21,0,0)
    add(6,0,0,0,21,0,0);add(1,0,0,0,21,3,0);add(7,0,0,0,24,0,1)
    assert len(rows)==55
    return tuple(rows)


CAPTURES={36:(1,0),38:(1,1),40:(1,None),
          45:(0,0),47:(0,1),50:(0,2),52:(0,None)}
CONTROL_NAMES=('legacy-plan-magic','other-actual-cr3','stale-plan-generation',
               'second-leaf-readonly','high-plan-extent','high-direction',
               'legacy-context-header','legacy-initial-frame-offset')


def users(binding):
    result={}
    for task,requests in ((0,((217,0x40004000,4096),(8,0,0),(217,0x40004000,4096))),
                          (1,((217,0x40004ff0,4096),(217,0x40004ff0,4096)))):
        source=binding['user'][str(task)]
        code=raw_bytes(source.get('code',source.get('code_path')))
        assert 0<len(code)<=4096 and sha(code)==source['code_sha256']
        actual_frames=tuple(raw_bytes(x,160) for x in source['frames'])
        sites=tuple(source['return_sites'])
        assert len(actual_frames)==len(sites)==len(requests)
        assert len(set(sites))==len(sites)
        expected=[]
        for index,((number,address,count),site) in enumerate(zip(requests,sites,strict=True)):
            assert type(site) is int and 0x40000002<=site<=0x40000000+len(code)
            assert code[site-0x40000002:site-0x40000000]==b'\x0f\x05'
            frame=original_copy.raw_frame(number=number,descriptor=0,address=address,count=count,
                                         changes={'rip':site,'rcx':site})
            assert actual_frames[index]==frame, ('bound user input',task,index)
            expected.append(frame)
        finish=raw_bytes(source['finish'],160);site=word(finish,120)
        assert 0x40000002<=site<=0x40000000+len(code)-2
        assert code[site-0x40000002:site-0x40000000+2]==b'\x0f\x05\x0f\x0b'
        wanted=original_copy.raw_frame(number=0x800000000000ff00,descriptor=len(requests),
            address=0,count=0,changes={'rip':site,'rcx':site})
        assert finish==wanted
        result[task]=dict(code=code,frames=tuple(expected),finish=finish)
    return result


def initial_iret():
    result=bytearray(160);put(result,120,0x40000000,0x43,0x202,0x40002ff0,0x3b)
    return bytes(result)

class Replay:
    def __init__(self, initial_memory, symbols, image, canonical, binding):
        self.memory=raw_bytes(initial_memory,0x768000)
        self.symbols=dict(symbols)
        assert all(type(v) is int and 0<=v<=MASK for v in self.symbols.values())
        expected_image,self.payload,expected_canonical=fd_phase.inputs()
        self.image=raw_bytes(image);self.canonical=raw_bytes(canonical)
        assert self.image==expected_image and self.canonical==expected_canonical
        self.binding=binding;self.user=users(binding);self.whole=references()
        self.contexts=self.get('contexts',CONTEXTS_BYTES)
        self.images=self.get('images',IMAGES_BYTES)
        self.workspace=self.memory[0x620000:0x767000]
        assert self.workspace==fd_phase.initial_payload()
        self.frames=initialized_frames()
        self.addresses=frame_addresses(self.contexts)
        self.configs=self.get('configs',128)
        self.references=tuple(self.get('candidate_tables',49152)[t*24576:(t+1)*24576] for t in (0,1))
        self.claim=self.get('claim',24640);self.lease_config=self.get('lease_config',128)
        self.lease=self.get('lease_state',256);assert word(self.lease,64)==16
        self.raw_before=self.raw_after=bytes(160)
        self.direct_plan=bytes(192);self.direct_request=bytes(64)
        for name,size in (('directory_raw_before',160),('directory_raw_after',160),
                          ('directory_plan',192),('directory_request',64)):
            assert self.get(name,size)==bytes(size)
        for t in (0,1):
            config=self.configs[t*64:(t+1)*64]
            assert word(config,48)==self.symbols['contexts']+t*CONTEXT_STRIDE
            assert word(config,24)==self.root(t) and word(config,56)==t
            at=t*CONTEXT_STRIDE
            assert self.contexts[at+CONTEXT_BYTES:at+CONTEXT_STRIDE]==bytes(PAGE)
        self.counters={name:0 for name in COUNTERS}
        self.capture_pointer=0;self.capture=None;self.pending_return=None
        self.restore=None;self.control_pre=None;self.approved=None
        self.transactions=[];self.controls=[];self.rows=[];self.hardware_ad_changes=0
        self.vm_calls=[];self.modeled_provider_steps=0
        assert word(self.memory,self.symbols['directory_start_calls'])==0

    def get(self,name,size):
        at=self.symbols[name]
        assert 0<=at<at+size<=len(self.memory)
        value=self.memory[at:at+size];assert len(value)==size
        return value

    def root(self,task):
        return self.symbols['images']+task*28672

    def pages(self):
        return {p:self.frames[i*4096:(i+1)*4096] for i,p in enumerate(self.addresses)}

    def set_pages(self,pages):
        assert set(pages)==set(self.addresses)
        self.frames=b''.join(raw_bytes(pages[p],4096) for p in self.addresses)

    def set_context(self,task,context):
        self.contexts=replace_context(self.contexts,task,context)

    def set_raw(self,task,value):
        value=raw_bytes(value,160);at=task*CONTEXT_STRIDE+CONTEXT_BYTES
        current=bytearray(self.contexts);current[at:at+160]=value;self.contexts=bytes(current)

    def restore_control(self):
        if self.restore is None:return
        old_header,old_frame,old_pte=self.restore
        context=bytearray(context_at(self.contexts,1))
        put(context,0,old_header);put(context,41088+16,old_frame)
        self.set_context(1,bytes(context))
        images=bytearray(self.images);put(images,28672+20480+5*8,old_pte)
        self.images=bytes(images);self.restore=None

    def capture_entry(self,index):
        if index not in CAPTURES:return
        task,number=CAPTURES[index];pages=self.pages()
        if self.pending_return is not None:
            prior_task,prior_index,returned=self.pending_return
            stack=self.addresses[6*prior_task+1];value=bytearray(pages[stack])
            value[160*prior_index:160*(prior_index+1)]=returned
            put(value,0xfe8,0x202);pages[stack]=bytes(value)
            self.pending_return=None
        stack=self.addresses[task*6+1];value=bytearray(pages[stack])
        put(value,0xfe8,0x202);pages[stack]=bytes(value);self.set_pages(pages)
        self.capture=(task,number)
        self.raw_before=self.user[task]['finish'] if number is None else self.user[task]['frames'][number]
        self.raw_after=self.raw_before
        self.capture_pointer=self.symbols['directory_stack_top']-160
        self.counters['capture_entries']+=1

    def seed(self):
        self.workspace=fd_phase.seeded(self.canonical,self.workspace)
        pages=self.pages();contexts=bytearray(self.contexts)
        for task in (0,1):
            code,stack=self.addresses[task*6:task*6+2]
            payload=self.user[task]['code']
            pages[code]=payload+pages[code][len(payload):];pages[stack]=bytes(4096)
            start=task*CONTEXT_STRIDE
            contexts[start+123040:start+126976]=b'\x6b'*3936
        self.contexts=bytes(contexts);self.set_pages(pages)

    def lease_call(self,row):
        code,after,detail=lease_phase.lease.predict(self.lease_config,self.lease,
            tuple(self.images[t*28672:t*28672+24576] for t in (0,1)),self.references,self.claim,
            config_address=self.symbols['lease_config'],state_address=self.symbols['lease_state'],
            expected=row['expected_token'],operation=row['operation'],
            cr3=row['cr3'],cr3_after=row['cr3'],cr0=row['cr0'],cr4=row['cr4'],
            efer=row['efer'],rflags=row['rflags'])
        assert code==row['result'], ('lease result',row['index'],detail)
        self.lease=after;self.counters['lease_calls']+=1
        self.approved=(row['expected_token'],row['cr3']) if code==0 and row['operation']==2 else None

    def vm_call(self,row):
        task=row['task'];context=context_at(self.contexts,task)
        config=self.configs[64*task:64*(task+1)]
        if row['kind']==2:
            at=self.symbols['mapping_input']+(196992 if task else 106624)
            changed=expected_vm(config,self.memory[at:at+24704],context)
        else:changed=expected_bind(config,context)
        self.set_context(task,changed);self.counters['vm_calls']+=1
        self.vm_calls.append(dict(kind=row['kind'],task=task,
            config_sha256=sha(config),before_sha256=sha(context),after_sha256=sha(changed)))

    def fd_call(self,row):
        assert self.approved==(row['expected_token'],row['cr3'])
        task,entry=row['task'],row['entry']
        nr,descriptor,argument,count=((0,0,0,0),(0,2,524288,0),(8,0,0,0))[entry]
        owner=directory.request(self.workspace[:LOGICAL_BYTES],nr,descriptor,argument,count)
        system=context_at(self.contexts,task)
        code,owner,stage=directory.oracle(directory.EXPORTS[entry],self.image,owner,
            system[SYSTEM_STAGE:SYSTEM_STAGE+4096],linear_return=len(self.payload),linear_payload=self.payload)
        assert code==row['result']==0
        changed=bytearray(system);changed[SYSTEM_STAGE:SYSTEM_STAGE+4096]=stage
        self.set_context(task,bytes(changed));self.workspace=owner+self.workspace[LOGICAL_BYTES:]
        self.counters['fd_calls']+=1;self.approved=None

    def plan_call(self,row):
        self.restore_control()
        system=bytearray(context_at(self.contexts,1))
        system[SYSTEM_STAGE:SYSTEM_STAGE+4096]=b'\x3c'*4096
        self.set_context(1,bytes(system));request=domain.request(0x40004ff0,32,1)
        code,after,detail=domain.predict('plan',(request,bytes(system[:65600]),self.direct_plan))
        assert code==row['result']==0, detail
        assert after[:2]==(request,bytes(system[:65600]))
        self.direct_request=request;self.direct_plan=after[2]
        assert word(self.direct_plan,40)==32 and word(self.direct_plan,48)==2
        self.counters['plan_calls']+=1

    def terminal_pre(self,row):
        case=row['entry'];context=bytearray(context_at(self.contexts,1))
        self.restore=(word(context,0),word(context,41104),word(self.images,28672+20480+40))
        plan=bytearray(self.direct_plan)
        if case==0:put(plan,0,int.from_bytes(b'HKUCP001','little'))
        elif case==2:put(plan,56,word(plan,56)+1)
        elif case==3:
            images=bytearray(self.images)
            put(images,28672+20480+40,word(images,28672+20480+40)&(MASK^2))
            self.images=bytes(images)
        elif case==5:put(plan,16,1+(1<<32))
        elif case==6:put(context,0,int.from_bytes(b'HKVMC001','little'))
        elif case==7:put(context,41104,word(context,53456))
        self.direct_plan=bytes(plan);self.set_context(1,bytes(context))
        wanted=(self.symbols['directory_plan'],192+(1<<32) if case==4 else 192,
            self.symbols['contexts']+CONTEXT_STRIDE,65600,
            self.symbols['contexts']+CONTEXT_STRIDE+SYSTEM_STAGE,4096)
        assert row['arguments']==wanted and row['cr3']==self.root(0 if case==1 else 1)
        self.control_pre={k:row[k] for k,_ in BLOCKS}
        self.control_pre['arguments']=wanted

    def terminal_after(self,row):
        case=row['entry'];assert self.control_pre is not None
        before=self.control_pre;assert row['arguments']==before['arguments']
        wanted=(-22 if case in (0,4,5) else -5)&MASK
        assert row['result']==wanted
        for name,_ in BLOCKS:
            if name=='images':table_relation(before[name],row[name])
            else:assert row[name]==before[name], ('terminal refusal changed bytes',case,name)
        self.counters['terminal_calls']+=1
        self.controls.append(dict(case=case,name=CONTROL_NAMES[case],status=wanted,
            actual_cr3=row['cr3'],arguments=list(row['arguments']),
            complete_before_after_bytes=sum(n for _,n in BLOCKS),
            full_contexts_sha256=sha(row['contexts']),full_frames_sha256=sha(row['frames']),
            refused_bytes_preserved=True,dynamic_store_instruction_count_claimed=False))
        self.control_pre=None

    def whole_call(self,row):
        task,index=self.capture;assert task==row['task'] and index is not None
        if row['entry']==8:
            assert task==0 and index==1
            returned=bytearray(self.raw_before);put(returned,112,0);returned=bytes(returned)
            self.set_raw(task,returned)
        else:
            assert row['entry']==217 and self.approved==(row['expected_token'],row['cr3'])
            before=context_at(self.contexts,task);before_pages=self.pages()
            result=self.whole.drive(self.raw_before,self.image,self.payload,before,
                                    self.workspace[:LOGICAL_BYTES],before_pages)
            assert result['action']==row['result']==0
            returned=result['raw'];expected_result=80 if (task,index) in ((1,0),(0,2)) else 0
            assert word(returned,112)==expected_result
            assert returned[:112]==self.raw_before[:112] and returned[120:]==self.raw_before[120:]
            self.set_context(task,result['system']);self.set_raw(task,returned)
            self.workspace=result['owner']+self.workspace[LOGICAL_BYTES:]
            self.set_pages(result['pages']);self.counters['whole_calls']+=1
            self.approved=None;self.modeled_provider_steps+=len(result['trace'])
            self.transactions.append(dict(task=task,index=index,linux_result=expected_result,
                actual_outer_dispatch_returns=1,modeled_internal_entries=len(result['trace']),
                committed_bytes=self.whole.outer(result['system'],32),
                committed_records=self.whole.outer(result['system'],40),
                continued_batches=self.whole.outer(result['system'],72),
                cursor=word(result['owner'],directory.STATE+384+16),
                complete_system_sha256=sha(result['system']),
                complete_workspace_sha256=sha(self.workspace),
                complete_frames_sha256=sha(self.frames)))
        self.raw_after=returned;self.pending_return=(task,index,returned)
        self.counters['callback_returns']+=1

    def compare(self,row):
        for name in ('contexts','workspace','frames','raw_before','raw_after','direct_plan','direct_request'):
            assert row[name]==getattr(self,name), ('complete state mismatch',row['index'],name)
        assert row['lease_after']==self.lease
        self.hardware_ad_changes+=table_relation(self.images,row['images'])
        self.images=row['images']
        assert row['counters']==self.counters, ('actual call counters',row['index'],row['counters'],self.counters)
        assert row['raw_pointer']==self.capture_pointer
        self.rows.append(dict(index=row['index'],kind=row['kind'],task=row['task'],entry=row['entry'],
            result=row['result'],actual_cr3=row['cr3'],token=word(self.lease,64),
            contexts_sha256=sha(self.contexts),workspace_sha256=sha(self.workspace),
            frames_sha256=sha(self.frames),images_sha256=sha(self.images),
            direct_plan_sha256=sha(self.direct_plan),counters=dict(self.counters)))

    def step(self,row,wanted):
        actual=(row['kind'],row['task'],row['entry'],row['result'],row['expected_token'],row['operation'])
        assert actual==wanted[:6], ('fixed experiment event',row['index'],actual,wanted)
        assert row['cr3']==self.root(wanted[6])
        mode(row);self.capture_entry(row['index'])
        assert row['lease_before']==self.lease
        kind=row['kind']
        if kind==0:
            if row['entry']==1:self.seed()
            elif row['entry']==2:self.raw_after=initial_iret()
            elif row['entry']==3:self.restore_control()
            else:assert row['index']==0
        elif kind==1:self.lease_call(row)
        elif kind in (2,3):self.vm_call(row)
        elif kind==4:self.fd_call(row)
        elif kind==5:self.whole_call(row)
        elif kind==6:assert self.capture==(row['task'],None)
        elif kind==7:assert row['index']==54
        elif kind==8:self.plan_call(row)
        elif kind==9:self.terminal_pre(row)
        elif kind==10:self.terminal_after(row)
        self.compare(row)

    def final_capture(self, final_memory, final_frames, final_header):
        raw=raw_bytes(final_memory,0x768000)
        for symbol,expected in (('contexts',self.contexts),('lease_state',self.lease),
            ('directory_raw_before',self.raw_before),('directory_raw_after',self.raw_after),
            ('directory_plan',self.direct_plan),('directory_request',self.direct_request)):
            at=self.symbols[symbol]
            assert raw[at:at+len(expected)]==expected, ('final physical bytes',symbol)
        at=self.symbols['images'];table_relation(self.images,raw[at:at+IMAGES_BYTES])
        assert raw[0x620000:0x767000]==self.workspace
        assert raw[self.symbols['directory_header']:self.symbols['directory_header']+320]==struct.pack('<40Q',*final_header)
        at=self.symbols['directory_before_lease'];assert raw[at:at+256]==self.lease
        for name,size in (('configs',128),('candidate_tables',49152),('claim',24640),
                          ('lease_config',128),('pair',49408),('mapping_input',221696),
                          ('mapping_record',271104),('retirement_record',369728),
                          ('observations',128+32*32+64*608)):
            at=self.symbols[name]
            assert raw[at:at+size]==self.memory[at:at+size], ('immutable admitted bytes',name)
        counts={'directory_events':55,'directory_task':0,'directory_capture_entries':7,
            'directory_normal_returns':5,'directory_lease_calls':12,'directory_fd_calls':3,
            'directory_whole_calls':4,'directory_terminal_calls':8,'directory_plan_calls':8,
            'directory_vm_calls':4,'directory_start_calls':1,'directory_control':8,
            'directory_control_length':192,'directory_capture_pointer':self.capture_pointer}
        for name,value in counts.items():
            assert word(raw,self.symbols[name])==value, ('final counter',name)
        assert raw[self.symbols['directory_task_calls']:self.symbols['directory_task_calls']+16]==struct.pack('<2Q',3,2)
        assert raw[self.symbols['directory_capture_descriptor']:self.symbols['directory_capture_descriptor']+16]==struct.pack('<2Q',self.symbols['directory_capture_callback'],self.symbols['directory_stack_top'])
        frames=[]
        for task in (0,1):
            for role in range(6):
                key=f'{task}-{role}'
                value=final_frames[key] if isinstance(final_frames,dict) else final_frames[6*task+role]
                frames.append(raw_bytes(value,4096))
        assert b''.join(frames)==self.frames
        return dict(complete_final_memory_bytes=len(raw),physical_task_pages=12,
                    bytes_per_physical_task_page=4096,final_counter_fields=len(counts),
                    final_raw_capture_matches_trace=True)


def observe(trace, initial_memory, symbols, image, canonical, binding, *,
            final_memory, final_frames):
    """Replay 55 complete records and bind the last one to independent QMP dumps."""
    data,rows=parse(trace);assert len(rows)==len(schedule())==55
    replay=Replay(initial_memory,symbols,image,canonical,binding)
    for row,wanted in zip(rows,schedule(),strict=True):
        replay.step(row,wanted)
    assert replay.pending_return is None and replay.restore is None and replay.control_pre is None
    assert replay.counters==dict(capture_entries=7,callback_returns=5,lease_calls=12,
        fd_calls=3,whole_calls=4,terminal_calls=8,plan_calls=8,vm_calls=4)
    assert len(replay.transactions)==4 and len(replay.controls)==8
    assert word(replay.lease,64)==24
    assert replay.workspace[LOGICAL_BYTES:]==fd_phase.initial_payload()[LOGICAL_BYTES:]
    final=replay.final_capture(final_memory,final_frames,rows[-1]['header'])
    return dict(status='PASS',schema='heptakernel.directory-workspace327-fd-cpl3-observation.v1',
        trace_bytes=len(data),trace_sha256=sha(data),record_bytes=RECORD,complete_trace_events=55,
        counters=dict(replay.counters),syscall_start_calls=1,initial_iret_entries=1,
        actual_capture_entries=7,normal_user_returns=5,captured_handoff_returns=1,
        new_returning_public_hia_calls=40,
        internal_provider_model_steps=replay.modeled_provider_steps,
        internal_provider_native_calls_instrumented=False,
        complete_context_bytes_per_event=CONTEXTS_BYTES,
        complete_images_bytes_per_event=IMAGES_BYTES,
        complete_workspace_bytes_per_event=WORKSPACE_BYTES,
        complete_physical_task_bytes_per_event=FRAME_BYTES,
        observed_hardware_ad_word_changes=replay.hardware_ad_changes,
        final_token=24,actual_roots=[replay.root(0),replay.root(1)],
        original_whole_call_function_code_objects_retained=True,
        original_complete_record_prefix_and_cursor_semantics_retained=True,
        independent_domain_model='default_task_domain_usercopy_plan_v1_reference',
        legacy_owner_layout_fabricated=False,vm_native_calls=replay.vm_calls,
        transactions=replay.transactions,terminal_refusal_controls=replay.controls,
        final_capture=final,rows=replay.rows,
        actual_new_native_calls=0,actual_new_guest_executions=0,
        saved_observer_only=True,default_runtime_adopted=False,full_linux_acceptance='HOLD')


def corruption_controls(trace, initial_memory, symbols, image, canonical, binding, *,
                        final_memory, final_frames):
    """Reject targeted saved-evidence mutations after an unmodified full replay."""
    data=raw_bytes(trace)
    arguments=(initial_memory,symbols,image,canonical,binding)
    keywords=dict(final_memory=final_memory,final_frames=final_frames)
    baseline=observe(data,*arguments,**keywords)
    offsets={};at=HEADER_BYTES
    for name,n in BLOCKS:
        offsets[name]=at;at+=n
    assert at==RECORD
    # Control 3's after-record must preserve the first destination segment too.
    frame_first_destination=8*4096+4095
    mutations=(
        ('full-u64-return',13*RECORD+6*8+4,1),
        ('wrong-live-cr3',16*RECORD+9*8+1,1),
        ('truncated-high-extent-argument',25*RECORD+33*8+4,1),
        ('second-segment-refusal-first-segment-write',22*RECORD+offsets['frames']+frame_first_destination,1),
        ('context-tail-guard',13*RECORD+offsets['contexts']+CONTEXTS_BYTES-1,1),
        ('illegal-nonleaf-dirty-bit',13*RECORD+offsets['images'],64),
        ('whole-call-cross-page-dirent',37*RECORD+offsets['frames']+frame_first_destination,1),
        ('committed-directory-cursor',51*RECORD+offsets['workspace']+directory.STATE+384+16,1),
        ('whole-workspace-last-byte',54*RECORD+offsets['workspace']+WORKSPACE_BYTES-1,1),
        ('restored-user-register-last-word',52*RECORD+offsets['frames']+4096+3*160-1,1),
        ('reserved-observation-word',54*RECORD+39*8,1),
        ('native-call-counter',34*RECORD+27*8,1),
        ('planner-request-high-version',11*RECORD+offsets['direct_request']+12,1))
    results=[]
    for name,offset,mask in mutations:
        altered=bytearray(data);altered[offset]^=mask
        try:
            observe(bytes(altered),*arguments,**keywords)
        except (AssertionError,ValueError) as error:
            results.append(dict(name=name,rejected=True,error_type=type(error).__name__))
        else:
            raise AssertionError(('saved corruption accepted',name))
    try:observe(data[:-1],*arguments,**keywords)
    except (AssertionError,ValueError) as error:
        results.append(dict(name='truncated-final-record',rejected=True,error_type=type(error).__name__))
    else:raise AssertionError('truncated saved trace accepted')
    assert len(results)==14
    return dict(status='PASS',original_trace_sha256=baseline['trace_sha256'],
        saved_corruptions_rejected=14,controls=results,
        actual_new_native_calls=0,actual_new_guest_executions=0)
