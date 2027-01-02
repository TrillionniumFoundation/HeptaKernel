#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent complete-byte replay of all original public calls on owner-v2."""
from __future__ import annotations
import ast,json,struct,sys,types
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
import directory_workspace327_fd_cpl3_guest_v1_observer as base
import directory_workspace327_fd_cpl3_guest_v1_transport as json_contract
import directory_workspace327_fd_cpl3_guest_v2_cases as cases
MASK,PAGE=base.MASK,base.PAGE
RECORD,BLOCKS=base.RECORD,base.BLOCKS
word,put,sha,raw_bytes=base.word,base.put,base.sha,base.raw_bytes
MAGIC=int.from_bytes(b'D3CPL302','little')

def same(actual,expected):
    def value(x):return json.dumps(json_contract.json_value(x),sort_keys=True,separators=(',',':'),allow_nan=False)
    return value(actual)==value(expected)

def clone(function,**replacements):
    namespace=dict(function.__globals__);namespace.update(replacements)
    result=types.FunctionType(function.__code__,namespace,function.__name__,function.__defaults__,function.__closure__)
    result.__kwdefaults__=function.__kwdefaults__
    assert result.__code__ is function.__code__
    return result

def parse(trace,case):
    data=raw_bytes(trace)
    assert data and len(data)%RECORD==0
    rows=[]
    for index in range(len(data)//RECORD):
        at=index*RECORD;h=struct.unpack_from('<40Q',data,at)
        assert h[:3]==(MAGIC,2,index) and h[3] in range(11) and h[4] in (0,1)
        assert h[17:22]==(160,253952,57344,1339392,49152)
        assert h[30:32]==(192,64)
        assert h[38:]==(case['index'],len(case['input_frames']))
        if h[3] not in (9,10):assert h[32:38]==(0,)*6
        row=dict(index=index,header=h,kind=h[3],task=h[4],entry=h[5],result=h[6],
          expected_token=h[7],operation=h[8],cr3=h[9],cr0=h[10],cr4=h[11],efer=h[12],
          rflags=h[13],raw_pointer=h[14],arguments=h[32:38],
          counters=dict(zip(base.COUNTERS,(h[i] for i in base.COUNTER_WORDS),strict=True)))
        cursor=at+320
        for name,n in BLOCKS:row[name]=data[cursor:cursor+n];cursor+=n
        assert cursor==at+RECORD
        assert h[22]==word(row['lease_before'],64) and h[23]==word(row['lease_after'],64)
        rows.append(row)
    return data,rows

def users(case,binding):
    result={}
    assert set(binding['user'])=={'0','1'}
    for task in (0,1):
        source=binding['user'][str(task)]
        code=raw_bytes(source.get('code',source.get('code_path')))
        assert 0<len(code)<=4096 and sha(code)==source['code_sha256']
        inputs=cases.task_frames(case,task)
        frames=tuple(raw_bytes(x,160) for x in source['frames']);sites=tuple(source['return_sites'])
        assert len(frames)==len(sites)==len(inputs) and len(set(sites))==len(sites)
        assert source['inputs']==[x.hex() for x in inputs]
        expected=[]
        for raw,site in zip(inputs,sites,strict=True):
            assert type(site) is int and 0x40000002<=site<=0x40000000+len(code)
            assert code[site-0x40000002:site-0x40000000]==b'\x0f\x05'
            changed=bytearray(raw);put(changed,96,site);put(changed,120,site)
            expected.append(bytes(changed))
        assert frames==tuple(expected)
        finish=raw_bytes(source['finish'],160);site=word(finish,120)
        assert 0x40000002<=site<=0x40000000+len(code)-2
        assert code[site-0x40000002:site-0x40000000+2]==b'\x0f\x05\x0f\x0b'
        wanted=base.original_copy.raw_frame(number=0x800000000000ff00,descriptor=len(inputs),
          address=0,count=0,changes={'rip':site,'rcx':site})
        assert finish==wanted
        result[task]=dict(code=code,frames=frames,finish=finish)
    return result

def expected_counters(case):
    metric=cases.metrics(case)
    return dict(capture_entries=metric['capture_entries'],callback_returns=metric['normal_user_returns'],
      lease_calls=metric['new_lease_calls'],fd_calls=metric['new_fd_calls'],
      whole_calls=metric['whole_calls'],terminal_calls=8,plan_calls=8,vm_calls=4)

class Replay(base.Replay):
    def __init__(self,initial_memory,symbols,image,canonical,binding):
        self.case=cases.selected(binding['case']['name'])
        assert same(binding['case'],cases.receipt(self.case))
        self.schedule_rows,self.capture_map=cases.schedule(self.case)
        phase=types.SimpleNamespace(inputs=lambda:(self.case['image'],self.case['payload'],self.case['canonical']),
          initial_payload=base.fd_phase.initial_payload)
        init=clone(base.Replay.__init__,fd_phase=phase,users=lambda b:users(self.case,b))
        init(self,initial_memory,symbols,image,canonical,binding)
        assert self.get('directory_setup_index',8)==bytes(8)
        for name,data in cases.guest_inputs(self.case).items():
            if name=='directory_image':continue
            assert self.get(name,len(data))==data
        complete=base._private_module(cases.complete,reference=self.whole)
        self.public=base._private_module(cases.original,reference=self.whole,complete=complete)
        assert self.public.transaction_check.__code__ is cases.original.transaction_check.__code__
        assert complete._transaction_check.__code__ is cases.complete._transaction_check.__code__
        self.walked=[]

    def capture_entry(self,index):
        clone(base.Replay.capture_entry,CAPTURES=self.capture_map)(self,index)

    def fd_call(self,row):
        assert self.approved==(row['expected_token'],row['cr3'])
        task,entry=row['task'],row['entry'];setup=self.case['setup'][row['operation']]
        assert task==1 and setup[0]==entry
        _,nr,descriptor,argument,count=setup
        owner=base.directory.request(self.workspace[:base.LOGICAL_BYTES],nr,descriptor,argument,count)
        system=base.context_at(self.contexts,task)
        code,owner,stage=base.directory.oracle(base.directory.EXPORTS[entry],self.image,owner,
          system[base.SYSTEM_STAGE:base.SYSTEM_STAGE+4096],linear_return=len(self.payload),linear_payload=self.payload)
        assert code==row['result']
        changed=bytearray(system);changed[base.SYSTEM_STAGE:base.SYSTEM_STAGE+4096]=stage
        self.set_context(task,bytes(changed));self.workspace=owner+self.workspace[base.LOGICAL_BYTES:]
        self.counters['fd_calls']+=1;self.approved=None

    def whole_call(self,row):
        task,index=self.capture
        assert task==row['task'] and index is not None and row['entry']==217
        assert self.approved==(row['expected_token'],row['cr3'])
        before=base.context_at(self.contexts,task);before_pages=self.pages()
        result=self.whole.drive(self.raw_before,self.image,self.payload,before,
          self.workspace[:base.LOGICAL_BYTES],before_pages)
        assert result['action']==row['result']==0
        returned=result['raw'];global_index=index if task else index+1
        current=dict(raw=returned,system=result['system'],owner=result['owner'],physical=result['pages'])
        transaction,records=self.public.transaction_check(self.case,global_index,self.raw_before,
          before_pages,current,result['operations'])
        assert word(returned,112)==self.case['expected_transactions'][global_index]['result']
        self.set_context(task,result['system']);self.set_raw(task,returned)
        self.workspace=result['owner']+self.workspace[base.LOGICAL_BYTES:];self.set_pages(result['pages'])
        self.counters['whole_calls']+=1;self.approved=None
        self.modeled_provider_steps+=len(result['trace']);self.walked.extend(records)
        self.transactions.append(dict(transaction,task=task,local_index=index,
          actual_outer_dispatch_returns=1,modeled_internal_entries=len(result['trace']),
          complete_system_sha256=sha(result['system']),complete_workspace_sha256=sha(self.workspace),
          complete_frames_sha256=sha(self.frames)))
        self.raw_after=returned;self.pending_return=(task,index,returned);self.counters['callback_returns']+=1

    def step(self,row,wanted):
        actual=(row['kind'],row['task'],row['entry'],row['result'],row['expected_token'],row['operation'])
        assert actual==wanted[:6],('fixed matrix event',row['index'],actual,wanted)
        assert row['cr3']==self.root(wanted[6])
        base.mode(row);self.capture_entry(row['index'])
        assert row['lease_before']==self.lease
        kind=row['kind']
        if kind==0:
            if row['entry']==1:self.seed()
            elif row['entry']==2:self.raw_after=base.initial_iret()
            elif row['entry']==3:self.restore_control()
            else:assert row['index']==0
        elif kind==1:self.lease_call(row)
        elif kind in (2,3):self.vm_call(row)
        elif kind==4:self.fd_call(row)
        elif kind==5:self.whole_call(row)
        elif kind==6:assert self.capture==(row['task'],None)
        elif kind==7:assert row['index']==len(self.schedule_rows)-1
        elif kind==8:self.plan_call(row)
        elif kind==9:self.terminal_pre(row)
        elif kind==10:self.terminal_after(row)
        self.compare(row)

    def final_capture(self,final_memory,final_frames,final_header):
        raw=raw_bytes(final_memory,0x768000)
        for symbol,expected in (('contexts',self.contexts),('lease_state',self.lease),
          ('directory_raw_before',self.raw_before),('directory_raw_after',self.raw_after),
          ('directory_plan',self.direct_plan),('directory_request',self.direct_request)):
            at=self.symbols[symbol];assert raw[at:at+len(expected)]==expected,('final bytes',symbol)
        at=self.symbols['images'];base.table_relation(self.images,raw[at:at+base.IMAGES_BYTES])
        assert raw[0x620000:0x767000]==self.workspace
        at=self.symbols['directory_header']
        assert raw[at:at+320]==struct.pack('<40Q',*final_header)
        at=self.symbols['directory_before_lease'];assert raw[at:at+256]==self.lease
        for name,size in (('configs',128),('candidate_tables',49152),('claim',24640),
          ('lease_config',128),('pair',49408),('mapping_input',221696),
          ('mapping_record',271104),('retirement_record',369728),('observations',128+32*32+64*608)):
            at=self.symbols[name];assert raw[at:at+size]==self.memory[at:at+size],('immutable admission',name)
        metric=cases.metrics(self.case)
        counts={'directory_events':len(self.schedule_rows),'directory_task':0,
          'directory_capture_entries':metric['capture_entries'],'directory_normal_returns':metric['normal_user_returns'],
          'directory_lease_calls':metric['new_lease_calls'],'directory_fd_calls':metric['new_fd_calls'],
          'directory_whole_calls':metric['whole_calls'],'directory_terminal_calls':8,'directory_plan_calls':8,
          'directory_vm_calls':4,'directory_start_calls':1,'directory_control':8,'directory_control_length':192,
          'directory_capture_pointer':self.capture_pointer,'directory_setup_index':len(self.case['setup'])}
        for name,value in counts.items():assert word(raw,self.symbols[name])==value,('final counter',name)
        at=self.symbols['directory_task_calls']
        assert raw[at:at+16]==struct.pack('<2Q',len(self.case['input_frames'])-1,1)
        at=self.symbols['directory_capture_descriptor']
        assert raw[at:at+16]==struct.pack('<2Q',self.symbols['directory_capture_callback'],self.symbols['directory_stack_top'])
        for name,data in cases.guest_inputs(self.case).items():
            if name=='directory_image':continue
            at=self.symbols[name];assert raw[at:at+len(data)]==data
        spans=self.binding['readonly_spans']
        assert [x['name'] for x in spans]==['.text','.rodata']
        for span in spans:
            at,size=span['address'],span['bytes']
            assert type(at) is int and type(size) is int and 0x100000<=at<at+size<=0x300000
            assert raw[at:at+size]==self.memory[at:at+size],('loaded readonly bytes',span['name'])
        for name,n in (('stack_bottom',64),('directory_stack_bottom',4096)):
            at=self.symbols[name]
            assert raw[at:at+n]==self.memory[at:at+n],('stack bottom guard',name)
        assert raw[0x5de000:0x5df000]==self.memory[0x5de000:0x5df000]
        frames=[]
        for task in (0,1):
            for role in range(6):
                key=f'{task}-{role}'
                value=final_frames[key] if isinstance(final_frames,dict) else final_frames[6*task+role]
                frames.append(raw_bytes(value,4096))
        assert b''.join(frames)==self.frames
        return dict(complete_final_memory_bytes=len(raw),physical_task_pages=12,bytes_per_physical_task_page=4096,
          final_counter_fields=len(counts),final_raw_capture_matches_trace=True,
          complete_loaded_readonly_sections_preserved=True,stack_bottom_guards_preserved=True)


def observe(trace,initial_memory,symbols,image,canonical,binding,*,final_memory,final_frames):
    case=cases.selected(binding['case']['name'])
    assert same(cases.receipt(case),binding['case'])
    data,rows=parse(trace,case);schedule,_=cases.schedule(case)
    assert len(rows)==len(schedule)
    for phase in ('initial','final'):
        assert raw_bytes(binding['snapshots'][phase])==case['image'],('complete snapshot',phase)
    replay=Replay(initial_memory,symbols,image,canonical,binding)
    for row,wanted in zip(rows,schedule,strict=True):replay.step(row,wanted)
    assert replay.pending_return is None and replay.restore is None and replay.control_pre is None
    assert replay.counters==expected_counters(case)
    assert len(replay.transactions)==len(case['input_frames']) and len(replay.controls)==8
    assert replay.walked==case['expected_records']
    assert word(replay.lease,64)==24
    assert replay.workspace[base.LOGICAL_BYTES:]==base.fd_phase.initial_payload()[base.LOGICAL_BYTES:]
    final=replay.final_capture(final_memory,final_frames,rows[-1]['header'])
    metric=cases.metrics(case)
    return dict(status='PASS',schema='heptakernel.directory-workspace327-fd-cpl3-observation.v2',
      case=case['name'],trace_bytes=len(data),trace_sha256=sha(data),record_bytes=RECORD,
      complete_trace_events=len(rows),counters=dict(replay.counters),syscall_start_calls=1,
      initial_iret_entries=1,actual_capture_entries=metric['capture_entries'],
      normal_user_returns=metric['normal_user_returns'],captured_handoff_returns=1,
      new_returning_public_hia_calls=metric['new_public_returns'],
      internal_provider_model_steps=replay.modeled_provider_steps,internal_provider_native_calls_instrumented=False,
      complete_context_bytes_per_event=base.CONTEXTS_BYTES,complete_images_bytes_per_event=base.IMAGES_BYTES,
      complete_workspace_bytes_per_event=base.WORKSPACE_BYTES,complete_physical_task_bytes_per_event=base.FRAME_BYTES,
      observed_hardware_ad_word_changes=replay.hardware_ad_changes,final_token=24,
      actual_roots=[replay.root(0),replay.root(1)],original_whole_call_function_code_objects_retained=True,
      original_public_transaction_function_code_objects_retained=True,
      original_complete_record_prefix_and_cursor_semantics_retained=True,
      independent_domain_model='default_task_domain_usercopy_plan_v1_reference',legacy_owner_layout_fabricated=False,
      vm_native_calls=replay.vm_calls,transactions=replay.transactions,terminal_refusal_controls=replay.controls,
      final_capture=final,rows=replay.rows,complete_directory_walk=True,directory_record_count=len(replay.walked),
      actual_new_native_calls=0,actual_new_guest_executions=0,saved_observer_only=True,
      default_runtime_adopted=False,full_linux_acceptance='HOLD')


def corruption_controls(trace,initial_memory,symbols,image,canonical,binding,*,final_memory,final_frames):
    """Thirty semantic saved-evidence controls; original files remain untouched."""
    case=cases.selected(binding['case']['name'])
    assert case['name']=='whole-129-records'
    data=raw_bytes(trace);memory=raw_bytes(final_memory)
    arguments=(initial_memory,symbols,image,canonical,binding)
    keywords=dict(final_memory=final_memory,final_frames=final_frames)
    baseline=observe(data,*arguments,**keywords)
    schedule,_=cases.schedule(case)
    offsets={};at=320
    for name,n in BLOCKS:offsets[name]=at;at+=n
    assert at==RECORD
    def event(kind,task=None,entry=None):
        found=[i for i,row in enumerate(schedule) if row[0]==kind
          and (task is None or row[1]==task) and (entry is None or row[2]==entry)]
        assert len(found)==1,(kind,task,entry,found)
        return found[0]
    after0=event(10,1,0);after1=event(10,1,1);after3=event(10,1,3)
    after4=event(10,1,4);plan0=event(8,1,0);public=event(5,1,217)
    final=len(schedule)-1;finish0=event(6,0,0);restore=event(0,1,3)
    destination=8*4096
    mutations=(
      ('full-u64-return',after0*RECORD+6*8+4,1),
      ('wrong-live-cr3',after1*RECORD+9*8+1,1),
      ('truncated-high-extent-argument',after4*RECORD+33*8+4,1),
      ('second-segment-refusal-first-segment-write',after3*RECORD+offsets['frames']+destination+4095,1),
      ('context-tail-guard',after0*RECORD+offsets['contexts']+base.CONTEXTS_BYTES-1,1),
      ('illegal-nonleaf-dirty-bit',after0*RECORD+offsets['images'],64),
      ('whole-call-output-byte',public*RECORD+offsets['frames']+destination,1),
      ('committed-directory-cursor',public*RECORD+offsets['workspace']+base.directory.STATE+384+16,1),
      ('whole-workspace-last-byte',final*RECORD+offsets['workspace']+base.WORKSPACE_BYTES-1,1),
      ('restored-user-register-last-word',finish0*RECORD+offsets['frames']+4096+(len(case['input_frames'])-1)*160-1,1),
      ('matrix-request-count',final*RECORD+39*8,1),
      ('terminal-native-call-counter',restore*RECORD+27*8,1),
      ('planner-request-high-version',plan0*RECORD+offsets['direct_request']+12,1),
      ('original-raw-count',public*RECORD+offsets['contexts']+base.CONTEXT_STRIDE+base.CONTEXT_BYTES+88+4,1),
      ('published-linux-result',public*RECORD+offsets['raw_after']+112,1),
      ('whole-aggregate-total',public*RECORD+offsets['contexts']+base.CONTEXT_STRIDE+base.original_whole.OUTER+32,1),
      ('capture-frame-pointer',public*RECORD+14*8,1),
      ('captured-user-cs',public*RECORD+offsets['raw_before']+128,1),
      ('restored-nonresult-register',public*RECORD+offsets['raw_after']+72,1),
      ('restored-user-rip',public*RECORD+offsets['raw_after']+120,1),
      ('cross-batch-predecessor-cookie',public*RECORD+offsets['frames']+destination+63*24+8,1))
    results=[]
    def rejected(name,altered,**changed):
        options=dict(keywords);options.update(changed)
        try:observe(altered,*arguments,**options)
        except (AssertionError,ValueError) as error:
            results.append(dict(name=name,rejected=True,error_type=type(error).__name__,
              semantic_replay=True,outer_hash_gate_used=False))
        else:raise AssertionError(('saved matrix corruption accepted',name))
    for name,offset,mask in mutations:
        assert 0<=offset<len(data)
        altered=bytearray(data);altered[offset]^=mask;rejected(name,bytes(altered))
    for name,offset in (
      ('loaded-native-text',binding['readonly_spans'][0]['address']),
      ('loaded-case-stimulus',symbols['directory_case']),
      ('final-syscall-start-counter',symbols['directory_start_calls']),
      ('final-capture-descriptor',symbols['directory_capture_descriptor']),
      ('final-cpl3-stack-bottom-guard',symbols['directory_stack_bottom'])):
        assert 0<=offset<len(memory)
        altered=bytearray(memory);altered[offset]^=1
        rejected(name,data,final_memory=bytes(altered))
    rejected('truncated-final-record',data[:-1])
    rejected('trailing-unframed-byte',data+b'\0')
    record=data[public*RECORD:(public+1)*RECORD]
    rejected('duplicate-public-dispatch-record',data[:public*RECORD]+record+data[public*RECORD:])
    rejected('missing-public-dispatch-record',data[:public*RECORD]+data[(public+1)*RECORD:])
    assert len(results)==30 and len({r['name'] for r in results})==30
    assert raw_bytes(trace)==data and raw_bytes(final_memory)==memory
    return dict(status='PASS',original_trace_sha256=baseline['trace_sha256'],
      saved_corruptions_rejected=30,controls=results,actual_new_native_calls=0,actual_new_guest_executions=0)
