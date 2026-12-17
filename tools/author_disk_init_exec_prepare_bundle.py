#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose an explicit private exec preparation unit from exact retained bodies.

Only this module's SOURCE and ABI are generated. The original vector/candidate
sources, providers, released compiler and import allowlist are never rewritten.
Default invocation verifies; --write emits the deterministic source and ABI.
"""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec preparation author requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'src/disk_init_exec_prepare_bundle.hepta'
ABI=ROOT/'compatibility/disk-init-exec-prepare-bundle-abi.json'
EXPORT='native_disk_init_exec_prepare_bundle'
PROFILE='hepta.hia.program.userviews.v1'
VECTORS=ROOT/'src/disk_init_exec_vectors.hepta'
CANDIDATE=ROOT/'src/disk_init_exec_candidate.hepta'
IMAGE=ROOT/'src/disk_init_exec_image_plan.hepta'
PLAN='native_disk_init_usercopy_plan'
COPY='native_disk_init_usercopy'
OPEN='open_path'
FD='native_disk_init_exec_fd_plan'
IMAGE_PREPARE='native_disk_init_exec_image_plan'
IMAGE_VALIDATE=IMAGE_PREPARE+'_validate'
INPUT_BYTES,OWNERS_BYTES,WORK_BYTES=9280,65600,231288
OUTPUT_BYTES=61600
CANDIDATE_AT,CANDIDATE_BYTES=61600,61216
IMAGE_AT,IMAGE_BYTES=122816,43752
REQUEST_AT,REQUEST_BYTES=166568,96
VECTORS_AT,VECTORS_BYTES=166672,20864
VALIDATE_AT,VALIDATE_BYTES=187536,43752
OUTPUT_CANDIDATE,OUTPUT_IMAGE,OUTPUT_VECTORS=128,13680,57432
READY=int.from_bytes(b'HKEXB001','little')
REQUEST_MAGIC=int.from_bytes(b'HKEXA001','little')
MASK=(1<<64)-1
PINS={
    "src/disk_init_exec_vectors.hepta": "d592d34108610e9879aa33e934f1a4179c4c71d373445a72c943cffd169878ce",
    "compatibility/disk-init-exec-vectors-abi.json": "5f56995ca4a565013080861a93ecd0bb389122a5db55fe5efeb609a651c698b3",
    "src/disk_init_exec_candidate.hepta": "95aa8b460873e57b5e7942b9d33e2e4e03f945d8e9a2e5e80e93c058939f1d5f",
    "compatibility/disk-init-exec-candidate-abi.json": "1c0345afa9bab4c804a1a08195f8f31d1f41086de84c87d7eb83c0f551434b95",
    "src/disk_init_exec_image_plan.hepta": "63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b",
    "compatibility/disk-init-exec-image-plan-abi.json": "48bfd330b1e60758fa9ce8568dc597c9a525b3e06b5d8c5749dfd286641d911c",
    "tools/userviews_contract.py": "69c9daab5ca89cf33eb5b96bda886e0fcd922083c291de97413c834e3dd4084f",
    "tools/hia_user_views_overlay.py": "1ee46a5e374760c123cf7de04ca92aba83de92b309b112d2f4eff235da998037",
    "tools/hia_vm_views_overlay.py": "8845d538ab3c07436f87cf90352f35de85b9518ff0e0d153b6ee140621dac86f"
}
ORIGINAL_FUNCTIONS={
    'vectors':('native_disk_init_exec_vectors','ev_copy','ev_string','ev_vector',
        'ev_finish_vector','ev_bytes','ev_render','ev_read','ev_write'),
    'candidate':('native_disk_init_exec_candidate','ec_capture','ec_resolve','ec_fd',
        'ec_publish','ec_equal','ec_copy','ec_bytes','ec_read','ec_write')}
IMPORT_LINES=(
    f'import {PLAN}(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)',
    f'import {COPY}(readbuf,readbuf,mutbuf) -> (u64) effects(privilege,read,write,trap)',
    f'import {OPEN}(readbuf,mutbuf,mutbuf) -> (u32) effects(read,write,trap)',
    f'import {FD}(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)',
    f'import {IMAGE_PREPARE}(readbuf,mutbuf) -> (u64) effects(read,write,trap)',
    f'import {IMAGE_VALIDATE}(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)')
DIRECT_CALLS={PLAN:2,COPY:2,OPEN:1,FD:1,IMAGE_PREPARE:1,IMAGE_VALIDATE:1}
REGIONS=(
    ('output',0,OUTPUT_BYTES),
    ('private_candidate',CANDIDATE_AT,CANDIDATE_BYTES),
    ('private_image',IMAGE_AT,IMAGE_BYTES),
    ('private_vector_request',REQUEST_AT,REQUEST_BYTES),
    ('vector_alignment_padding',166664,8),
    ('private_vectors',VECTORS_AT,VECTORS_BYTES),
    ('private_image_validation',VALIDATE_AT,VALIDATE_BYTES))
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def function_bodies(raw):
    matches=list(re.finditer(rb'^fn ([A-Za-z_0-9]+)\(.*?^end\n',raw,re.M|re.S))
    assert matches and len({m[1] for m in matches})==len(matches)
    return {m[1].decode():m[0] for m in matches}
def original_inputs():
    raw={name:(ROOT/name).read_bytes() for name in PINS}
    assert {name:sha(data) for name,data in raw.items()}==PINS
    result={}
    for role,path in (('vectors',VECTORS),('candidate',CANDIDATE)):
        body=function_bodies(raw[str(path.relative_to(ROOT))])
        assert tuple(body)==ORIGINAL_FUNCTIONS[role]
        result[role]=body
    assert not set(result['vectors'])&set(result['candidate'])
    v=json.loads(raw['compatibility/disk-init-exec-vectors-abi.json'])
    c=json.loads(raw['compatibility/disk-init-exec-candidate-abi.json'])
    image=json.loads(raw['compatibility/disk-init-exec-image-plan-abi.json'])
    assert v['source_sha256']==PINS[str(VECTORS.relative_to(ROOT))]
    assert c['source_sha256']==PINS[str(CANDIDATE.relative_to(ROOT))]
    assert image['source_sha256']==PINS[str(IMAGE.relative_to(ROOT))]
    assert v['exact_root_bytes']==dict(request=96,owners=65600,work=20864)
    assert c['exact_root_bytes']==dict(input=9280,owners=65600,work=61216)
    assert image['exports'][0]['exact_root_bytes']==[9072,43752]
    assert image['exports'][1]['exact_root_bytes']==[9072,43752,43752]
    assert image['plan']['saved_input']==[192,9072]
    return result
class Function:
    def __init__(self,name,parameters,result='u64',privileged=False):
        self.name=name;self.index=0
        effects='privilege,read,write,trap' if privileged else 'read,write,trap'
        declaration=','.join(n+':'+t for n,t in parameters)
        self.lines=[f'fn {name}({declaration}) -> ({result}) effects({effects}) entry(start)',
                    f'block start({declaration})']
    def op(self,kind,operation,args=(),attributes=None):
        self.index+=1;name='eb_v'+str(self.index)
        text=f'  {name}:{kind} = {operation}('+','.join(args)+')'
        if attributes is not None:text+=' '+json.dumps(attributes,separators=(',',':'))
        self.lines.append(text);return name
    def constant(self,value,kind='u64'):return self.op(kind,'const',attributes={'value':value})
    def call(self,name,args,kind='u64'):return self.op(kind,'call',args,{'function':name})
    def block(self,label,parameters=()):
        self.lines.append('block '+label+'('+','.join(n+':'+t for n,t in parameters)+')')
    def branch(self,test,yes,yes_args=(),no='diagnostic',no_args=()):
        self.lines.append('  branch '+test+' '+yes+'('+','.join(yes_args)+') '+no+'('+','.join(no_args)+')')
    def ret(self,value):self.lines.append('  ret('+value+')')
    def end_loan(self,value):self.lines.append('  _ = loan.end('+value+')')
    def borrow(self,root,offset,count,kind):
        a=self.constant(offset,'usize');n=self.constant(count,'usize')
        return self.op(kind,'borrow.'+('mut_range' if kind=='mutbuf' else 'read_range'),(root,a,n))
    def fill(self,root,offset,count):
        a=self.constant(offset,'usize');n=self.constant(count,'usize');zero=self.constant(0,'u8')
        self.lines.append('  _ = buffer.fill_range('+','.join((root,a,n,zero))+')')
    def read(self,root,offset):
        a=self.constant(offset,'usize');return self.call('ec_read',(root,a))
    def write(self,root,offset,value):
        a=self.constant(offset,'usize');return self.call('ec_write',(root,a,value),'u32')
    def text(self):return ('\n'.join(self.lines+['end'])+'\n').encode()

def authored_functions():
    functions=[]
    f=Function(EXPORT,(('input','readbuf'),('owners','readbuf'),('work','mutbuf')),privileged=True)
    tests=[]
    for root,size in (('input',INPUT_BYTES),('owners',OWNERS_BYTES),('work',WORK_BYTES)):
        observed=f.op('usize','buffer.len',(root,));expected=f.constant(size,'usize')
        tests.append(f.op('bool','compare.eq',(observed,expected)))
    okay=f.op('bool','bool.and',(tests[0],tests[1]));okay=f.op('bool','bool.and',(okay,tests[2]))
    f.branch(okay,'request',('input','owners','work'),'invalid')
    f.block('request',(('rq','readbuf'),('ro','readbuf'),('rw','mutbuf')))
    nr=f.read('rq',112);wanted=f.constant(59);okay=f.op('bool','compare.eq',(nr,wanted))
    f.branch(okay,'candidate',('rq','ro','rw'),'unsupported')
    f.block('candidate',(('cq','readbuf'),('co','readbuf'),('cw','mutbuf')))
    f.fill('cw',OUTPUT_BYTES,WORK_BYTES-OUTPUT_BYTES)
    status=f.call('eb_candidate',('cq','co','cw'));zero=f.constant(0);okay=f.op('bool','compare.eq',(status,zero))
    f.branch(okay,'image',('co','cw'),'diagnostic',(status,))
    f.block('image',(('io','readbuf'),('iw','mutbuf')))
    status=f.call('eb_image',('iw',));zero=f.constant(0);okay=f.op('bool','compare.eq',(status,zero))
    f.branch(okay,'vectors',('io','iw'),'diagnostic',(status,))
    f.block('vectors',(('vo','readbuf'),('vw','mutbuf')))
    status=f.call('eb_vectors',('vo','vw'));zero=f.constant(0);okay=f.op('bool','compare.eq',(status,zero))
    f.branch(okay,'validate',('vw',),'diagnostic',(status,))
    f.block('validate',(('aw','mutbuf'),))
    status=f.call('eb_validate',('aw',));zero=f.constant(0);okay=f.op('bool','compare.eq',(status,zero))
    f.branch(okay,'publish',('aw',),'diagnostic',(status,))
    f.block('publish',(('pw','mutbuf'),));result=f.call('eb_publish',('pw',));f.ret(result)
    f.block('diagnostic',(('ds','u64'),));f.ret('ds')
    f.block('invalid');f.ret(f.constant((-22)&MASK))
    f.block('unsupported');f.ret(f.constant((-38)&MASK))
    functions.append(f.text())

    f=Function('eb_candidate',(('input','readbuf'),('owners','readbuf'),('work','mutbuf')),privileged=True)
    candidate=f.borrow('work',CANDIDATE_AT,CANDIDATE_BYTES,'mutbuf')
    status=f.call('native_disk_init_exec_candidate',('input','owners',candidate))
    f.end_loan(candidate);f.ret(status);functions.append(f.text())

    f=Function('eb_image',(('work','mutbuf'),))
    request=f.borrow('work',CANDIDATE_AT+4480,9072,'readbuf')
    image=f.borrow('work',IMAGE_AT,IMAGE_BYTES,'mutbuf')
    status=f.call(IMAGE_PREPARE,(request,image))
    f.end_loan(image);f.end_loan(request);f.ret(status);functions.append(f.text())

    f=Function('eb_vectors',(('owners','readbuf'),('work','mutbuf')),privileged=True)
    candidate=f.borrow('work',CANDIDATE_AT,13552,'readbuf')
    image=f.borrow('work',IMAGE_AT,IMAGE_BYTES,'readbuf')
    request=f.borrow('work',REQUEST_AT,REQUEST_BYTES,'mutbuf')
    f.call('eb_request',(candidate,image,request))
    f.end_loan(request);f.end_loan(image);f.end_loan(candidate)
    request=f.borrow('work',REQUEST_AT,REQUEST_BYTES,'readbuf')
    vectors=f.borrow('work',VECTORS_AT,VECTORS_BYTES,'mutbuf')
    status=f.call('native_disk_init_exec_vectors',(request,'owners',vectors))
    f.end_loan(vectors);f.end_loan(request);f.ret(status);functions.append(f.text())

    f=Function('eb_request',(('candidate','readbuf'),('image','readbuf'),('request','mutbuf')))
    f.fill('request',0,REQUEST_BYTES)
    values=[f.constant(REQUEST_MAGIC),f.constant(1),f.constant(59),
            f.read('candidate',128+80),f.read('candidate',128+88),
            f.read('image',80),f.read('image',64),f.read('image',72),
            f.constant(56),f.constant(2)]
    for index,value in enumerate(values):f.write('request',index*8,value)
    f.ret(f.constant(0));functions.append(f.text())

    f=Function('eb_validate',(('work','mutbuf'),))
    request=f.borrow('work',CANDIDATE_AT+4480,9072,'readbuf')
    plan=f.borrow('work',IMAGE_AT,IMAGE_BYTES,'readbuf')
    workspace=f.borrow('work',VALIDATE_AT,VALIDATE_BYTES,'mutbuf')
    status=f.call(IMAGE_VALIDATE,(request,plan,workspace))
    f.end_loan(workspace);f.end_loan(plan);f.end_loan(request)
    f.ret(status);functions.append(f.text())

    f=Function('eb_publish',(('work','mutbuf'),))
    # No error return or external call exists after the first output store.
    f.fill('work',0,OUTPUT_BYTES)
    for origin,count,destination in ((CANDIDATE_AT,13552,OUTPUT_CANDIDATE),
            (IMAGE_AT,IMAGE_BYTES,OUTPUT_IMAGE),(VECTORS_AT,4160,OUTPUT_VECTORS)):
        original=f.borrow('work',origin,count,'readbuf')
        output=f.borrow('work',0,OUTPUT_BYTES,'mutbuf')
        at=f.constant(destination);amount=f.constant(count)
        f.call('ec_bytes',(original,output,at,amount))
        f.end_loan(output);f.end_loan(original)
    header=[(8,f.constant(1)),(16,f.constant(INPUT_BYTES)),(24,f.constant(OWNERS_BYTES)),
        (32,f.constant(OUTPUT_BYTES)),(40,f.constant(OUTPUT_CANDIDATE)),
        (48,f.constant(OUTPUT_IMAGE)),(56,f.constant(OUTPUT_VECTORS))]
    for offset,origin in ((64,IMAGE_AT+64),(72,VECTORS_AT+4120),
             (80,VECTORS_AT+4128),(88,VECTORS_AT+4136),(96,CANDIDATE_AT+64),
             (104,CANDIDATE_AT+72),(112,CANDIDATE_AT+80)):
        at=f.constant(origin,'usize');header.append((offset,f.call('eb_word',('work',at))))
    for offset,value in header:f.write('work',offset,value)
    f.write('work',0,f.constant(READY))
    f.ret(f.constant(0));functions.append(f.text())

    f=Function('eb_word',(('work','mutbuf'),('at','usize')))
    view=f.op('readbuf','borrow.read',('work',))
    value=f.call('ec_read',(view,'at'));f.end_loan(view);f.ret(value)
    functions.append(f.text())
    assert len(functions)==8
    return functions

def compose():
    retained=original_inputs()
    pieces=[f'hia-asm.v1 {PROFILE} selfhost_elf\nexports({EXPORT})\n'.encode(),
            ('\n'.join(IMPORT_LINES)+'\n').encode(),*authored_functions()]
    pieces.extend(retained['vectors'].values());pieces.extend(retained['candidate'].values())
    source=b''.join(pieces);bodies=function_bodies(source)
    assert len(bodies)==27 and tuple(bodies)[0]==EXPORT
    for original in retained.values():
        assert all(bodies[name]==body for name,body in original.items())
    assert source.count(b'\nexports(')==1
    assert re.findall(rb'^import ([A-Za-z_0-9]+)\(',source,re.M)==[name.encode() for name in DIRECT_CALLS]
    for name,count in DIRECT_CALLS.items():
        assert source.count(('"function":"'+name+'"').encode())==count
    assert all(token not in source for token in (b'x86.',b'buffer.address',b'borrow.address',b'mmio.',b'atomic.'))
    # These textual upper bounds are stricter than the unchanged released limits.
    # Actual compiler qualification and its complete native output remain required.
    assert len(bodies)<=128 and len(source.splitlines())<8192
    blocks={name:len(re.findall(rb'^block ',body,re.M)) for name,body in bodies.items()}
    assert sum(blocks.values())<=1536 and max(blocks.values())<=256
    assert all(a+size==b for (_,a,size),(_,b,_) in zip(REGIONS,REGIONS[1:]))
    assert REGIONS[-1][1]+REGIONS[-1][2]==WORK_BYTES
    assert CANDIDATE_AT%16==VECTORS_AT%16==0
    assert (CANDIDATE_AT+16448)%8==(VECTORS_AT+16448)%8==0
    assert (CANDIDATE_AT+16704)%4==(VECTORS_AT+16704)%4==0
    return source,retained,blocks

def contract(source,retained,blocks):
    return dict(schema='heptakernel.disk-init-exec-prepare-bundle-abi.v1',version=1,
        source=str(SOURCE.relative_to(ROOT)),source_sha256=sha(source),profile=PROFILE,export=EXPORT,
        arguments=['input:readbuf','owners:readbuf','work:mutbuf'],result='u64',effect_mask=30,register_words=6,
        exact_root_bytes=dict(input=INPUT_BYTES,owners=OWNERS_BYTES,work=WORK_BYTES),
        full_usize_shapes_before_payload=True,full_u64_syscall59_before_private_write=True,
        original_source_inputs=PINS,
        retained_complete_functions={role:{name:dict(bytes=len(body),sha256=sha(body),renamed=False)
            for name,body in bodies.items()} for role,bodies in retained.items()},
        original_exports_are_internal_functions_in_new_object=True,old_caller_ELF_reuse_claimed=False,
        authored_function_count=8,total_function_count=27,
        source_capacity=dict(function_limit=128,module_block_limit=1536,per_function_block_limit=256,
            payload_instruction_limit=8192,compiler_source_instruction_limit=10240,
            line_count_upper_bound=len(source.splitlines()),block_counts=blocks,
            compiler_qualification_required=True),
        imports=[dict(name=name,call_sites=count,
             privilege=(name==COPY)) for name,count in DIRECT_CALLS.items()],
        graph=dict(objects=12,new_whole_source_derived_caller=1,reused_qualified_provider_objects=10,
            whole_source_derived_path_providers=1,ordinary_objects=10,ordinary_records=20,
            ordinary_metadata_bytes=6720,native_gate_capacity=24,userview_records=7,userview_metadata_bytes=2272,
            caller_import_sites=8,transitive_import_sites=19,new_privileged_import_names=0,
            exact_native_graph_still_requires_measurement=True),
        input=dict(bytes=9280,raw_frame=[0,160],directory=[160,96],canonical=[256,9024],
            whole_candidate_contract='compatibility/disk-init-exec-candidate-abi.json',
            directory_namespace='Original bounded two-row, single-component open_path subset',
            general_linux_path_walk_claimed=False),
        work_regions={name:[at,size] for name,at,size in REGIONS},
        output=dict(bytes=OUTPUT_BYTES,magic=READY,version=1,
            header_fields=['magic','version','input_bytes','owners_bytes','output_bytes','candidate_offset',
                'image_offset','vectors_offset','entry','user_rsp','argc','envc','candidate_inode',
                'candidate_inode_epoch','exec_epoch','reserved'],
            header=[0,128],candidate=[OUTPUT_CANDIDATE,13552],image=[OUTPUT_IMAGE,IMAGE_BYTES],
            vectors=[OUTPUT_VECTORS,4160],zero_tail=[61592,8],
            candidate_image_input=[OUTPUT_CANDIDATE+4480,9072],
            image_saved_input=[OUTPUT_IMAGE+192,9072],
            vectors_stack=[OUTPUT_VECTORS,4096],vectors_receipt=[OUTPUT_VECTORS+4096,64],
            initial_rsp_minimum_headroom_bytes=128,magic_written_last=True,
            consumption_requires_current_return_zero=True,preserved_magic_on_failure_is_not_authority=True),
        ordering=['exact root lengths','full syscall59','clear private workspace only',
            'complete original pathname/FD candidate',
            'complete original private executable image plan',
            'construct vectors request from captured raw arguments and admitted image header',
            'complete original argv/envp capture and private stack',
            'original image validator recomputes and compares the complete43752-byte plan',
            'fixed-bound output copies and header without an error return','READY last','return zero'],
        failure=dict(output_prefix_bytes_preserved=OUTPUT_BYTES,readonly_roots_preserved=True,
            shape_and_nonexec_preserve_entire_work=True,private_workspace_may_change_after_shapes=True,
            complete_u64_provider_diagnostic_preserved=True,earlier_private_ready_not_authority=True),
        caller_preconditions=['All three roots fully allocated, stable and pairwise disjoint',
            'Exclusive nonreentrant workspace ownership through return',
            'The workspace base is16-byte aligned, preserving both retained component root alignments',
            'owners is the genuine4096-byte-aligned65600-byte current usercopy ownership root',
            'One BSP, IF and DF clear; no concurrent user execution, filesystem or PTE writer, NMI user-memory actor or reentrant capture',
            'The canonical FD/file snapshot and directory represent one coherent task state',
            'User ownership/page mappings and copy source contents stay stable throughout both captures',
            'Original usercopy physical authority and copy terminal binding are separately established',
            'No concurrent publisher or reader treats intermediate workspace bytes as committed state',
            'Future live commit must reacquire authority and validate current identities under its own transaction'],
        physical_authority_proved_by_ordinary_source=False,
        canonical_validation_is_not_lock_or_commit=True,sidecar_freshness_not_claimed=True,
        multiword_atomic_visibility_claimed=False,hardware_fault_rollback_claimed=False,
        standalone_private_bundle_only=True,live_exec_transaction_integrated=False,
        live_fd_or_executable_pin_modified=False,physical_pages_or_PTEs_modified=False,
        real_return_frame_modified=False,default_syscall59_route_changed=False,
        actual_image_replacements=0,runtime_qualified=False,mixed_profile_prelink_claimed=False,
        full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--write',action='store_true');args=parser.parse_args()
    source,retained,blocks=compose()
    abi=(json.dumps(contract(source,retained,blocks),indent=2,sort_keys=True)+'\n').encode()
    if args.write:
        SOURCE.parent.mkdir(parents=True,exist_ok=True);ABI.parent.mkdir(parents=True,exist_ok=True)
        SOURCE.write_bytes(source);ABI.write_bytes(abi)
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    print(json.dumps(dict(status='SOURCE_VERIFIED',source=identity(SOURCE),abi=identity(ABI),
        retained_complete_functions=19,new_functions=8,native_calls_executed=0,
        runtime_qualified=False,full_linux_acceptance='HOLD'),sort_keys=True))
if __name__=='__main__':main()
