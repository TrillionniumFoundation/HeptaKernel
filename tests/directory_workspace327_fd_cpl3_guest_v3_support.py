#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full original directory graph with one exclusively owned native device producer."""
from __future__ import annotations
import ast,json,struct,types
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v2_support as matrix
import directory_workspace327_device_snapshot_v3_build_support as producer
original,cases=matrix.original,matrix.cases
ROOT=matrix.ROOT
PREFIX='directory_workspace327_fd_cpl3_guest_v3'
OWN=('tests/'+PREFIX+'.c','tests/'+PREFIX+'.ld','tests/'+PREFIX+'_support.py',
     'tests/'+PREFIX+'_observer.py','tests/'+PREFIX+'_transport.py','tests/'+PREFIX+'_stack.py',
     'tests/test_'+PREFIX+'.py','tests/test_directory_workspace327_fd_cpl3_device_v3.py')
sha,identity,elf=matrix.sha,matrix.identity,matrix.elf
DEVICE_ENTRY='native_directory_workspace327_device_snapshot_v3'
compile_users,verify_users=matrix.compile_users,matrix.verify_users
IO_C="\n/* Native device stage: dedicated resources remain owned until guest exit. */\nextern u64 directory_device_e820_invoke(const void *,u64,void *,u64,void *,u64);\nextern u64 directory_device_snapshot_invoke(u64,u64,u64,u64,u64);\nu64 device_meta[32] ALIGNED(64);\nu8 device_request[3104] ALIGNED(64);\nu64 device_reply[2] ALIGNED(16),device_unused[2] ALIGNED(16);\nu64 device_admission_call[32] ALIGNED(64);\nu64 device_calls[9][32] ALIGNED(64);\nNOINLINE u64 device_zero(const volatile u8 *p,u64 size) {\n for(u64 i=0;i<size;i++) if(p[i]) return 0;\n return 1;\n}\nNOINLINE u64 directory327_device_snapshot_v3(void) {\n u64 size=(u64)(directory_image_end-directory_image),count=size/512;\n require((u64)directory_image==0x4000000 && size && size<=0x800000 && !(size%512),18600);\n require((u64)resident_end<=0x5de000 && read_cr3()==(u64)images[1],18601);\n device_meta[0]=0x3330445053334448ULL;device_meta[1]=3;\n device_meta[3]=0x4000000;device_meta[4]=size;device_meta[5]=count;device_meta[6]=1000000;\n device_meta[7]=(size+4095)/4096;device_meta[12]=read_cr3();device_meta[16]=(u64)resident_end;\n __asm__ volatile(\"pushfq;popq %0\":\"=r\"(device_meta[14])::\"memory\");\n require(!(device_meta[14]&0x600),18602);\n u64 entries=((u64 *)(boot+6872))[2],request_size=24+24*entries;\n require(entries && entries<=128 && request_size<=3096,18603);\n device_meta[17]=entries;device_meta[18]=request_size;\n bytes_copy(device_request,boot+6872,request_size);\n ((u64 *)device_request)[0]=0x4000000;((u64 *)device_request)[1]=device_meta[7];\n device_meta[8]=1;\n u64 admission=directory_device_e820_invoke(device_request,request_size,device_reply,16,device_unused,16);\n device_meta[9]=admission;\n require((unsigned int)admission==0 && device_reply[0]==0 && device_reply[1]==device_meta[7],18604);\n require(device_zero((const volatile u8 *)device_unused,16),18605);\n require(device_zero((const volatile u8 *)0x5f0000,256),18606);\n require(device_zero((const volatile u8 *)0x5e0000,36864),18607);\n require(device_zero(directory_image,size),18608);\n for(u64 i=0;i<8;i++) {\n  u64 address=0x4000000,bytes=size,first=0,sectors=count,budget=1000000;\n  if(i==0) address=0x800000;\n  if(i==1) bytes+=1ULL<<32;\n  if(i==2) { bytes=0;sectors=0; }\n  if(i==3) { sectors=16385;bytes=16385*512ULL; }\n  if(i==4) budget=0;\n  if(i==5) budget+=1ULL<<32;\n  if(i==6) first=~0ULL;\n  if(i==7) { sectors+=1ULL<<32;bytes+=(1ULL<<32)*512; }\n  u64 result=directory_device_snapshot_invoke(address,bytes,first,sectors,budget);\n  device_meta[10]++;\n  require(result==(u64)-22,18620+i);\n  require(device_zero((const volatile u8 *)0x5f0000,256),18640+i);\n  require(device_zero((const volatile u8 *)0x5e0000,36864),18660+i);\n  require(device_zero(directory_image,size),18680+i);\n }\n u64 result=directory_device_snapshot_invoke(0x4000000,size,0,count,1000000);\n device_meta[10]++;\n require(result==0,18700);\n device_meta[11]=1;device_meta[13]=read_cr3();\n __asm__ volatile(\"pushfq;popq %0\":\"=r\"(device_meta[15])::\"memory\");\n require(device_meta[12]==device_meta[13] && !(device_meta[15]&0x600),18701);\n device_meta[2]=1;\n emit(\"D327D:READY\\n\");return 0;\n}\n"
IO_ASM=".pushsection .text,\"ax\",@progbits\n.code64\n.global directory_device_e820_invoke\n.type directory_device_e820_invoke,@function\ndirectory_device_e820_invoke:\n pushq %rbp\n movq %rsp,%rbp\n pushq %rbx\n pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n subq $8,%rsp\n leaq device_admission_call(%rip),%r11\n movq %rdi,0(%r11)\n movq %rsi,8(%r11)\n movq %rdx,16(%r11)\n movq %rcx,24(%r11)\n movq %r8,32(%r11)\n movq %r9,40(%r11)\n movq $1,56(%r11)\n movq %rsp,72(%r11)\n pushfq\n popq %rax\n movq %rax,88(%r11)\n movq %cr3,%rax\n movq %rax,104(%r11)\n movq %rbx,120(%r11)\n movq %rbp,128(%r11)\n movq %r12,136(%r11)\n movq %r13,144(%r11)\n movq %r14,152(%r11)\n movq %r15,160(%r11)\n.global directory_device_e820_invoke_call,directory_device_e820_invoke_return\ndirectory_device_e820_invoke_call:\n call boot_native_e820\ndirectory_device_e820_invoke_return:\n movq %rax,%r10\n pushfq\n popq %r9\n leaq device_admission_call(%rip),%r11\n movq %r10,48(%r11)\n movq $1,64(%r11)\n movq %rsp,80(%r11)\n movq %r9,96(%r11)\n movq %cr3,%rax\n movq %rax,112(%r11)\n movq %rbx,168(%r11)\n movq %rbp,176(%r11)\n movq %r12,184(%r11)\n movq %r13,192(%r11)\n movq %r14,200(%r11)\n movq %r15,208(%r11)\n movq %r10,%rax\n addq $8,%rsp\n popq %r15\n popq %r14\n popq %r13\n popq %r12\n popq %rbx\n popq %rbp\n ret\n.size directory_device_e820_invoke,.-directory_device_e820_invoke\n.popsection\n.pushsection .text,\"ax\",@progbits\n.code64\n.global directory_device_snapshot_invoke\n.type directory_device_snapshot_invoke,@function\ndirectory_device_snapshot_invoke:\n pushq %rbp\n movq %rsp,%rbp\n pushq %rbx\n pushq %r12\n pushq %r13\n pushq %r14\n pushq %r15\n subq $8,%rsp\n movq device_meta+80(%rip),%r11\n shlq $8,%r11\n leaq device_calls(%rip),%rax\n addq %rax,%r11\n movq %rdi,0(%r11)\n movq %rsi,8(%r11)\n movq %rdx,16(%r11)\n movq %rcx,24(%r11)\n movq %r8,32(%r11)\n movq $0,40(%r11)\n movq $1,56(%r11)\n movq %rsp,72(%r11)\n pushfq\n popq %rax\n movq %rax,88(%r11)\n movq %cr3,%rax\n movq %rax,104(%r11)\n movq %rbx,120(%r11)\n movq %rbp,128(%r11)\n movq %r12,136(%r11)\n movq %r13,144(%r11)\n movq %r14,152(%r11)\n movq %r15,160(%r11)\n.global directory_device_snapshot_invoke_call,directory_device_snapshot_invoke_return\ndirectory_device_snapshot_invoke_call:\n call native_directory_workspace327_device_snapshot_v3\ndirectory_device_snapshot_invoke_return:\n movq %rax,%r10\n pushfq\n popq %r9\n movq device_meta+80(%rip),%r11\n shlq $8,%r11\n leaq device_calls(%rip),%rax\n addq %rax,%r11\n movq %r10,48(%r11)\n movq $1,64(%r11)\n movq %rsp,80(%r11)\n movq %r9,96(%r11)\n movq %cr3,%rax\n movq %rax,112(%r11)\n movq %rbx,168(%r11)\n movq %rbp,176(%r11)\n movq %r12,184(%r11)\n movq %r13,192(%r11)\n movq %r14,200(%r11)\n movq %r15,208(%r11)\n movq %r10,%rax\n addq $8,%rsp\n popq %r15\n popq %r14\n popq %r13\n popq %r12\n popq %rbx\n popq %rbp\n ret\n.size directory_device_snapshot_invoke,.-directory_device_snapshot_invoke\n.popsection\n"

def paths():
    return sorted(original.domain_plan.local_imports(
       set(matrix.paths())|set(producer.source_paths())|{ROOT/p for p in OWN}))

def c_source():
    raw=(ROOT/'tests/directory_workspace327_fd_cpl3_guest_v2.c').read_bytes()
    assert sha(raw)=='b97c022be5e8e27a2c23a81d9db39ac9ec354ce96b1f329e8d5019a780aa4574'
    source=matrix.replace_once(raw.decode(),matrix.PREFIX+'_lease.inc',PREFIX+'_lease.inc')
    return source+IO_C

def ld_source():
    source=(ROOT/'tests/directory_workspace327_fd_cpl3_guest_v2.ld').read_text()
    assert sha(source.encode())=='235a92875dd32465197a09bb3c2ea913e3d183e33317a91291383fc46bf0f861'
    return matrix.replace_once(source,'snapshot PT_LOAD FLAGS(4)','snapshot PT_LOAD FLAGS(6)')

def boot_source(inputs):
    source=matrix.boot_source(inputs)
    size=Path(inputs['directory_image']).stat().st_size
    assert 0<size<=0x800000 and size%512==0
    old=('.pushsection .directory_snapshot,"a"\n.balign 64\n'
      '.global directory_image,directory_image_end\ndirectory_image:\n.incbin '+
      json.dumps(str(inputs['directory_image']))+'\ndirectory_image_end:\n.popsection\n')
    new=('.pushsection .directory_snapshot,"aw",@nobits\n.balign 64\n'
      '.global directory_image,directory_image_end\ndirectory_image:\n.skip '+str(size)+
      '\ndirectory_image_end:\n.popsection\n')
    source=matrix.replace_once(source,old,new)
    source=matrix.replace_once(source,' guest_return:\n    movq $directory_stack_top,%rsp\n',
      ' guest_return:\n    movq $directory_stack_top,%rsp\n'
      '.global device_guest_call,device_guest_return\ndevice_guest_call:\n'
      '    call directory327_device_snapshot_v3\ndevice_guest_return:\n')
    return source+'\n'+IO_ASM

def boot_resource_contract():
    path=ROOT/'src/disk_boot_memory.hepta'
    functions=producer.author.functions(path.read_bytes())
    body=functions['boot_critical_ram'].decode()
    required=(
      '  v8:u64 = call(v0,v2,v7) {"function":"boot_e820_call"}\n',
      '  v15:u64 = call(v12,v13,v14) {"function":"boot_reservation_call"}\n',
      '  v20:u64 = const() {"value":6156288}\n'
      '  v21:u64 = const() {"value":6201344}\n'
      '  v22:u64 = int.sub.wrap(v21,v20)\n'
      '  v23:u64 = const() {"value":12}\n'
      '  v24:u64 = int.shr.checked(v22,v23)\n'
      '  v25:u64 = call(v19,v20,v24) {"function":"boot_e820_call"}\n',
      '  v32:u64 = call(v29,v30,v31) {"function":"boot_reservation_call"}\n',
      '  v37:u64 = const() {"value":6221824}\n'
      '  v38:u64 = const() {"value":6230016}\n'
      '  v39:u64 = int.sub.wrap(v38,v37)\n'
      '  v40:u64 = const() {"value":12}\n'
      '  v41:u64 = int.shr.checked(v39,v40)\n'
      '  v42:u64 = call(v36,v37,v41) {"function":"boot_e820_call"}\n',
      '  v49:u64 = call(v46,v47,v48) {"function":"boot_reservation_call"}\n')
    assert all(body.count(piece)==1 for piece in required)
    assert body.count('"function":"boot_e820_call"')==4
    assert body.count('"function":"boot_reservation_call"')==4
    return dict(source=identity(path),function='boot_critical_ram',
       complete_function_sha256=sha(body.encode()),unchanged_native_boot_graph=True,
       resident_admitted_from_actual_linked_bounds=True,
       original_dma_admission=[0x5df000,0x5ea000],
       original_context_admission=[0x5ef000,0x5f1000],
       retained_device_dma=[0x5e0000,0x5e9000],retained_device_context=[0x5f0000,0x5f0100],
       original_native_admission_and_reservation_preserved=True,
       additional_e820_calls_for_low_resources=0)

def source_contract():
    assert (ROOT/'tests'/str(PREFIX+'.c')).read_text()==c_source()
    assert (ROOT/'tests'/str(PREFIX+'.ld')).read_text()==ld_source()
    before=matrix.source_contract()
    abi=producer.source_binding()
    return dict(original_matrix=before,producer=abi,boot_resources=boot_resource_contract(),
      original_ten_cases_unchanged=True,original_thirty_objects_unchanged=True,
      additional_complete_kernel_objects=1,ordinary_object_capacity=24,
      initial_snapshot_is_nobits=True,snapshot_input_embedded_in_elf=False,
      middle_stop_before_directory_consumer=True,
      native_e820_admission_calls_per_guest=1,native_snapshot_calls_per_guest=9,
      pre_io_refusals_per_guest=8,dma_lifetime='retained through guest exit',
      failure_snapshot_published=False,reset_or_quiesce_claimed=False,
      c=identity(ROOT/'tests'/str(PREFIX+'.c')),linker=identity(ROOT/'tests'/str(PREFIX+'.ld')),
      io_c_sha256=sha(IO_C.encode()),io_assembly_sha256=sha(IO_ASM.encode()))

def graph(out,base,plan,entry_report,profiles,command):
    result=original.graph(out,base,plan,entry_report,profiles,command)
    assert len(result['rows'])==30
    built=producer.build(out/'device-producer',Path(base['compilers']['kernel']['path']).parent)
    src=Path(built['output'])/'subject.o';named=out/'device-snapshot-linked.o'
    command('rename-device-snapshot',['objcopy','--redefine-sym','f0='+DEVICE_ENTRY,src,named])
    original.cpl3.fd_guest.original.original_guest.native_binding(src.read_bytes(),named.read_bytes(),DEVICE_ENTRY)
    result['device_snapshot']=built
    result['rows'].append(dict(name='device_snapshot',original=identity(src),linked=identity(named),
       exports=[DEVICE_ENTRY],native_exports=['f0'],kind='kernel'))
    assert len(result['rows'])==31
    return result

def verify_graph(graph,base,plan,entry_report):
    assert len(graph['rows'])==31 and graph['rows'][-1]['name']=='device_snapshot'
    original.verify_graph(dict(graph,rows=graph['rows'][:-1]),base,plan,entry_report)
    producer.verify(graph['device_snapshot'])
    assert graph['device_snapshot']['compiler_binding']['compiler']['sha256']==base['compilers']['kernel']['sha256']
    row=graph['rows'][-1]
    assert row['exports']==[DEVICE_ENTRY] and row['native_exports']==['f0'] and row['kind']=='kernel'
    assert row['original']==identity(Path(graph['device_snapshot']['output'])/'subject.o')
    assert row['linked']==identity(row['linked']['path'])
    original.cpl3.fd_guest.original.original_guest.native_binding(
       Path(row['original']['path']).read_bytes(),Path(row['linked']['path']).read_bytes(),DEVICE_ENTRY)

def bind(graph,image):
    assert len(graph['rows'])==31 and graph['rows'][-1]['name']=='device_snapshot'
    result=original.bind(dict(graph,rows=graph['rows'][:-1]),image)
    row=graph['rows'][-1];obj=elf(Path(row['original']['path']).read_bytes())
    parsed=elf(Path(image).read_bytes());symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    text=parsed['sections']['.text'];native=obj['sections']['.text']
    start=symbols[DEVICE_ENTRY]-obj['symbols']['f0']['value']
    assert not any(s['type'] in (4,9) and s['size'] for s in obj['sections'].values())
    expected=native['data'];offset=start-text['address']
    assert offset>=0 and offset+len(expected)<=text['size']
    assert text['data'][offset:offset+len(expected)]==expected
    assert all(start+len(expected)<=r['start'] or r['end']<=start for r in result['objects'].values())
    result['objects']['device_snapshot']=dict(start=start,end=start+len(expected),bytes=len(expected),
       kind='kernel',original_sha256=sha(expected),linked_sha256=sha(expected),relocations=[],
       exports={DEVICE_ENTRY:symbols[DEVICE_ENTRY]})
    calls={}
    for prefix,target in (('directory_device_e820_invoke','boot_native_e820'),
                          ('directory_device_snapshot_invoke',DEVICE_ENTRY)):
        call,after=symbols[prefix+'_call'],symbols[prefix+'_return']
        at=call-text['address'];raw=text['data'][at:at+5]
        assert len(raw)==5 and raw[0]==0xe8 and after==call+5
        assert after+struct.unpack_from('<i',raw,1)[0]==symbols[target]
        calls[prefix]=dict(call=call,return_address=after,target=symbols[target],instruction=raw.hex())
    result.update(privileged_objects=8,device_call_sites=calls,
       complete_original_thirty_objects_preserved=True,additional_complete_device_objects=1)
    assert len(result['objects'])==31
    return result

def snapshot_layout(parsed,raw,case):
    assert parsed['kind']==2 and parsed['bits'] in (32,64)
    sec=parsed['sections']['.directory_snapshot'];size=len(case['image'])
    assert sec['address']==cases.SNAPSHOT_ADDRESS and sec['flags']==3 and sec['type']==8
    assert sec['data']==b'' and sec['size']==size and 0<size<=0x800000
    assert case['image'] not in raw,'filesystem snapshot payload must not be embedded in the linked ELF'
    symbols=parsed['symbols']
    assert symbols['directory_image']['value']==sec['address']
    assert symbols['directory_image_end']['value']==sec['address']+size
    assert symbols['resident_end']['value']<=0x5de000
    assert symbols['stack_top']['value']-symbols['stack_bottom']['value']==65536
    assert symbols['directory_stack_top']['value']-symbols['directory_stack_bottom']['value']==262144
    loads=parsed['segments']
    assert len(loads)==4 and all(r['type']==1 for r in loads)
    assert [r['flags'] for r in loads]==[5,6,6,6]
    for i,row in enumerate(loads):
        address,extent=row['address'],row['memory_bytes']
        assert row['physical']==address and extent>0
        assert row['file_bytes']<=extent and row['offset']+row['file_bytes']<=len(raw)
        align=row['alignment']
        assert type(align) is int and align>=64 and align&(align-1)==0
        assert row['offset']%align==address%align
        for prior in loads[:i]:
            assert prior['address']+prior['memory_bytes']<=address or address+extent<=prior['address']
        if i<3:assert 0x100000<=address<address+extent<=0x5de000
    low_end=max(r['address']+r['memory_bytes'] for r in loads[:3])
    assert (low_end+4095)&~4095==symbols['resident_end']['value']
    assert all(r['address']+r['memory_bytes']<=symbols['resident_end']['value'] for r in loads[:3])
    high=loads[-1]
    assert high['address']==high['physical']==0x4000000
    assert high['file_bytes']==0 and high['memory_bytes']==size
    for name,row in parsed['sections'].items():
        if not row['flags']&2 or not row['size']:continue
        address,extent=row['address'],row['size']
        parents=[r for r in loads if r['address']<=address and address+extent<=r['address']+r['memory_bytes']]
        assert len(parents)==1,(name,address,extent)
        if row['type']!=8:
            parent=parents[0]
            assert row['offset']-parent['offset']==address-parent['address']
            assert row['offset']+extent<=parent['offset']+parent['file_bytes']
        if name!='.directory_snapshot':assert address+extent<=0x5de000
    reservation=producer.author.reservation(size,symbols['resident_end']['value'],
       ((0xc01000,0x2000000),(0x2000000,0x4000000)))
    return dict(address=sec['address'],bytes=size,initial_sha256=sha(bytes(size)),
      source_disk_sha256=sha(case['image']),elf_bits=parsed['bits'],section_flags=sec['flags'],
      initial_zero_fill_only=True,embedded_snapshot_payload_bytes=0,
      loaded_segment=dict(high),load_segments=[dict(row) for row in loads],
      all_load_segments_disjoint=True,all_load_addresses_identity=True,reservation=reservation,
      original_resident_fence=0x5de000,original_stack_bytes=65536,cpl3_stack_bytes=262144,
      elf_snapshot_write_flag=True,hardware_readonly_snapshot_claimed=False,
      default_allocator_reservation_claimed=False,native_device_execution_qualified=False)

def _projection_functions():
    namespace=dict(vars(matrix));namespace.update(snapshot_layout=snapshot_layout)
    names=('snapshot_binding','_elf32_projection_inputs','load_projection_bytes',
           'verify_projection_bytes','projection_binding')
    for name in names:
        old=getattr(matrix,name)
        new=types.FunctionType(old.__code__,namespace,old.__name__,old.__defaults__,old.__closure__)
        new.__kwdefaults__=old.__kwdefaults__
        assert new.__code__ is old.__code__;namespace[name]=new
    return {name:namespace[name] for name in names}
globals().update(_projection_functions())

def projection_controls(raw,boot,snapshot,case):
    parsed,header=_elf32_projection_inputs(raw,case)
    text=parsed['sections']['.text'];segment=parsed['segments'][-1]
    ph=header[5];high=ph+96
    controls=(
      ('boot-includes-high-zero-fill','boot',44,'H',4),
      ('boot-uses-high-program-table','boot',28,'I',high),
      ('boot-entry-replaced','boot',24,'I',header[4]+1),
      ('boot-loaded-code-byte','boot',text['offset'],'B',boot[text['offset']]^1),
      ('snapshot-loads-low-segment','snapshot',28,'I',ph),
      ('snapshot-adds-load-record','snapshot',44,'H',2),
      ('snapshot-physical-alias','snapshot',high+12,'I',segment['physical']-4096),
      ('snapshot-supervisor-write-contract','snapshot',high+24,'I',4),
      ('snapshot-file-payload-injected','snapshot',high+16,'I',1),
      ('snapshot-memory-byte-added','snapshot',high+20,'I',segment['memory_bytes']+1),
      ('snapshot-file-offset-replaced','snapshot',high+4,'I',segment['offset']+1),
      ('snapshot-memory-byte-missing','snapshot',high+20,'I',segment['memory_bytes']-1),
      ('snapshot-entry-may-set-pc','snapshot',24,'I',header[4]),
      ('boot-omitted-source-file-byte','boot',len(boot)-1,'B',boot[-1]^1))
    verify_projection_bytes(raw,boot,snapshot,case);results=[]
    for name,target,offset,kind,value in controls:
        changed=bytearray(boot if target=='boot' else snapshot)
        struct.pack_into('<'+kind,changed,offset,value)
        try:verify_projection_bytes(raw,bytes(changed) if target=='boot' else boot,
             bytes(changed) if target=='snapshot' else snapshot,case)
        except (AssertionError,ValueError,KeyError,IndexError,struct.error):
            results.append(dict(name=name,status='DETECTED',semantic_reconstruction=True,
              outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    assert len(results)==14
    return results
