#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent archival replay; all evidence reads use the supplied callback.

Imports no original test/compiler/kernel implementation and performs no native
execution or guest boot. Retained execution counts are never increased.
"""
import gzip
import hashlib
import json
from pathlib import PurePosixPath
import re
import struct

MASK=(1<<64)-1
NX=1<<63
CODE,STACK,DATA,RSP=0x40000000,0x40002000,0x40004000,0x40002f40


def require(condition,message):
    if not condition:raise AssertionError(message)


def sha(data):return hashlib.sha256(data).hexdigest()
def words(*values):return struct.pack('<'+'Q'*len(values),*values)


def extent(data,offset,count,label):
    require(isinstance(offset,int) and isinstance(count,int)
            and 0<=offset<=len(data) and 0<=count<=len(data)-offset,'extent: '+label)
    return data[offset:offset+count]


def checked_read(read_bytes,row):
    raw=read_bytes(str(row['path']))
    require(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'identity: '+str(row['path']))
    return raw


def elf_image(raw,allow_bad_magic=False):
    """Direct ELF32/64 tables, with bounded extents and terminated strings."""
    require(len(raw)>=16 and (allow_bad_magic or raw[:4]==b'\x7fELF'),'ELF magic')
    require(raw[4] in (1,2) and raw[5:7]==b'\x01\x01','ELF encoding')
    bits=64 if raw[4]==2 else 32
    form='<HHIQQQIHHHHHH' if bits==64 else '<HHIIIIIHHHHHH'
    h=struct.unpack(form,extent(raw,16,struct.calcsize(form),'ELF header'))
    kind,machine,version,entry,phoff,shoff,flags,ehsize,phsize,phnum,shsize,shnum,shstr=h
    require(version==1 and ehsize==(64 if bits==64 else 52),'ELF header size/version')
    require(machine==(62 if bits==64 else 3),'ELF machine width')
    segments=[]
    if phnum:
        require(phsize==(56 if bits==64 else 32),'ELF program size')
        extent(raw,phoff,phnum*phsize,'ELF program table')
    for i in range(phnum):
        if bits==64:typ,rights,off,addr,phys,filesz,memsz,align=struct.unpack_from('<II6Q',raw,phoff+i*phsize)
        else:typ,off,addr,phys,filesz,memsz,rights,align=struct.unpack_from('<8I',raw,phoff+i*phsize)
        extent(raw,off,filesz,'ELF segment')
        require(filesz<=memsz and addr+memsz<=1<<bits,'ELF memory extent')
        segments.append(dict(type=typ,flags=rights,offset=off,address=addr,physical=phys,
                             file_bytes=filesz,memory_bytes=memsz,alignment=align))
    sections=[]
    if shnum:
        require(shsize==(64 if bits==64 else 40) and 0<shstr<shnum,'ELF section shape')
        extent(raw,shoff,shnum*shsize,'ELF section table')
    for i in range(shnum):
        row=struct.unpack_from('<IIQQQQIIQQ' if bits==64 else '<10I',raw,shoff+i*shsize)
        name,typ,rights,addr,off,size,link,info,align,entsize=row
        data=b'' if typ==8 else extent(raw,off,size,'ELF section')
        sections.append(dict(name_index=name,type=typ,flags=rights,address=addr,offset=off,
                             size=size,link=link,info=info,alignment=align,entsize=entsize,data=data,index=i))
    def string(table,at):
        require(0<=at<len(table),'ELF string offset')
        end=table.find(b'\0',at);require(end>=at,'ELF terminated string')
        return table[at:end].decode('ascii')
    if sections:
        names=sections[shstr]['data']
        for row in sections:row['name']=string(names,row['name_index'])
    symbols={};symbol_sections={}
    for table in sections:
        if table['type']!=2:continue
        require(table['entsize']==(24 if bits==64 else 16) and table['size']%table['entsize']==0
                and 0<=table['link']<len(sections),'ELF symbol table geometry')
        strings=sections[table['link']]['data']
        for at in range(0,table['size'],table['entsize']):
            if bits==64:name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',table['data'],at)
            else:name,value,size,info,other,section=struct.unpack_from('<IIIBBH',table['data'],at)
            label=string(strings,name)
            if label:
                require(label not in symbols or symbols[label]==value,'ambiguous ELF symbol: '+label)
                symbols[label]=value;symbol_sections[label]=section
    return dict(bits=bits,kind=kind,machine=machine,magic_valid=raw[:4]==b'\x7fELF',entry=entry,
                phoff=phoff,phentsize=phsize,phnum=phnum,segments=segments,
                sections={r['name']:r for r in sections},symbols=symbols,symbol_sections=symbol_sections,raw=raw)


def context_projection(before):
    require(len(before)==3,'context root count')
    policy,startup,context=before
    if list(map(len,before))!=[64,88,176]:return 1,before
    version,start,end,callback,base,top,allocation,reserved=struct.unpack('<8Q',policy)
    valid=(version==1 and reserved==0 and start==0x100000 and start<end<=0x3ff000 and end%4096==0
        and start<=callback<end and start<=base<top<=end and top-base==262144 and base%16==top%16==0
        and start<=allocation<=end-176 and allocation%16==0 and (allocation+176<=base or top<=allocation)
        and not base<=callback<top and not allocation<=callback<allocation+176)
    if not valid:return 2,before
    values=struct.unpack('<11Q',startup);entry=values[0]
    if not CODE<=entry<CODE+4096 or values!=(entry,64,56,2,STACK,entry,CODE+64,56,2,RSP,192):return 3,before
    if any(context):return 4,before
    return 0,[policy,startup,words(callback,top)+bytes(120)+words(entry,0x43,0x202,RSP,0x3b)]


def replay_host(report,report_path,read_bytes):
    root=PurePosixPath(report_path).parent
    compressed=read_bytes(str(root/'calls.jsonl.gz'))
    rows=[json.loads(line) for line in gzip.decompress(compressed).splitlines()]
    require(len(rows)==len(report['cases']),'host trace/report count')
    counts={i:0 for i in range(5)};compared=0;publication=None
    for ordinal,(row,summary) in enumerate(zip(rows,report['cases'])):
        label='host '+str(ordinal)
        for key in ('label','status','lengths','input_sha256','output_sha256'):
            require(row[key]==summary[key],label+' summary/'+key)
        before,after=([bytes.fromhex(x) for x in row[key]] for key in ('before_hex','after_hex'))
        require(list(map(len,before))==list(map(len,after))==row['lengths'],label+' lengths')
        require(list(map(sha,before))==row['input_sha256'] and list(map(sha,after))==row['output_sha256'],label+' hashes')
        ranges=row['allocation_ranges']
        require(len(ranges)==3 and ranges==sorted(ranges) and all(0<a<b for a,b in ranges)
                and all(a[1]<=b[0] for a,b in zip(ranges,ranges[1:])),label+' disjoint allocations')
        require(sorted(b-a for a,b in ranges)==sorted(len(v)+64 for v in before),label+' guarded allocation lengths')
        status,expected=context_projection(before)
        require(row['status']==status and after==expected,label+' independent status/roots')
        require(after[:2]==before[:2] and (status==0 or after==before),label+' readonly/refusal preservation')
        counts[status]+=1;compared+=sum(map(len,after))
        if row['label']=='initial-publication':
            require(publication is None and status==0,'unique canonical publication');publication=(before,after)
    require((len(rows),counts[0],len(rows)-counts[0],compared)==
            (report['native_calls'],report['accepted_calls'],report['refusal_calls'],report['complete_root_bytes_compared']),'host aggregate')
    require((len(rows),counts[0],compared)==(1031,259,337843),'selected host totals')
    protected_bytes=0
    for row in report['protected_cases']:
        before,after=([bytes.fromhex(x) for x in row[key]] for key in ('before_hex','after_hex'))
        status,expected=context_projection(before)
        require(row['status']==status and after==expected and row['exit_status']==0
                and row['exact_root_end_guard_pages'],'protected context '+row['label'])
        protected_bytes+=sum(map(len,after))
    require(len(report['protected_cases'])==report['protected_native_calls']==5
            and {r['status'] for r in report['protected_cases']}==set(range(5)),'protected coverage')
    require(publication is not None,'canonical control inputs')
    source=read_bytes(str(root/'inputs/src/disk_init_user_context.hepta'))
    source_id=report['source_inputs']['src/disk_init_user_context.hepta']
    require(sha(source)==source_id['sha256'] and len(source)==source_id['bytes'],'retained host source')
    controls=[]
    for row in report['compiled_controls']:
        before=list(publication[0]);expected_context=publication[1][2]
        if row['name']=='wrong-user-cs':
            old=b'  cs:u64 = const() {"value":67}';new=b'  cs:u64 = const() {"value":35}'
            altered=bytearray(expected_context);struct.pack_into('<Q',altered,144,35)
            observed_context,desired=bytes(altered),0
        elif row['name']=='skip-startup-binding':
            old=b'  bound:bool = call(s1) {"function":"context_startup_valid"}'
            new=b'  bound:bool = const() {"value":true}'
            startup=bytearray(before[1]);struct.pack_into('<Q',startup,40,CODE+257);before[1]=bytes(startup)
            desired,expected=context_projection(before);require(desired==3,'independent startup control')
            expected_context,observed_context=expected[2],publication[1][2]
        else:raise AssertionError('unexpected compiled control')
        require(source.count(old)==1,'one source mutation')
        build=json.loads(checked_read(read_bytes,row['native_build']));native=build['native']
        candidate=read_bytes(str(PurePosixPath(row['native_build']['path']).parent/'user-context.hepta'))
        require(candidate==source.replace(old,new,1) and sha(candidate)==native['source_sha256']==build['selected_source_sha256'],'exact compiled control source')
        obj=read_bytes(native['path']);linked=checked_read(read_bytes,build['linked'])
        require(sha(obj)==native['object_sha256'],'compiled control object hash')
        text=elf_image(obj)['sections']['.text']['data']
        require(text==elf_image(linked)['sections']['.text']['data'] and sha(text)==native['text_sha256']
                and len(text)==native['text_bytes'],'compiled control complete text')
        require(row['status']=='REJECTED' and row['expected_status']==desired and row['observed_status']==0
                and row['expected_context_sha256']==sha(expected_context) and row['observed_context_sha256']==sha(observed_context)
                and (desired!=0 or expected_context!=observed_context),'compiled control result hashes')
        controls.append(dict(name=row['name'],expected_status=desired,observed_status=0,
                             exact_source_mutation_bound=True,full_native_text_bound=True,observed_output_available_as_hash_only=True))
    require(len(controls)==report['compiled_control_calls']==2,'compiled control count')
    return dict(status='PASS',records=len(rows),accepted=counts[0],refused=len(rows)-counts[0],
        status_counts={str(k):v for k,v in counts.items()},complete_root_bytes_recompared=compared,
        guarded_allocation_intervals_rechecked=len(rows)*3,trace_sha256=sha(compressed),
        protected_records_replayed=5,protected_root_bytes_recompared=protected_bytes,protection_not_reexecuted=True,
        compiled_controls_replayed=2,compiled_controls=controls,native_calls_added_by_archival_readback=0)


def cpu_state(text):
    """Tokenization independent of the production parser's regexes."""
    selected={name:[] for name in ('IDT','GDT','TR')}
    for line in text.splitlines():
        match=re.match(r'^(IDT|GDT|TR)[ \t]*=',line,re.I)
        if match:selected[match.group(1).upper()].append(line[match.end():].strip(' \t').split())
    result={}
    for name,prefix in (('IDT','idtr'),('GDT','gdtr'),('TR','tr')):
        require(len(selected[name])==1,'unique raw CPU '+name)
        fields=selected[name][0];count=4 if name=='TR' else 2
        require(len(fields)>=count if name=='TR' else len(fields)==count,'CPU field count '+name)
        require(all(re.fullmatch('[0-9a-fA-F]+',v) and len(v)<=16 for v in fields[:count]),'CPU hex fields '+name)
        keys=('selector','base','limit','flags') if name=='TR' else ('base','limit')
        result.update({prefix+'_'+k:int(v,16) for k,v in zip(keys,fields[:count])})
    for name in ('rax','rbx','rcx','rdx','rsi','rdi','rbp','rsp','r8','r9','r10','r11','r12','r13','r14','r15',
                 'rip','cr0','cr2','cr3','cr4','efer','rfl','cs','ss','ds','es','fs','gs','cpl','hlt','smm'):
        matches=re.findall(r'\b'+name+r'[ \t]*=[ \t]*([0-9a-f]+)',text,re.I)
        require(len(matches)==1,'unique CPU scalar '+name)
        result[name]=int(matches[0],10 if name in ('cpl','hlt','smm') else 16)
    return result


def cpu_snapshot(machine,read_bytes):
    snapshot=checked_read(read_bytes,machine['cpu_registers_snapshot'])
    root=PurePosixPath(machine['cpu_registers_snapshot']['path']).parent
    log=read_bytes(str(root/'qmp.jsonl'));rows=[json.loads(x) for x in log.splitlines()]
    requests,responses={},{}
    for index,row in enumerate(rows):
        value=row['value']
        if row['kind']=='request':
            require(value['id'] not in requests,'unique QMP request');requests[value['id']]=(index,value)
        elif row['kind']=='response' and 'id' in value:
            require(value['id'] not in responses,'unique QMP response');responses[value['id']]=(index,value)
    require(set(requests)==set(responses),'all QMP responses retained')
    for number,(index,request) in requests.items():
        ri,response=responses[number]
        require(index<ri and 'return' in response and 'error' not in response,'QMP pair')
    queries=[(i,n) for n,(i,r) in requests.items() if r['execute']=='human-monitor-command'
             and r.get('arguments',{}).get('command-line')=='info registers']
    require(queries,'QMP register query')
    qi,query_id=max(queries);ri,response=responses[query_id];wire=response['return']
    require(isinstance(wire,str) and wire.encode()==snapshot,'raw QMP bytes equal retained CPU snapshot')
    require(any(i<qi and r['execute']=='stop' for i,r in requests.values()),'QMP stop before snapshot')
    require(not any(i>qi and r['execute']=='cont' for i,r in requests.values()),'no resumed CPU between snapshot/dumps')
    statuses=[responses[n][1]['return'] for n,(i,r) in requests.items() if i>ri and r['execute']=='query-status']
    require(statuses and all(r['running'] is False for r in statuses),'same stopped dump session')
    for dump in machine['dumps'].values():
        command='pmemsave 0x%x %d "%s"'%(dump['address'],dump['bytes'],dump['file']['path'])
        require(sum(i>ri and r.get('arguments',{}).get('command-line')==command for i,r in requests.values())==1,'bound QMP memory dump')
    actual=cpu_state(wire);require(actual==machine['cpu'],'all parsed actual CPU fields')
    return actual,dict(request_id=query_id,retained_register_requests=len(queries),raw_snapshot_sha256=sha(snapshot),
        qmp_log_sha256=sha(log),raw_bytes=len(snapshot),CRLF_pairs=wire.count('\r\n'),
        bare_LF=wire.count('\n')-wire.count('\r\n'),byte_identical_to_final_QMP_response=True,
        same_stopped_session_as_memory_dumps=True)


def cpu_parser_controls(text):
    """Check this archival parser against the concrete raw-wire failure class."""
    expected=cpu_state(text);accepted=0;rejected=0
    logical=text.splitlines()
    for newline in ('\r\n','\n','\r'):
        candidate=newline.join(logical)+newline
        require(cpu_state(candidate)==expected,'archive parser newline equivalence');accepted+=1
        for name in ('IDT','GDT','TR'):
            line,=[v for v in logical if re.match('^'+name+r'[ \t]*=',v)]
            prefix,body=line.split('=',1);fields=body.split()
            variants=(candidate.replace(line+newline,''),candidate+line+newline,
                candidate.replace(line,prefix+'= '+fields[0]+newline+' '.join(fields[1:])),
                candidate.replace(line,prefix+'= '+' '.join(fields[1:])))
            for bad in variants:
                try:cpu_state(bad)
                except AssertionError:rejected+=1
                else:raise AssertionError('archival CPU parser accepted missing/duplicate/split/incomplete record')
    return dict(status='PASS',accepted_newline_variants=accepted,rejected_malformed_records=rejected,
                tested_parser='this independent archive observer',native_execution_added=0)


def descriptor_state(get,s,entered):
    request=words(1,s['__kernel_start'],s['__kernel_end'],s['gdt'],s['idt'],s['tss'],s['fault_stack'],s['fault_top'],
                  *(s['trap_'+str(i)] for i in range(256)))
    require(get('descriptor_request',2112)==request,'full descriptor request')
    require(get('descriptor_state',16)==words(1,0),'descriptor call state')
    table=bytearray(4200)
    for i in range(256):
        target=s['trap_'+str(i)]
        struct.pack_into('<HHBBHII',table,i*16,target&65535,0x18,1,0x8e,target>>16&65535,target>>32,0)
    struct.pack_into('<Q',table,4100,s['fault_top']);struct.pack_into('<Q',table,4132,s['fault_top'])
    struct.pack_into('<H',table,4198,104);require(get('idt',4200)==table,'full IDT/TSS')
    tss=s['tss'];wanted=[0,0x00af9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff,
        103|(tss&0xffffff)<<16|0x8b<<40|(tss>>24&255)<<56,tss>>32,0,0x00cff2000000ffff,0x00affa000000ffff]
    actual=list(struct.unpack('<9Q',get('gdt',72)))
    for i in ((1,2,3,7,8) if entered else (1,2,3)):actual[i]&=~(1<<40)
    require(actual==wanted,'GDT; only allowed Accessed bits masked')
    require(get('fault_record',256)==bytes(256),'no trap record')
    return dict(request_sha256=sha(request),all256_gates_reconstructed=True,complete_table_bytes=4272,
                request_bytes=2112,call_state_bytes=16,exact_busy_tss_type=0x8b)


def paging_state(get,s,admitted,cpu,diagnostic):
    names=('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt')
    require(all(s[n]==s['pml4']+i*4096 for i,n in enumerate(names)),'table adjacency')
    raw=get('pml4',24576);actual=struct.unpack('<3072Q',raw);wanted=[0]*3072
    wanted[0]=s['pdpt']|7;wanted[256]=s['pdpt']|3;wanted[512]=s['kernel_pd']|7
    for i in range(512):wanted[1024+i]=(i<<21)|0x83
    if admitted:
        wanted[513]=s['user_pd']|7;wanted[1027]=s['copy_pt']|7
        wanted[1536]=s['user_first']|NX|7;wanted[1537]=s['user_second']|NX|7
        wanted[2047]=0x7ff000|NX|3;wanted[2048]=s['user_pt']|7
        wanted[2560]=s['user_page']|5;wanted[2562]=s['user_stack']|NX|7
        for i in range(4):wanted[2564+i]=(s['user_data']+i*4096)|NX|7
    for i,v in enumerate(wanted):
        leaf=(1024<=i<1536 and bool(v&128)) or 1536<=i<2048 or 2560<=i<3072
        ignored=(0x60 if leaf else 0x20) if v&1 else 0
        require(actual[i]&~ignored==v,'page entry '+str(i))
    tables={s[n]:actual[i*512:(i+1)*512] for i,n in enumerate(names)}
    def walk(address):
        pointer,user,writable,nx=s['pml4'],True,True,False
        for level,shift in enumerate((39,30,21,12)):
            require(pointer in tables,'page walk owned pointer');v=tables[pointer][address>>shift&511]
            if not v&1:return None
            user&=bool(v&4);writable&=bool(v&2);nx|=bool(v&NX)
            if level==2 and v&128:return ((v&0x000fffffffe00000)+(address&0x1fffff),user,writable,not nx)
            pointer=v&0x000ffffffffff000
        return (pointer+(address&4095),user,writable,not nx)
    mappings=[]
    if admitted:
        regions=[(CODE,s['user_page'],False,True),(STACK,s['user_stack'],True,False),
                 (0x600000,s['user_first'],True,False),(0x601000,s['user_second'],True,False)]
        regions += [(DATA+i*4096,s['user_data']+i*4096,True,False) for i in range(4)]
        for va,pa,w,x in regions:
            require(walk(va)==(pa,True,w,x) and walk(va+4095)==(pa+4095,True,w,x),'user mapping')
            mappings.append(dict(virtual=va,physical=pa,writable=w,executable=x))
        require(walk(DATA+16384) is None and walk(0x602000) is None,'unmapped tails')
    else:
        require(not any(actual[1536:]) and actual[513]==0,'unpublished user tables')
        require(all(walk(a) is None for a in (CODE,STACK,DATA)),'no aliases on refusal')
    require(walk(CODE+4096) is None and walk(STACK+4096) is None,'unmapped guard pages')
    for left,right in ((0x100000,0x3ff000),(0x3ff000,0x40a000),(0x4ff000,0x501000),(0x7ff000,0xc01000)):
        for address in range(left,right,4096):
            value=walk(address);require(value is not None and value[0]==address and not value[1],'private supervisor map')
    high=walk(0xffff800000000000+s['native_syscall_capture'])
    require(high is not None and high[0]==s['native_syscall_capture'] and not high[1] and high[3],'capture high alias')
    request=words(1,s['__kernel_start'],s['__kernel_end'],s['pml4'],s['user_page'],s['user_data'],s['user_stack'],s['user_first'])
    receipt=words(1,s['pml4'],12,1) if admitted else bytes(32)
    require(get('paging_request',64)==request and get('paging_receipt',32)==receipt,'paging request/receipt')
    require(diagnostic[30:32]==(int(admitted),0) and cpu['cr3']==s['pml4'],'paging calls/status/CR3')
    return dict(table_bytes=24576,entries_recompared=3072,raw_sha256=sha(raw),all_absent_bits_compared=True,
        present_nonleaf_ignored_mask=0x20,present_leaf_ignored_mask=0x60,native_calls=int(admitted),
        user_mappings=mappings,request_bytes=64,receipt_bytes=32,actual_cr3=cpu['cr3'],high_capture_alias_verified=True)


def program_state(raw):
    p=elf_image(raw,True)
    require(p['bits']==64 and p['phoff']==64 and p['phentsize']==56 and p['phnum']==2 and p['kind'] in (2,3),'program ELF shape')
    loads=p['segments'];require(len(loads)==2 and all(r['type']==1 for r in loads),'program loads')
    for r,a,n,f,o in ((loads[0],CODE,4096,5,0),(loads[1],DATA,16384,6,4096)):
        require((r['address'],r['memory_bytes'],r['flags'],r['offset'])==(a,n,f,o)
                and r['file_bytes']<=n and r['alignment']==4096,'program geometry')
    require(loads[1]['file_bytes']==256 and CODE<=p['entry']<CODE+loads[0]['file_bytes'],'program entry/data')
    p['generic_admitted']=p['magic_valid'];p['fixed_admitted']=p['magic_valid'] and p['kind']==2
    return p


def observe_guests(reports,runtime,kernel,read_bytes):
    s=kernel['symbols'];start,end=s['__kernel_start'],s['__kernel_end']
    require(start==0x100000 and end%4096==0 and start<end<0x3ff000,'kernel physical range')
    require(s['idt_ptr']%16==0 and s['user_context']%16==0,'activation/context alignment')
    for left,right,d in (('idt','tss',4096),('user_context','gs_descriptor',0),('user_context','initial_frame',16),
        ('user_context','user_context_end',176),('startup','load_reply',0),('startup','stack_request',32),
        ('startup','stack_receipt',72),('startup','startup_end',88),('user_page','user_data',4096),
        ('user_first','user_second',4096),('syscall_stack','syscall_top',262144),('fault_stack','fault_top',16384)):
        require(s[right]==s[left]+d,'ELF root adjacency '+left+'/'+right)
    roots=runtime['physical_binding']['resident_roots']
    require(roots==sorted(roots,key=lambda r:r['start']) and all(a['end']<=b['start'] for a,b in zip(roots,roots[1:])),'disjoint roots')
    for r in roots:
        require(r['start']==s[r['name']] and r['end']==r['start']+r['bytes'],'root ELF symbols')
        owners=[p for p in kernel['segments'] if p['type']==1 and p['physical']<=r['start']<r['end']<=p['physical']+p['memory_bytes']]
        require(len(owners)==1 and owners[0]['flags']==(5 if r['kind']=='readonly' else 6),'root segment ownership')
    text=kernel['sections']['.text']
    for label in ('syscall_callback',*(f'trap_{i}' for i in range(256))):
        require(text['address']<=s[label]<text['address']+text['size'],'callback/trap executable provenance')
    wanted_cpu=dict(idtr_base=s['idt'],idtr_limit=4095,gdtr_base=s['gdt'],gdtr_limit=71,
                    tr_selector=32,tr_base=s['tss'],tr_limit=103,tr_flags=0x8900)
    results=[]
    for cohort in ('runtime-guest','readonly-guest','process-guest'):
        for case in reports[cohort]['results']:
            name=case.get('name',case.get('case',{}).get('name'));require(case['status']=='PASS','selected guest')
            machine,obs=case['machine'],case['observations'];cpu,qmp=cpu_snapshot(machine,read_bytes)
            require({k:cpu[k] for k in wanted_cpu}==wanted_cpu,'hardware IDTR/GDTR/TR')
            dump=machine['dumps']['kernel-memory'];memory=checked_read(read_bytes,dump['file'])
            require(dump['address']==start and dump['bytes']==len(memory)==end-start,'complete kernel dump')
            def at(address,size):return extent(memory,address-start,size,'guest '+name)
            def get(label,size):return at(s[label],size)
            diag=struct.unpack('<32Q',get('runtime_state',256))
            require(diag[:2]==(int.from_bytes(b'HDKINIT1','little'),1),'diagnostic version')
            admitted=diag[17]==0;require(diag[16]==1 and diag[18]==int(admitted),'memory call state')
            loaded=diag[2] in (11,16) and diag[15]==0
            require(diag[3]==0 if loaded else diag[15]==1,'actual load/stop status')
            program=case['program'];image=checked_read(read_bytes,program);p=program_state(image)
            require(p['entry']==program['entry'],'ELF-derived entry')
            metadata=admitted and diag[9]==1 and p['generic_admitted']
            require(not loaded or metadata and p['fixed_admitted'],'context after ELF admission')
            if loaded:
                require(diag[10:14]==(5,5,1,1) and diag[21:23]==(p['entry'],RSP),'load stage order')
                require((cohort=='process-guest')==(diag[2]==16),'normal/process phase')
            else:
                require(diag[10:14]==(0,0,0,0) and diag[21:23]==(0,0),'no subsequent load stage')
                if diag[2]==1:require(not admitted and diag[3]==diag[17] and diag[3] in ((-12)&MASK,(-16)&MASK),'memory refusal')
                elif diag[2]==4:require(admitted and diag[3]==((-2)&MASK) and diag[9]==0,'import refusal')
                elif diag[2]==7:
                    require(admitted and diag[9]==1 and ((not p['magic_valid'] and diag[3]==2)
                        or (p['kind']==3 and p['magic_valid'] and diag[3]==((-8)&MASK))),'ELF/fixed-layout refusal')
                else:raise AssertionError('unexpected refusal phase')
            activation=get('activation_state',32);idtr=get('idt_ptr',10);gdtr=get('gdt_ptr',10)
            require(activation==words(1,0,1,0) and idtr==struct.pack('<HQ',4095,s['idt'])
                    and gdtr==struct.pack('<HQ',71,s['gdt']),'activation counts/status/operands')
            r=obs['native_descriptor_activation']
            require(r['state_hex']==activation.hex() and r['state_sha256']==sha(activation)
                    and r['hardware_readback']['actual_cpu_state']==wanted_cpu
                    and r['idtr_operand_hex']==idtr.hex() and r['gdtr_operand_hex']==gdtr.hex(),'activation report/raw binding')
            request=words(1,start,end,s['syscall_callback'],s['syscall_stack'],s['syscall_top'],s['user_context'],0)
            startup=words(p['entry'],p['phoff'],p['phentsize'],p['phnum']) if metadata else bytes(32)
            startup+=words(STACK,p['entry'],CODE+p['phoff'],p['phentsize'],p['phnum'],RSP,192) if loaded else bytes(56)
            context=(words(s['syscall_callback'],s['syscall_top'])+bytes(120)+words(p['entry'],0x43,0x202,RSP,0x3b)) if loaded else bytes(176)
            state=words(int(loaded),0)
            require(get('user_context_request',64)==request and get('startup',88)==startup
                    and get('user_context',176)==context and get('user_context_state',16)==state,'full context roots')
            if loaded:
                code,projected=context_projection([request,startup,bytes(176)])
                require(code==0 and projected[2]==context,'guest context independent contract')
            r=obs['native_user_context']
            for label,raw in (('request',request),('startup',startup),('context',context),('state',state)):
                require(r[label+'_hex']==raw.hex() and r[label+'_sha256']==sha(raw),'context report/raw '+label)
            require(r['native_calls']==int(loaded) and r['native_status']==0 and r['generic_elf_metadata_admitted']==metadata,'context stages/calls')
            descriptors=descriptor_state(get,s,loaded);paging=paging_state(get,s,admitted,cpu,diag)
            work=bytes(488)
            if loaded:
                plans=[]
                for index,page in ((0,0),(1,0),(1,1),(1,2),(1,3)):
                    part=p['segments'][index];plans.append(words(part['offset'],part['file_bytes'],part['memory_bytes'],part['address']&4095,page))
                work=words(0,0,1,0,1,1,1,2,1,3)+b''.join(plans)+bytes(40)+(b'\xa5'+bytes(15))*5+bytes(40)+words(1,3,5,5,5,0)
            require(len(work)==488 and get('elf_page_work',488)==work and get('elf_pages_state',16)==state,'full ELF coordinator state')
            require(obs['native_elf_pages']['work_sha256']==sha(work),'ELF work report/raw')
            readonly_bytes=0
            for part in kernel['segments']:
                if part['type']==1 and part['flags']==5:
                    original=extent(kernel['raw'],part['offset'],part['file_bytes'],'runtime readonly segment')
                    require(at(part['physical'],len(original))==original,'full loaded runtime readonly text/data');readonly_bytes+=len(original)
            if loaded:
                size=p['segments'][0]['file_bytes']
                require(get('user_page',4096)==image[:size]+bytes(4096-size),'full loaded code page')
                require(get('user_data',256)==image[4096:4352],'retained initial data prefix')
                stack=bytearray(4096)
                stack[3904:4032]=words(1,STACK+4032,0,0,3,CODE+p['phoff'],4,p['phentsize'],5,p['phnum'],6,4096,9,p['entry'],0,0)
                stack[4032:4042]=b'/bin/init\0';struct.pack_into('<Q',stack,3896,0x202)
                require(get('user_stack',4096)==stack,'full stack plus observed user pushf slot')
            else:
                for label,size in (('user_page',4096),('user_data',16384),('user_stack',4096)):
                    require(get(label,size)==bytes(size),'unpublished '+label)
            require(get('user_second',4096)==bytes(4096),'untouched adjacent copy page')
            results.append(dict(cohort=cohort,name=name,status='PASS',loaded=loaded,memory_admitted=admitted,
                metadata_admitted_before_fixed_refusal=metadata and not loaded,raw_kernel_memory_sha256=sha(memory),
                actual_cpu_tables=wanted_cpu,qmp=qmp,descriptor_tables=descriptors,activation_state_hex=activation.hex(),
                activation_state_bytes_recompared=32,descriptor_operands_bytes_recompared=20,
                context_request_hex=request.hex(),startup_hex=startup.hex(),context_hex=context.hex(),context_state_hex=state.hex(),
                context_roots_bytes_recompared=344,native_user_context_calls=int(loaded),elf_work_state_bytes_recompared=504,
                paging=paging,complete_runtime_readonly_bytes_recompared=readonly_bytes,
                complete_user_code_and_stack_recompared=True,user_data_bytes_recompared=256 if loaded else 16384))
    require(len(results)==sum(reports[n]['boots'] for n in ('runtime-guest','readonly-guest','process-guest')),'guest report totals')
    require(len(results)==30 and sum(r['loaded'] for r in results)==14 and sum(r['memory_admitted'] for r in results)==26,'selected guest totals')
    return dict(status='PASS',boots_replayed=30,actual_activation_pairs=30,context_publications=14,
        context_publication_suppressed=16,metadata_published_before_fixed_refusal=4,paging_publications=26,
        context_root_bytes_recompared=344*30,activation_bytes_recompared=52*30,descriptor_bytes_recompared=6400*30,
        elf_work_state_bytes_recompared=504*30,paging_table_bytes_recompared=24576*30,results=results,
        guest_boots_added_by_archival_readback=0)


def replay(reports,read_bytes,report_paths):
    """Deterministic result; callback may resolve only archived original paths."""
    for name,report in reports.items():
        require(json.loads(read_bytes(str(report_paths[name])))==report,'report reread '+name)
    runtime=reports['runtime']
    require(runtime['status']=='BUILT' and runtime['runtime_qualified'] is False,'runtime build-only status')
    for name in ('context-host','runtime-guest','readonly-guest','process-guest'):
        require(reports[name]['status']=='PASS','qualified selected report '+name)
        require(reports[name]['runtime_report']['path']==str(report_paths['runtime']),'same immutable runtime report')
        checked_read(read_bytes,reports[name]['runtime_report'])
    images={name:elf_image(checked_read(read_bytes,runtime['executable'][name])) for name in ('linked','image')}
    require((images['linked']['bits'],images['image']['bits'])==(64,32),'actual ELF widths')
    symbols=images['linked']['symbols']
    require(symbols==runtime['physical_binding']['symbols'],'independent complete ELF64/report symbol map')
    expected32=dict(symbols);truncated_constants=[]
    for name,value in symbols.items():
        if value>=1<<32:
            require(images['linked']['symbol_sections'][name]==images['image']['symbol_sections'][name]==0xfff1,
                    'only absolute constants may truncate in ELF32 conversion')
            expected32[name]=value&0xffffffff;truncated_constants.append(name)
    require(expected32==images['image']['symbols'],'independent complete ELF32 symbol map')
    for name,section in images['linked']['sections'].items():
        if section['flags']&2:
            other=images['image']['sections'][name]
            require(tuple(section[k] for k in ('address','size','flags','type','data'))==
                    tuple(other[k] for k in ('address','size','flags','type','data')),'converted allocated section '+name)
    host=replay_host(reports['context-host'],report_paths['context-host'],read_bytes)
    guests=observe_guests(reports,runtime,images['linked'],read_bytes)
    first=reports['runtime-guest']['results'][0]['machine']['cpu_registers_snapshot']
    parser_controls=cpu_parser_controls(checked_read(read_bytes,first).decode('utf-8'))
    return dict(schema='heptakernel.disk-init-activation-context-independent-replay.v1',status='PASS',
        original_test_code_imported=False,kernel_code_executed=False,every_evidence_read_via_callback=True,
        runtime_image_sha256=runtime['executable']['image']['sha256'],complete_runtime_symbol_maps_compared=len(symbols),
        actual_ELF_widths=[64,32],ELF32_absolute_constant_truncations=sorted(truncated_constants),host=host,guests=guests,
        independent_parser_controls=parser_controls,
        supporting_reports_reread=sorted(n for n in reports if n not in ('runtime','context-host','runtime-guest','readonly-guest','process-guest')),
        new_native_calls=0,new_guest_executions=0,full_linux_acceptance='HOLD',
        limits=['Archival replay does not reexecute compiler, host functions, QEMU or guard-page protection.',
                'Protected child results are retained status/byte records; compiled-control outputs are retained hashes.',
                'Memory admission is bound to raw counters; this replay does not rerun the complete E820 admission model.',
                'Initial code and stack are reconstructed; changed user-data and syscall/VFS histories remain in original qualification evidence.',
                'Captured activation does not qualify general interrupt delivery, SMP, scheduling or arbitrary process memory.'])
