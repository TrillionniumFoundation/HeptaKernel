#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute and independently observe a second native owner task generation."""
from __future__ import annotations
import argparse,hashlib,json,re,socket,struct,subprocess,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import x86_owner_task_generation_v8 as v8
v7=v8.v7
require,identity,read,write=v7.require,v7.identity,v7.read,v7.write
SCHEMA='heptakernel.owner-task-generation.v8'
COMPILER_SHA256='b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'

def toolrun(command,folder,name,**kwargs):return v7.v6.run(command,folder,name,**kwargs)
def symbols(path):
    rows=subprocess.check_output(['nm','-an',str(path)],text=True)
    return {s[2]:int(s[0],16) for r in rows.splitlines() if len(s:=r.split())==3 and re.fullmatch('[0-9a-fA-F]+',s[0])}
def loads(path):
    raw=Path(path).read_bytes();require(raw[:5]==b'\x7fELF\x02','Expected ELF64 image')
    phoff=struct.unpack_from('<Q',raw,32)[0];size,count=struct.unpack_from('<HH',raw,54)
    result=[]
    for i in range(count):
        typ,flags,offset,va,pa,filesz,memsz,align=struct.unpack_from('<IIQQQQQQ',raw,phoff+i*size)
        if typ==1:result.append(dict(flags=flags,offset=offset,address=pa,filesz=filesz,memsz=memsz))
    return result

def build(case,folder,base,compiler,attempts):
    folder.mkdir();v7.v5.configure(ROOT)
    tools=base['tools'];source=(ROOT/v8.SOURCE).read_bytes()
    owner=v7.v6.repeated_native(source,compiler,folder/'owner',attempts,v8.aliases(),tools)
    original=v7.v5.MODULES['test_x86_owner_current_frame_qemu']
    _,old,oldexports=original.native_object(read(base['builds'][0]['providers']['owner']['object']))
    _,new,newexports=original.native_object(read(owner['object']))
    prefix=min(x['value'] for x in oldexports.values())
    require(new['data'][:prefix]==old['data'][:prefix],'Complete v7 private body changed')
    relocated=folder/'owner-located.o'
    relocation=toolrun(['objcopy','--rename-section','.text=.owner_code,alloc,load,readonly,code,contents',owner['object']['path'],relocated],folder,'section')
    fixture=folder/'observer.S';fixture.write_text(v8.fixture_text(ROOT,case))
    obj=folder/'observer.o';guest=folder/'guest.elf';image=folder/'guest32.elf'
    providers={k:base['shared_providers'][k]['object'] for k in ('schedule','restore','irq')}
    for row in providers.values():read(row)
    commands=[toolrun(['cc','-m64','-c','-nostdlib','-fno-pie',fixture,'-o',obj],folder,'assemble'),
        toolrun(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',ROOT/v8.LINKER,'-o',guest,obj,
            *[providers[k]['path'] for k in ('schedule','restore','irq')],relocated],folder,'link'),
        toolrun(['objcopy','-O','elf32-i386',guest,image],folder,'elf32')]
    s=symbols(guest);require(s['owner_v8_registration']-s['pml4']==v8.FRESH and
        s['owner_v8_epoch']-s['pml4']==v8.EPOCH and s['owner_v8_frame0']-s['pml4']==v8.TRIAD and
        s['owner_v8_dispatch']-s['pml4']==v8.DISPATCH,'Fresh metadata physical allocation differs')
    require(s['pml4']+v7.FS_OFFSET<=1789952 and s['owner_v8_end']<0x300000,'Physical lifetime regions overlap')
    names=[n for n in s if n.startswith('owner_v8_') and n.endswith(('_call','_return'))]
    names += ['owner_v8_control_entry','owner_v8_irq_dispatch','owner_v8_terminal','owner_v8_failure',
              'hia_irq_entry','hia_restore_frame','owner_v7_reclaim_call','owner_v7_reclaim_return']
    points={n:s[n] for n in names};points=dict({a:n for n,a in points.items()});points={n:a for a,n in points.items()}
    return dict(case=case,owner=owner,provider_relation=dict(unchanged_v7_private_bytes=prefix,
        private_prefix_sha256=hashlib.sha256(new['data'][:prefix]).hexdigest()),providers=providers,
        relocation=relocation,commands=commands,fixture=identity(fixture),observer=identity(obj),
        guest=identity(guest),image=identity(image),symbols=s,loads=loads(guest),points=points)

def run(machine,built,folder,qemu,attempts):
    folder.mkdir();s=built['symbols'];original=v7.v5.MODULES['test_x86_owner_current_frame_qemu']
    trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence']
    parent,child=socket.socketpair();fd=child.fileno();monitor=None;process=None
    argv=[qemu,'-machine',machine,'-cpu','qemu64','-smp','1','-m','64M','-accel','tcg',
        '-icount','shift=3,align=off,sleep=off','-display','none','-serial','none','-monitor','none',
        '-no-reboot','-nodefaults','-no-user-config','-device','isa-debug-exit,iobase=0xf4,iosize=0x04',
        '-debugcon','file:'+str(folder/'debug.log'),'-global','isa-debugcon.iobase=0xe9',
        '-kernel',built['image']['path'],'-chardev','socket,id=qmp,fd='+str(fd),'-mon','chardev=qmp,mode=control',
        '-S','-d','int,exec,cpu,nochain','-dfilter',','.join('0x%x+1'%a for a in sorted(built['points'].values())),
        '-D',str(folder/'hardware.log')]
    record=dict(machine=machine,case=built['case'],command=argv,image=built['image'],actual_process_started=False,snapshots=[])
    attempts.append(record);write(folder/'launch.json',record)
    out=(folder/'qemu.stdout').open('wb');err=(folder/'qemu.stderr').open('wb')
    try:
        process=subprocess.Popen(argv,stdout=out,stderr=err,pass_fds=(fd,));record['actual_process_started']=True
        child.close();monitor=original.QMP(parent,folder/'qmp.jsonl',folder/'qmp-wire.jsonl')
        require(monitor.command('cont')=={},'Initial QMP continuation failed');deadline=time.monotonic()+180
        phases=[('scrub',b'TRHS','owner_v7_scrub_pause','owner_v7_scrub_pause_end')]
        if built['case']=='native':phases += [
            ('ready',b'TRHSI','owner_v8_ready_pause','owner_v8_ready_pause_end'),
            ('completed',b'TRHSIL','owner_v8_completed_pause','owner_v8_completed_pause_end'),
            ('final',b'TRHSILV','owner_v8_halt',None)]
        else:phases += [('final',b'TRHSN','owner_v8_refused_halt',None)]
        for phase,wanted,low,high in phases:
            while time.monotonic()<deadline:
                require(process.poll() is None,'Guest process exited before phase '+phase)
                debug=(folder/'debug.log').read_bytes() if (folder/'debug.log').exists() else b''
                require(wanted.startswith(debug),'Guest failed or missed phase '+phase+': '+repr(debug))
                if debug==wanted:break
                time.sleep(.005)
            else:raise ValueError('Guest timeout waiting for '+phase)
            require(monitor.command('stop')=={},'QMP stop failed')
            cpu_text=monitor.human('info registers');cpu=trace.cpu_state(cpu_text)
            snap=dict(phase=phase,cpu_text=cpu_text,cpu=cpu,dumps=[],status=monitor.command('query-status'))
            record['snapshots'].append(snap)
            # Retain real bytes before validating the finite pause observation.
            snap['dumps'].append(monitor.dump(s['pml4'],s['owner_v8_end']-s['pml4'],folder/(phase+'-bss.bin'),'bss'))
            for i,region in enumerate(built['loads']):
                if region['filesz']:
                    snap['dumps'].append(monitor.dump(region['address'],region['filesz'],folder/(phase+'-load'+str(i)+'.bin'),'load'+str(i)))
            if high:require(s[low]<=cpu['rip']<s[high],'Missed genuine pause '+phase)
            else:require(s[low]<=cpu['rip']<s[low]+8 and cpu['hlt']==1,'Guest did not reach expected halt')
            require(snap['status']['running'] is False,'Snapshot is not stopped')
            if phase!='final':require(monitor.command('cont')=={},'QMP continuation failed')
        require(monitor.command('quit')=={},'QMP quit failed');record['returncode']=process.wait(timeout=10)
    except Exception as exc:record['error']=str(exc);raise
    finally:
        if process and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        record['process_returncode']=process.returncode if process else None
        if monitor:monitor.close()
        else:parent.close()
        child.close();out.close();err.close()
        record['artifacts']={p.name:identity(p) for p in folder.iterdir() if p.is_file() and p.name!='machine.json'}
        write(folder/'machine.json',record)
    return record

def verify_machine(record,built):
    trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence'];s=built['symbols']
    require(record['case']==built['case'] and record['machine'] in ('pc','q35'),'Guest identity differs')
    require(record['actual_process_started'] and record['returncode']==record['process_returncode']==0,'Guest process failure')
    for row in record['artifacts'].values():read(row)
    require(not read(record['artifacts']['qemu.stdout']) and not read(record['artifacts']['qemu.stderr']),'Guest diagnostics')
    raw=read(record['artifacts']['hardware.log']).decode();events=list(trace.EVENT.finditer(raw))
    events=[e for e in events if int(e[2],16)==81]
    expected=16 if built['case']=='native' else 8
    require(len(events)==expected and all(int(e[4])==0 and int(e[5])==0 for e in events),'Real hardware IRQ count/origin differs')
    for i,e in enumerate(events):
        task=i%2;generation=0 if i<8 else 1;name=('task' if generation==0 else 'owner_v8_task')+str(task)
        require(s[name+'_loop']<=int(e[7],16)<s[name+'_end'],'Hardware IRQ came from another task lifetime')
    phases=['scrub','ready','completed','final'] if built['case']=='native' else ['scrub','final']
    require([snap['phase'] for snap in record['snapshots']]==phases,'Snapshot sequence differs')
    wanted_debug=b'TRHSILV' if built['case']=='native' else b'TRHSN'
    require(read(record['artifacts']['debug.log'])==wanted_debug,'Actual debug trace differs')
    blobs={snap['phase']:read(next(d['file'] for d in snap['dumps'] if d['name']=='bss')) for snap in record['snapshots']}
    def u(blob,offset):return struct.unpack_from('<Q',blob,offset)[0]
    def symbol(blob,name):return u(blob,s[name]-s['pml4'])
    for snap in record['snapshots']:
        b=blobs[snap['phase']];c=snap['cpu']
        require(c==trace.cpu_state(snap['cpu_text']),'Saved parsed CPU differs from physical observation')
        require(not snap['status']['running'],'Snapshot was not stopped')
        wanted_dumps=[('bss',s['pml4'],s['owner_v8_end']-s['pml4'])]+[
            ('load'+str(i),r['address'],r['filesz']) for i,r in enumerate(built['loads']) if r['filesz']]
        require([(d['name'],d['address'],d['bytes']) for d in snap['dumps']]==wanted_dumps,'Physical dump geometry differs')
        require(all(d['monitor_response']=='' and d['file']['bytes']==d['bytes'] for d in snap['dumps']),
                'Physical dump response differs')
        require(c['cr3']==s['pml4'] and c['cpl']==0 and c['cs']==24 and c['ss']==16,'CPU origin differs')
        require(not c['rfl']&0x600 and c['smm']==0 and c['cr2']==0,'Stopped CPU IF/DF or exception state differs')
        phase=snap['phase']
        stop=('owner_v7_scrub_pause' if phase=='scrub' else 'owner_v8_'+phase+'_pause')
        if phase=='final':
            halt='owner_v8_halt' if built['case']=='native' else 'owner_v8_refused_halt'
            require(s[halt]<=c['rip']<s[halt]+8 and c['hlt']==1,'Physical final halt differs')
        else:require(s[stop]<=c['rip']<s[stop+'_end'] and c['hlt']==0,'Physical pause differs')
        expected_gs=s['owner_v8_dispatch'] if phase in ('ready','completed') else s['pml4']+v7.FS_OFFSET
        require(c['gs_base']==expected_gs,'Native dispatch ownership differs')
        require(u(b,66104)==v7.v6.TOMBSTONE and not any(b[66112:66184]) and u(b,66200)==v7.v6.EXHAUSTED and
            (u(b,65880),u(b,65888),u(b,65896),u(b,66008))==(0,0,8,s['owner_terminal_failure']),'Original retired owner changed')
        for i,region in enumerate(built['loads']):
            if region['filesz']:
                observed=read(next(d['file'] for d in snap['dumps'] if d['name']=='load'+str(i)))
                wanted=read(built['guest'])[region['offset']:region['offset']+region['filesz']]
                # x86 sets the data descriptor's accessed bit when loading SS.
                # Verify the complete original GDT, then account for exactly
                # that one required hardware-written byte.
                if region['address']<=s['gdt']<region['address']+region['filesz']:
                    off=s['gdt']-region['address']
                    original=struct.pack('<4Q',0,0x00cf9a000000ffff,0x00cf92000000ffff,0x00af9a000000ffff)
                    require(s['gdt_end']-s['gdt']==32 and wanted[off:off+32]==original,'Original GDT differs')
                    wanted=bytearray(wanted);wanted[off+21]=0x93;wanted=bytes(wanted)
                require(observed==wanted,'Loaded ELF bytes differ from compiled image')
    scrub=blobs['scrub'];final=blobs['final']
    for index in range(64):
        offset=v7.FS_OFFSET+3584+8*index
        require(u(scrub,offset)==(1025 if index in v7.GUARD_PAGES else 2048 if index in v7.BODY_PAGES else 1024),'First recycled ledger differs')
        wanted=3072 if built['case']=='native' and index in v7.BODY_PAGES else u(scrub,offset)
        require(u(final,offset)==wanted,'Final allocator generation differs')
    for index in v7.BODY_PAGES:
        offset=v7.POOL_OFFSET+4096*index
        require(scrub[offset:offset+4096]==bytes(4096),'First actual reclaimed page is not zero')
        require(final[offset:offset+4096]==bytes(4096),'Final actual reclaimed page is not zero')
    if built['case']!='native':
        require(symbol(final,'owner_v8_initialize_result')==1 and symbol(final,'owner_v8_irq_count')==0,'Refusal entered next lifetime')
        require(symbol(final,'owner_v8_epoch')==(2 if built['case']=='nonzero-fresh-epoch' else 0),'Refusal changed fresh epoch')
        require(not any(final[v8.FRESH:v8.EPOCH]) and not any(final[v8.TRIAD:v8.DISPATCH+8]),
                'Refusal published fresh registration or roots')
        return dict(status='PASS',machine=record['machine'],case=built['case'],actual_hardware_irqs=8,new_lifetime_irqs=0,pages_reclaimed_twice=0)
    ready=blobs['ready'];completed=blobs['completed']
    for phase,b in blobs.items():
        for index in v7.GUARD_PAGES:
            off=v7.POOL_OFFSET+4096*index
            require(b[off:off+4096]==scrub[off:off+4096],'Permanent guard page changed')
    for b in (ready,completed):
        for index in range(64):
            wanted=2049 if index in v7.BODY_PAGES else 1025 if index in v7.GUARD_PAGES else 1024
            require(u(b,v7.FS_OFFSET+3584+8*index)==wanted,'Second lifetime does not own actual body pages')
    reg=struct.pack('<10Q',v8.MAGIC,1,s['owner_v8_epoch'],s['owner_v8_generation'],s['owner_v8_frame0'],s['owner_v8_frame1'],0,1,s['task0_stack_top'],s['task1_stack_top'])
    require(ready[v8.FRESH:v8.FRESH+80]==reg and u(ready,v8.EPOCH)==2 and
        (u(ready,v8.TRIAD),u(ready,v8.TRIAD+8),u(ready,v8.TRIAD+16))==(0,s['task1_stack_top']-160,0) and
        u(ready,v8.DISPATCH)==s['owner_v8_irq_dispatch'],'Fresh registration or initial roots differ')
    for task in (0,1):
        top=s['task%d_stack_top'%task];entry=s['owner_v8_task%d_loop'%task]
        vals=[(task+1)*1048576+1+273*i for i in range(15)]
        frame=struct.pack('<20Q',*reversed(vals),entry,24,514,top,16)
        off=top-160-s['pml4'];require(ready[off:off+160]==frame,'Native constructed frame differs')
    require(symbol(completed,'owner_v8_irq_count')==8 and u(completed,v8.TRIAD+16)==8 and u(completed,v8.EPOCH)==4,
            'Second lifetime did not complete and release')
    require(symbol(completed,'owner_v8_progress0')>0 and symbol(completed,'owner_v8_progress1')>0,'Both new tasks did not run')
    require(symbol(completed,'owner_v8_detach_result')==0 and symbol(completed,'owner_v8_release_result')==4,'Second route/lease teardown failed')
    require(u(completed,v8.DISPATCH)==u(final,v8.DISPATCH)==s['owner_terminal_failure'],
            'Second callback route was not replaced by the permanent sink')
    require(symbol(completed,'owner_v8_final_rsp')==s['owner_v7_control_stack_top'] and symbol(completed,'owner_v8_final_rbp')==0,
            'Final native restore did not abandon new task stacks')
    require(u(final,v8.FRESH)==v7.v6.TOMBSTONE and not any(final[v8.FRESH+8:v8.FRESH+80]) and
        u(final,v8.EPOCH)==v7.v6.EXHAUSTED and u(final,v8.TRIAD)==u(final,v8.TRIAD+8)==0 and u(final,v8.TRIAD+16)==8,
        'Second lifetime retirement roots differ')
    require(symbol(final,'owner_v8_reclaim_result')==0,'Second native recycle refused')
    require(symbol(final,'owner_v8_stale_lease_result')==symbol(final,'owner_v8_stale_frame_result')==0,'Old owner token replay admitted')
    # Observe actual new HIA call sites, including each of the eight callbacks.
    traces=list(trace.TRACE.finditer(raw));counts={a:0 for a in built['points'].values()}
    for e in traces:
        address=int(e[3],16)
        if address in counts:counts[address]+=1
    for name,wanted in [('owner_v8_initialize_call',1),('owner_v8_initialize_return',1),
            ('owner_v8_stale_lease_call',1),('owner_v8_stale_lease_return',1),
            ('owner_v8_stale_frame_call',1),('owner_v8_stale_frame_return',1),('owner_v8_irq_call',8),
            ('owner_v8_irq_return',8),('owner_v8_eoi_call',8),('owner_v8_eoi_return',8),
            ('owner_v8_first_restore_call',1),('owner_v8_final_restore_call',1),('owner_v8_control_entry',1),
            ('owner_v8_reclaim_call',1),('owner_v8_reclaim_return',1)]:
        require(counts[s[name]]==wanted,'Actual native call count differs: '+name)
    return dict(status='PASS',machine=record['machine'],case=built['case'],actual_hardware_irqs=16,
        new_lifetime_irqs=8,pages_reclaimed_twice=8,old_epoch_preserved=True,fresh_epoch_separately_exhausted=True,
        both_new_tasks_executed=True,allocator_generation_final=3,native_frame_construction=True,
        native_second_lifetime_retirement=True)

def reader_controls(record,built):
    """Corrupt real retained bytes and refresh identities; reject semantically.

    These are observer controls, not additional compiler or guest executions.
    They deliberately retain consistent file hashes so a mere hash mismatch
    cannot be mistaken for coverage of the lifecycle invariants.
    """
    require(built['case']=='native','Reader controls need a real successful native guest')
    s=built['symbols'];trace=v7.v5.MODULES['x86_owner_current_frame_guest_evidence']
    snapshots={r['phase']:next(d['file'] for d in r['dumps'] if d['name']=='bss') for r in record['snapshots']}
    cases=[]
    def word(name,phase,offset,value):
        row=snapshots[phase];raw=bytearray(read(row));struct.pack_into('<Q',raw,offset,value)
        cases.append((name,row,bytes(raw)))
    word('old-epoch-resurrection','final',66200,2)
    word('allocator-generation-rollback','final',v7.FS_OFFSET+3584,2048)
    word('nonzero-recycled-page','final',v7.POOL_OFFSET,1)
    word('fresh-owner-aliases-old-lease','ready',v8.FRESH+16,s['pml4']+66200)
    word('fresh-frame-enters-old-task','ready',s['task0_stack_top']-40-s['pml4'],s['task0_loop'])
    word('fresh-page-not-owned','ready',v7.FS_OFFSET+3584,2048)
    row=record['artifacts']['hardware.log'];raw=read(row).decode()
    events=[e for e in trace.EVENT.finditer(raw) if int(e[2],16)==81];e=events[8]
    changed=raw[:e.start(7)]+format(s['task0_loop'],'016x')+raw[e.end(7):]
    cases.append(('second-irq-origin-old-lifetime',row,changed.encode()))
    points=[e for e in trace.TRACE.finditer(raw) if int(e[3],16)==s['owner_v8_irq_call']]
    e=points[0];cases.append(('missing-native-handoff-call',row,(raw[:e.start()]+raw[e.end():]).encode()))
    results=[]
    with tempfile.TemporaryDirectory(prefix='owner-v8-reader-') as directory:
        for name,old,raw in cases:
            path=Path(directory)/(name+'.bin');path.write_bytes(raw);replacement=identity(path)
            def rewrite(value):
                if isinstance(value,dict):
                    if value==old:return replacement
                    return {k:rewrite(v) for k,v in value.items()}
                if isinstance(value,list):return [rewrite(v) for v in value]
                return value
            changed=rewrite(record)
            try:verify_machine(changed,built)
            except ValueError as exc:results.append(dict(case=name,rejected=True,reason=str(exc)))
            else:raise ValueError('Semantic reader control accepted: '+name)
    return dict(machine=record['machine'],controls=results)

def verify_report(path):
    """Replay retained bytes; never rerun a guest or trust cached PASS fields."""
    report=json.loads(Path(path).read_text());v7.v5.configure(ROOT)
    require(report['schema']==SCHEMA and report['status']=='PASS','Report is not a completed v8 campaign')
    require(report['compiler']['sha256']==COMPILER_SHA256,'Compiler identity differs');read(report['compiler'])
    base=json.loads(read(report['base_report']))
    for row in report['sources'].values():read(row)
    require(read(report['sources'][v8.SOURCE]).decode()==v8.generated_source(),'Retained native source derivation differs')
    require(read(report['sources'][v8.FIXTURE]).decode()==v8.fixture_text(),'Retained fixture derivation differs')
    require(read(report['sources'][v8.LINKER]).decode()==v8.linker_text(),'Retained linker derivation differs')
    cases=report['cases'];machines=report['machines']
    require(cases and len(cases)==len(set(cases)) and set(cases)<=set(v8.CASES),'Case inventory differs')
    require(machines and len(machines)==len(set(machines)) and set(machines)<={'pc','q35'},'Machine inventory differs')
    require([b['case'] for b in report['builds']]==cases,'Build inventory differs')
    require([(r['case'],r['machine']) for r in report['guest_attempts']]==[(c,m) for c in cases for m in machines],
            'Actual guest inventory differs')
    original=v7.v5.MODULES['test_x86_owner_current_frame_qemu']
    _,old,oldexports=original.native_object(read(base['builds'][0]['providers']['owner']['object']))
    prefix=min(x['value'] for x in oldexports.values());attempts=[]
    for built in report['builds']:
        for name in ('fixture','observer','guest','image'):read(built[name])
        require(symbols(built['guest']['path'])==built['symbols'] and loads(built['guest']['path'])==built['loads'],
                'ELF-derived symbols or segments differ')
        require(read(built['fixture']).decode()==v8.fixture_text(ROOT,built['case']),'Case caller differs')
        owner=built['owner'];rows=owner['compilations'];require(len(rows)==2,'Repeated native compilation missing')
        require(owner['symbol_renames']==v8.aliases(),'Native symbol aliases differ')
        require(owner['source_sha256']==report['sources'][v8.SOURCE]['sha256'],'Compiled source identity differs')
        for row in rows:
            attempts.append(row)
            require(row['actual_process_started'] and row['returncode']==0,
                    'Actual native compiler process failed')
            require(read(row['input'])==read(report['sources'][v8.SOURCE]) and not read(row['stderr']),
                    'Compiler input or stderr differs')
        raw=read(rows[0]['object']);require(raw==read(rows[1]['object']),'Repeated native objects differ')
        original.alias_relation(raw,read(owner['object']),v8.aliases())
        _,new,_=original.native_object(read(owner['object']))
        require(new['data'][:prefix]==old['data'][:prefix],'Retained v7 native private prefix differs')
        for name,row in built['providers'].items():
            require(row==base['shared_providers'][name]['object'],'Retained provider identity differs');read(row)
        for row in [built['relocation'],*built['commands'],owner['alias_command']]:
            require(row['returncode']==0 and not read(row['stderr']),'Build command failed');read(row['stdout'])
    require(attempts==report['compiler_attempts'],'Actual compiler inventory differs')
    result=[verify_machine(r,next(b for b in report['builds'] if b['case']==r['case'])) for r in report['guest_attempts']]
    require(result==report['results'],'Cached summary differs from replayed physical evidence')
    controls=[reader_controls(r,next(b for b in report['builds'] if b['case']==r['case']))
              for r in report['guest_attempts'] if r['case']=='native']
    require(controls==report['reader_controls'],'Cached reader controls differ from replay')
    return dict(status='PASS',actual_compiler_processes=len(attempts),actual_guests=len(result),results=result,
                semantic_reader_controls=sum(len(r['controls']) for r in controls))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-report',type=Path);p.add_argument('--output',type=Path)
    p.add_argument('--verify-report',type=Path)
    p.add_argument('--cases',nargs='+',choices=v8.CASES,default=list(v8.CASES))
    p.add_argument('--machines',nargs='+',choices=('pc','q35'),default=['pc','q35'])
    a=p.parse_args()
    if a.verify_report:
        print(json.dumps(verify_report(a.verify_report),sort_keys=True));return
    require(a.base_report and a.output,'Campaign requires --base-report and --output')
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False)
    base=json.loads(a.base_report.read_text());compiler=base['compiler']['path']
    require(identity(compiler)['sha256']==COMPILER_SHA256,'Compiler pin differs')
    require((ROOT/v8.SOURCE).read_text()==v8.generated_source(),'Generated native source differs')
    require((ROOT/v8.FIXTURE).read_text()==v8.fixture_text(),'Generated caller differs')
    require((ROOT/v8.LINKER).read_text()==v8.linker_text(),'Generated linker differs')
    report=dict(schema=SCHEMA,status='FAIL',base_report=identity(a.base_report),compiler=identity(compiler),cases=a.cases,machines=a.machines,
        sources={n:identity(ROOT/n) for n in [v8.SOURCE,v8.FIXTURE,v8.LINKER,'tools/x86_owner_task_generation_v8.py',str(Path(__file__).relative_to(ROOT))]},
        compiler_attempts=[],guest_attempts=[],builds=[],results=[],reader_controls=[])
    try:
        for case in a.cases:
            b=build(case,out/case,base,compiler,report['compiler_attempts']);report['builds'].append(b)
            for machine in a.machines:
                r=run(machine,b,out/(case+'-'+machine),base['tools']['qemu']['path'],report['guest_attempts'])
                result=verify_machine(r,b);report['results'].append(result);print(json.dumps(result),flush=True)
                if case=='native':report['reader_controls'].append(reader_controls(r,b))
        report['status']='PASS'
    except Exception as exc:report['error']=str(exc);raise
    finally:write(out/'report.json',report)
    print(json.dumps(dict(status='PASS',actual_compiler_processes=len(report['compiler_attempts']),actual_guests=len(report['guest_attempts']))))
if __name__=='__main__':main()
