#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the unchanged owner caller with the separately qualified RF IRQ profile."""
from __future__ import annotations
import argparse, hashlib, importlib, json, os, re, shutil, socket, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Owner guest qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
SCHEMA='heptakernel.owner-current-frame-rf-guest.v1'
IRQ_PROFILE='hia-asm.v1 hepta.hia.program.kernel-rf.v1 selfhost_elf'
RF_TEXT_SHA='f59831b50da071c998ed97fbadd52bd54e88b96d2c2de0ec1f00b8797c35a77d'
CALLER='tests/fixtures/x86_owner_current_frame_caller_v1.S'
LINKER='tests/fixtures/x86_apic_one_shot_timer.ld'
CALLER_SHA='372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587'
LINKER_SHA='97c607d81c42b711acde017b35c15609502ce3b7bb823b802110fb03361a12cb'
PROVIDERS={
 'schedule':('src/x86_two_task_preemption.hepta',
  '1c90392dc872c42ff39b31a548127fd1c5e4635d457f5c1772809272f6e56852',
  'e3ff686aa2f6ae3f7698e1d61fe1fc42ef8e707cab2001635e76dc5d96f86381',{}),
 'restore':('src/x86_native_kernel_frame.hepta',
  '5f9e40d6960c4fd4acb69d0be0df4bce52b359ae6fa4ac1ac1a115246401caca',
  'dd2f89a4864066746d4229fa22745380e29b77ca65e323ddcb53115a3b46e419',{'f0':'hia_restore_frame'}),
 'irq':('src/x86_native_kernel_rf_irq.hepta',
  '60b010a9fe2f62b0a568596cd64f2d58de1dcece068daf219d47214b4cbef6e0',
  'ac48554ea22515ea9b1cfc0d2fe45df072a6e0af2a901d6fe46b6fe4c368fa90',{'f0':'hia_irq_entry'})}
TOOL_NAMES={'cc','ld','objcopy','objdump','nm','readelf','python','qemu','qemu_binary'}
MODULES={}


def load(repository):
    sys.path[:0]=[str(ROOT/'tools'),str(repository/'tools'),str(repository/'tests')]
    global evidence,protocol,owner_builder,elf,qemu_runtime,rf_bootstrap
    evidence=importlib.import_module('x86_owner_current_frame_guest_evidence')
    protocol=importlib.import_module('runtime103_qmp_binding')
    owner_builder=importlib.import_module('build_x86_owner_current_frame_v1')
    qemu_runtime=importlib.import_module('owner_qemu_runtime')
    rf_bootstrap=importlib.import_module('bootstrap_hia_kernel_rf')
    elf_module=importlib.import_module('virtio_blk_legacy_support');elf=elf_module.elf
    MODULES.update(evidence=evidence,qmp=protocol,owner=owner_builder,elf=elf_module,
        qemu=qemu_runtime,rf=rf_bootstrap)


def require(value,message):
    if not value:raise ValueError(message)


def identity(path):return evidence.identity(path)
def read(row):return evidence.match_identity(row)


def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2,allow_nan=False)+'\n')


def run(argv,*,input=None,env=None,timeout=60):
    result=subprocess.run([str(x) for x in argv],input=input,capture_output=True,
        env=dict(os.environ,LC_ALL='C') if env is None else env,timeout=timeout)
    require(result.returncode==0,'Command failed: '+repr([str(x) for x in argv])+
        ': '+result.stderr.decode(errors='replace')[-1500:])
    return result.stdout,result.stderr


def sources(repository):
    paths={Path(__file__).resolve(),*(Path(m.__file__).resolve() for m in MODULES.values()),
        repository/CALLER,repository/LINKER,
        repository/'compatibility/x86-owner-current-frame-caller-v1-link.json',
        repository/'compatibility/x86-owner-current-frame-caller-v1-abi.json',
        repository/'compatibility/x86-native-owner-current-frame-v1-abi.json',
        repository/'compatibility/hia-kernel-rf-toolchain-lock.json',
        repository/'compatibility/hia-kernel-toolchain-lock.json',
        repository/'tools/hia_kernel_rf_overlay.py',
        ROOT/'tests/test_x86_owner_current_frame_guest_evidence.py'}
    paths.update(repository/row[0] for row in PROVIDERS.values())
    return {str(p):identity(p) for p in sorted(paths)}


def native_object(raw):
    obj=elf(raw);text=obj['sections']['.text']
    require((obj['bits'],obj['machine'],obj['kind'],text['address'],text['flags'])==(64,62,1,0,6),
            'Native provider ELF geometry differs')
    require(all(row['size']==0 for row in obj['sections'].values() if row['type'] in (4,9)),
            'Native provider contains relocations')
    require(all(not row['size'] or not row['flags']&2 or row['name']=='.text'
                for row in obj['sections'].values()),'Native provider adds allocated storage')
    exports={name:row for name,row in obj['symbols'].items() if row['info']>>4 in (1,2)}
    require(exports and all(row['info']==18 and row['section']==text['index'] and row['size']>0 and
        row['value']+row['size']<=text['size'] for row in exports.values()),
        'Native provider has an undefined or unbounded export')
    return obj,text,exports


def alias_relation(original,aliased,aliases):
    _,before,public=native_object(original);_,after,renamed=native_object(aliased)
    require(before['data']==after['data'] and
        {aliases.get(k,k):{f:v for f,v in row.items() if f!='name'} for k,row in public.items()}==
        {k:{f:v for f,v in row.items() if f!='name'} for k,row in renamed.items()},
        'Provider alias changed complete native text or function extents')
    return before


def providers(repository,owner,rf_directory,output,selected_tools):
    output.mkdir();result={}
    rf_qualification=rf_bootstrap.validate_compiler(rf_directory)
    for name,(source_path,source_sha,object_sha,aliases) in PROVIDERS.items():
        compiler=identity(rf_directory/'compiler-rebuilt-2') if name=='irq' else owner['qualification']['compiler']
        source=identity(repository/source_path)
        require(source['sha256']==source_sha,'Frozen provider source differs: '+name)
        records=[]
        for ordinal in (1,2):
            process=subprocess.run([compiler['path']],input=read(source),env={'PATH':''},
                cwd=output,capture_output=True,timeout=60)
            obj=output/('%s-%d.o'%(name,ordinal));obj.write_bytes(process.stdout)
            err=output/('%s-%d.stderr'%(name,ordinal));err.write_bytes(process.stderr)
            row=dict(command=[compiler['path']],environment={'PATH':''},cwd=str(output),
                returncode=process.returncode,object=identity(obj),stderr=identity(err))
            records.append(row);write_json(output/(name+'-attempts.json'),records)
            require(process.returncode==0 and not process.stderr and row['object']['sha256']==object_sha,
                'Qualified output differs from frozen complete provider: '+name)
        original=records[0]['object']
        require(read(original)==read(records[1]['object']),'Provider repeat compilation differs')
        linked=output/(name+'-linked.o');command=[selected_tools['objcopy']['path']]
        for old,new in sorted(aliases.items()):command+=['--redefine-sym',old+'='+new]
        command+=[original['path'],str(linked)]
        stdout,stderr=run(command)
        require(not stdout and not stderr,'Provider aliasing emitted diagnostics')
        text=alias_relation(read(original),linked.read_bytes(),aliases)
        result[name]=dict(source=source,compilations=records,aliases=aliases,alias_command=command,
            object=identity(linked),whole_text_bytes=text['size'],
            whole_text_sha256=hashlib.sha256(text['data']).hexdigest(),
            original_object=original,compiler=compiler,pinned_legacy_object_sha256=object_sha,
            compiler_generation='fresh separate RF profile' if name=='irq' else 'fresh original b19 profile')
        if name=='irq':
            result[name]['rf_qualification']=rf_qualification
            result[name]['rf_compiler_report']=identity(rf_directory/'report.json')
            require(result[name]['whole_text_sha256']==RF_TEXT_SHA,'RF complete text differs from its lock')
    result['owner']=dict(object=owner['object'],source=owner['compiler_input'],
        owner_report_object_binding=owner['object_binding'])
    return result


def decoded_rows(guest,selected_tools):
    text,_=run([selected_tools['objdump']['path'],'-d','--show-raw-insn','--insn-width=16',guest])
    rows={}
    for line in text.decode().splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)(\S+)(?:\s+(.*))?$',line)
        if match:rows[int(match[1],16)]=(bytes.fromhex(match[2]),match[3],match[4] or '')
    return rows


def binding(guest,image,objects,repository,selected_tools):
    a,b=elf(Path(guest).read_bytes()),elf(Path(image).read_bytes())
    require((a['bits'],b['bits'],a['kind'],b['kind'])==(64,32,2,2),'Linked image types differ')
    immutable=[]
    for name,row in a['sections'].items():
        if not row['flags']&2 or not row['size']:continue
        other=b['sections'][name]
        require(all(row[k]==other[k] for k in ('address','size','flags','type','data')),
                'ELF32/ELF64 allocated sections differ')
        if row['type']!=8:
            require(not row['flags']&1,'Unexpected writable file-backed section')
            immutable.append(dict(name=name,address=row['address'],bytes=row['size'],hex=row['data'].hex()))
    require({r['name'] for r in immutable}=={'.multiboot','.text','.rodata'},'Immutable section inventory differs')
    bss=a['sections']['.bss']
    require(bss['type']==8 and bss['flags']==3 and bss['size']==66280 and bss['address']%4096==0,
            'Caller BSS geometry differs')
    symbols={n:r['value'] for n,r in a['symbols'].items()}
    require(symbols=={n:r['value'] for n,r in b['symbols'].items()},'ELF32/64 symbol addresses differ')
    loads=[r for r in a['segments'] if r['type']==1]
    require(len(loads)==2 and all(r['address']==r['physical'] for r in loads),'Load geometry differs')
    symbols.update(__kernel_start=min(r['physical'] for r in loads),
        __kernel_end=max(r['physical']+r['memory_bytes'] for r in loads),
        __bss_start=bss['address'],__bss_end=bss['address']+bss['size'])
    require(symbols['__kernel_start']==0x100000 and symbols['__kernel_end']<0x400000 and
        symbols['__kernel_end']==symbols['__bss_end'],'Caller exceeds fixed domain')
    abi=protocol.strict_json((repository/'compatibility/x86-owner-current-frame-caller-v1-abi.json').read_bytes())
    require(all(symbols[n]-bss['address']==v for n,v in abi['source_geometry']['relative_offsets'].items()),
            'Actual BSS label geometry differs')
    code=a['sections']['.text'];intervals=[];native={}
    for name,record in objects.items():
        _,text,exports=native_object(read(record['object']))
        shifts={symbols[n]-r['value'] for n,r in exports.items()}
        require(len(shifts)==1,'Exports do not bind a whole native object')
        address=shifts.pop();offset=address-code['address']
        require(offset>=0 and code['data'][offset:offset+text['size']]==text['data'],
                'Complete native text absent: '+name)
        intervals.append((address,address+text['size'],name))
        native[name]=dict(object=record['object'],address=address,bytes=text['size'],
            text_sha256=hashlib.sha256(text['data']).hexdigest(),
            exports={n:dict(address=symbols[n],offset=r['value'],bytes=r['size']) for n,r in exports.items()})
    intervals.sort()
    require(all(x[1]<=y[0] for x,y in zip(intervals,intervals[1:])),'Native objects overlap')
    decoded=decoded_rows(guest,selected_tools);calls={};points={}
    entries=dict(initialize='hia_owner_lease_initialize',acquire='hia_owner_lease_step',
        current='hia_owner_current_frame',select='hia_owner_lease_select_mutate',eoi='f4',restore='hia_restore_frame')
    for name,symbol in entries.items():
        address=symbols[symbol]
        matches=[(at,raw) for at,(raw,op,operand) in decoded.items() if op in ('call','callq') and
            len(raw)==5 and raw[0]==0xe8 and at+5+int.from_bytes(raw[1:],'little',signed=True)==address]
        require(len(matches)==1,'Direct caller call inventory differs: '+name)
        at,raw=matches[0]
        require(at+5 in decoded and symbols['_start']<=at<intervals[0][0],'Call is outside frozen caller')
        calls[name]=dict(address=at,bytes=5,hex=raw.hex(),target=address,return_address=at+5)
        points[name+'-enter']=address
        if name!='restore':points[name+'-return']=at+5
    _,text,exports=native_object(read(objects['irq']['object']));r=exports['hia_irq_entry']
    raw=text['data'][r['value']:r['value']+r['size']]
    require(len(raw)==562 and raw[319:321]==b'\xff\xd0' and raw[532:535]==b'\x48\x89\xc4' and
        raw[-4:]==b'\x48\xcf\x0f\x0b' and
        all(raw[at-7:at+7]==bytes.fromhex('488b908800000048f7c228f5feff') for at in (216,510)) and
        all(raw[at-4:at+7]==bytes.fromhex('74020f0b48f7c202000000') for at in (227,521)) and
        hashlib.sha256(text['data']).hexdigest()==RF_TEXT_SHA,'Qualified RF IRQ landmarks differ')
    points.update({'irq-enter':symbols['hia_irq_entry'],'irq-return':symbols['hia_irq_entry']+321,
        # Conditional branch targets are observable TCG block starts. RDX still
        # holds the exact saved flags loaded before the allowed-bit TEST.
        'irq-capture-flags':symbols['hia_irq_entry']+227,
        'irq-selected-flags':symbols['hia_irq_entry']+521,
        'irq-switch':symbols['hia_irq_entry']+532,'quarantine':symbols['owner_lease_quarantine'],
        'abort':symbols['abort']})
    evidence.filter_spec(points)
    return dict(symbols=symbols,derived_extent_symbols=['__kernel_start','__kernel_end','__bss_start','__bss_end'],
        immutable_sections=immutable,native=native,calls=calls,points=points,
        image_load_segments=loads,complete_whole_object_binding=True,irq_profile=IRQ_PROFILE,
        allowed_saved_rflags=0x10ad7,original_497_byte_irq_profile_changed=False)


def build_image(repository,owner_report,rf_directory,output,selected_tools):
    owner=owner_builder.verify(owner_report)
    require(identity(repository/CALLER)['sha256']==CALLER_SHA and identity(repository/LINKER)['sha256']==LINKER_SHA,
            'Frozen caller/linker identity differs')
    objects=providers(repository,owner,rf_directory,output/'providers',selected_tools)
    observer,guest,image=(output/name for name in ('observer.o','guest.elf','guest32.elf'))
    commands=[
        [selected_tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(repository/CALLER),'-o',str(observer)],
        [selected_tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
         '-T',str(repository/LINKER),'-o',str(guest),str(observer),
         *[objects[name]['object']['path'] for name in ('schedule','restore','irq','owner')]],
        [selected_tools['objcopy']['path'],'-O','elf32-i386',str(guest),str(image)]]
    for command in commands:
        stdout,stderr=run(command)
        require(not stdout and not stderr,'Image command emitted diagnostics')
    linked=binding(guest,image,objects,repository,selected_tools)
    return dict(owner_report=identity(owner_report),providers=objects,observer=identity(observer),
        guest=identity(guest),image=identity(image),commands=commands,binding=linked,
        fresh_provider_compiler_executions=6,caller_macros=[],caller_source=identity(repository/CALLER),
        linker_source=identity(repository/LINKER),fixture_changed=False,old_harness_changed=False,
        irq_profile=IRQ_PROFILE,original_497_byte_irq_profile_changed=False)


class QMP:
    def __init__(self,connection,journal,wire):
        self.connection=connection;connection.settimeout(5)
        self.stream=connection.makefile('rwb',buffering=0)
        self.journal=Path(journal).open('w');self.wire=Path(wire).open('w');self.sequence=0
        value=self.receive('greeting')
        require(type(value) is dict and set(value)=={'QMP'},'Missing QMP greeting')
        self.command('qmp_capabilities')

    def record(self,kind,raw,value):
        when=time.monotonic_ns()
        self.wire.write(json.dumps(dict(kind=kind,monotonic_ns=when,raw=raw.decode('utf-8')))+'\n')
        self.journal.write(json.dumps(dict(kind=kind,monotonic_ns=when,value=value))+'\n')
        self.wire.flush();self.journal.flush()

    def receive(self,kind='response'):
        raw=self.stream.readline(1<<20)
        require(raw and raw.endswith(b'\n') and len(raw)<1<<20,'Truncated or excessive QMP message')
        value=protocol.strict_json(raw);self.record(kind,raw,value)
        return value

    def command(self,execute,arguments=None):
        self.sequence+=1;request=dict(execute=execute,id=self.sequence)
        if arguments is not None:request['arguments']=arguments
        raw=(json.dumps(request)+'\n').encode();self.record('request',raw,request);self.stream.write(raw)
        while True:
            value=self.receive();require(type(value) is dict,'QMP message is not an object')
            if 'event' in value:
                require(set(value)<={'event','data','timestamp'} and type(value['event']) is str,
                        'Ambiguous QMP event/response')
                continue
            require(set(value)=={'id','return'} and type(value['id']) is int and value['id']==self.sequence,
                    'QMP error, duplicate or unmatched response')
            return value['return']

    def human(self,command):
        protocol.monitor_command(command)
        result=self.command('human-monitor-command',{'command-line':command})
        require(type(result) is str,'HMP result is not text')
        return result

    def dump(self,address,size,path,name):
        path=Path(path).resolve();require(not path.exists(),'Physical dump destination exists')
        result=self.human('pmemsave 0x%x %d "%s"'%(address,size,path))
        require(result=='' and path.is_file() and path.stat().st_size==size,'Physical dump failed')
        return dict(name=name,address=address,bytes=size,file=identity(path),monitor_response=result)

    def close(self):
        self.stream.close();self.connection.close();self.journal.close();self.wire.close()


def command(machine,image,qemu,folder,points,fd):
    return [qemu,'-machine',machine,'-cpu','qemu64','-smp','1','-m','64M',
        '-accel','tcg','-display','none','-serial','none','-monitor','none','-no-reboot',
        '-nodefaults','-no-user-config','-device','isa-debug-exit,iobase=0xf4,iosize=0x04',
        '-debugcon','file:'+str(folder/'debug.log'),'-global','isa-debugcon.iobase=0xe9','-kernel',image,
        '-chardev','socket,id=qmp,fd='+str(fd),'-mon','chardev=qmp,mode=control',
        '-S','-d','int,exec,cpu,nochain','-dfilter',evidence.filter_spec(points),'-D',str(folder/'hardware.log')]


def run_guest(machine,built,selected_tools,folder,timeout):
    folder.mkdir();symbols=built['binding']['symbols'];points=built['binding']['points']
    parent,child=socket.socketpair();process=monitor=None
    stdout=(folder/'qemu.stdout').open('wb');stderr=(folder/'qemu.stderr').open('wb')
    started=time.monotonic_ns()
    argv=command(machine,built['image']['path'],selected_tools['qemu']['path'],folder,points,child.fileno())
    launch=dict(machine=machine,command=argv,started_monotonic_ns=started,timeout_seconds=timeout,
        qmp_fd=child.fileno(),image=built['image'],points=points,host_stop_does_not_release_epoch=True,
        initial_boot_observation_delay_seconds=1,
        polling_strategy='physical generation while running; stop only after threshold')
    write_json(folder/'launch.json',launch)
    result=dict(machine=machine,command=argv,started_monotonic_ns=started,timeout_seconds=timeout,
        launch=identity(folder/'launch.json'),snapshots=[],poll_commands=['xp /1gx 0x%x'%symbols['active_task']])
    try:
        process=subprocess.Popen(argv,stdout=stdout,stderr=stderr,pass_fds=(child.fileno(),));child.close()
        monitor=QMP(parent,folder/'qmp.jsonl',folder/'qmp-wire.jsonl')
        monitor.command('stop');monitor.command('cont')
        deadline=time.monotonic()+timeout;target=9
        time.sleep(1)
        while len(result['snapshots'])<2 and time.monotonic()<deadline:
            require(process.poll() is None,'Guest exited before external observation')
            time.sleep(0.025)
            require(process.poll() is None,'Guest exited before external observation')
            hint=protocol.physical_words(result['poll_commands'][0],monitor.human(result['poll_commands'][0]))[0]
            if hint<target:continue
            monitor.command('stop');cpu_text=monitor.human('info registers')
            rip=re.findall(r'\bRIP=([0-9a-f]+)',cpu_text,re.I)
            in_task=len(rip)==1 and any(symbols['task%d_loop'%task]<=int(rip[0],16)<
                symbols['task%d_end'%task] for task in (0,1))
            require('HLT=1' not in cpu_text,'Guest halted before completing the owner campaign')
            if not in_task:
                monitor.command('cont');continue
            cpu=evidence.cpu_state(cpu_text)
            polled=protocol.physical_words(result['poll_commands'][0],monitor.human(result['poll_commands'][0]))[0]
            if polled<target:
                monitor.command('cont');continue
            status=monitor.command('query-status')
            require(status['running'] is False and status['status']=='paused','Guest is not stopped')
            pic=monitor.human('info pic')
            snapshot=dict(cpu_text=cpu_text,cpu=cpu,pic_text=pic,stopped_monotonic_ns=time.monotonic_ns(),
                polled_generation=polled,dumps=[])
            index=len(result['snapshots'])
            for name,address,size in (
                ('image',symbols['__kernel_start'],symbols['__bss_start']-symbols['__kernel_start']),
                ('bss',symbols['__bss_start'],symbols['__bss_end']-symbols['__bss_start'])):
                snapshot['dumps'].append(monitor.dump(address,size,folder/('%d-%s.bin'%(index,name)),name))
            observed=evidence.snapshot_state(snapshot,symbols,built['binding']['immutable_sections'])
            require(observed['generation']==polled,'Stopped counter changed within snapshot')
            snapshot['observation']=observed;result['snapshots'].append(snapshot)
            if len(result['snapshots'])<2:target=polled+8;monitor.command('cont')
        require(len(result['snapshots'])==2,'Timed out waiting for actual resumed owner IRQ progress')
        monitor.command('quit');result['returncode']=process.wait(timeout=10)
        require(result['returncode']==0,'QEMU quit failed')
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait(timeout=5)
        result['process_returncode']=process.returncode if process is not None else None
        if monitor is not None:monitor.close()
        else:parent.close()
        child.close();stdout.close();stderr.close();result['finished_monotonic_ns']=time.monotonic_ns()
        for key,name in (('qmp_journal','qmp.jsonl'),('qmp_wire','qmp-wire.jsonl'),
            ('hardware_log','hardware.log'),('stdout','qemu.stdout'),('stderr','qemu.stderr'),('debug','debug.log')):
            if (folder/name).is_file():result[key]=identity(folder/name)
        write_json(folder/'machine.json',result)
    return result


def verify_machine(machine,built,selected_tools):
    require(set(machine)=={'machine','command','started_monotonic_ns','timeout_seconds','launch',
        'snapshots','poll_commands','returncode','finished_monotonic_ns','qmp_journal','qmp_wire',
        'hardware_log','stdout','stderr','debug','process_returncode'},'Machine record inventory differs')
    folder=Path(machine['launch']['path']).parent;launch=protocol.strict_json(read(machine['launch']))
    require(protocol.strict_json((folder/'machine.json').read_bytes())==machine,
            'Complete retained machine record differs')
    require(set(launch)=={'machine','command','started_monotonic_ns','timeout_seconds','qmp_fd',
        'image','points','host_stop_does_not_release_epoch','initial_boot_observation_delay_seconds',
        'polling_strategy'},'Launch record inventory differs')
    require(type(launch['qmp_fd']) is int and launch['qmp_fd']>=3 and
        launch['host_stop_does_not_release_epoch'] is True and launch['image']==built['image'] and
        launch['points']==built['binding']['points'] and launch['initial_boot_observation_delay_seconds']==1 and
        launch['polling_strategy']=='physical generation while running; stop only after threshold',
        'Launch input binding differs')
    require(machine['machine'] in ('pc','q35') and machine['returncode']==machine['process_returncode']==0 and
        0<machine['timeout_seconds']<=180 and all(machine[name]==launch[name] for name in
        ('machine','command','started_monotonic_ns','timeout_seconds')) and
        machine['command']==command(machine['machine'],built['image']['path'],selected_tools['qemu']['path'],
            folder,built['binding']['points'],launch['qmp_fd']),'Actual QEMU command differs')
    require(not read(machine['stdout']) and not read(machine['stderr']) and not read(machine['debug']),
            'Guest emitted failure/debug diagnostics')
    symbols=built['binding']['symbols']
    require(machine['poll_commands']==['xp /1gx 0x%x'%symbols['active_task']],'Polling command inventory differs')
    protocol_result=evidence.qmp_binding(machine);snapshots=machine['snapshots']
    require(len(snapshots)==2,'Expected two independently stopped observations')
    observed=[evidence.snapshot_state(row,symbols,built['binding']['immutable_sections']) for row in snapshots]
    require(all(row['observation']==seen and row['polled_generation']==seen['generation']
        for row,seen in zip(snapshots,observed,strict=True)),'Saved observation summary differs')
    require(observed[0]['generation']>=9 and observed[1]['generation']>=observed[0]['generation']+8 and
        all(b>a for a,b in zip(observed[0]['task_progress'],observed[1]['task_progress'],strict=True)),
        'No actual resumed two-task/owner progress')
    trace=evidence.execution(read(machine['hardware_log']),built['binding']['points'],symbols,
        snapshots[-1]['cpu'],observed[-1]['generation'])
    for snapshot in snapshots:
        evidence.snapshot_state(snapshot,symbols,built['binding']['immutable_sections'],hardware=trace['hardware'])
    return dict(status='PASS',machine=machine['machine'],qmp=protocol_result,observations=observed,
        execution=trace,actual_guest_executions=1,
        actual_later_irq_confirmations=trace['handoffs_confirmed_by_subsequent_actual_irq'],
        callback_ret_alone_is_not_iret_confirmation=True,epoch_release_proved=False)


def tool_inventory(qemu_report):
    qualified=qemu_runtime.verify(qemu_report)
    result={name:identity(sys.executable if name=='python' else shutil.which(name))
            for name in sorted(TOOL_NAMES-{'qemu','qemu_binary'})}
    result.update(qemu=qualified['wrapper'],qemu_binary=qualified['binary'])
    return result


def verify_build(built,repository,selected_tools):
    read(built['owner_report']);owner=owner_builder.verify(built['owner_report']['path'])
    require(set(built['providers'])=={'schedule','restore','irq','owner'},'Provider inventory differs')
    require(owner['object']==built['providers']['owner']['object'] and
        owner['object_binding']==built['providers']['owner']['owner_report_object_binding'],
        'Another owner object was selected')
    for name,record in built['providers'].items():
        read(record['object']);read(record['source'])
        if name=='owner':
            require(record['source']==owner['compiler_input'],'Owner compiler input differs')
            continue
        source_path,source_sha,object_sha,aliases=PROVIDERS[name]
        compiler=owner['qualification']['compiler']
        expected_generation='fresh original b19 profile'
        if name=='irq':
            compiler=record['compiler'];read(compiler);read(record['rf_compiler_report'])
            rf_directory=Path(compiler['path']).parent
            require(record['rf_compiler_report']==identity(rf_directory/'report.json') and
                record['rf_qualification']==rf_bootstrap.validate_compiler(rf_directory) and
                record['rf_qualification']['profile']==IRQ_PROFILE and
                compiler['sha256']==record['rf_qualification']['artifacts']['compiler-rebuilt-2'],
                'Separate RF compiler qualification differs')
            expected_generation='fresh separate RF profile'
        require(record['source']==identity(repository/source_path) and record['source']['sha256']==source_sha and
            record['compiler']==compiler and record['aliases']==aliases and
            record['pinned_legacy_object_sha256']==object_sha and len(record['compilations'])==2 and
            record['compiler_generation']==expected_generation,
            'Provider source/qualification differs')
        for compilation in record['compilations']:
            require(compilation['command']==[record['compiler']['path']] and
                compilation['environment']=={'PATH':''} and compilation['returncode']==0 and
                compilation['cwd']==str(Path(record['object']['path']).parent) and
                compilation['object']['sha256']==object_sha and not read(compilation['stderr']),
                'Actual provider compilation differs')
            read(compilation['object'])
        require(record['original_object']==record['compilations'][0]['object'],
                'Original provider object differs')
        original=read(record['original_object'])
        text=alias_relation(original,read(record['object']),aliases)
        require(record['whole_text_bytes']==text['size'] and
                record['whole_text_sha256']==hashlib.sha256(text['data']).hexdigest(),
                'Provider complete text receipt differs')
        if name=='irq':require(record['whole_text_sha256']==RF_TEXT_SHA,'RF text lock differs')
        command=[selected_tools['objcopy']['path']]
        for old,new in sorted(aliases.items()):command+=['--redefine-sym',old+'='+new]
        command+=[record['original_object']['path'],record['object']['path']]
        require(record['alias_command']==command,'Provider alias command differs')
    for name in ('observer','guest','image','caller_source','linker_source'):read(built[name])
    require(built['caller_source']==identity(repository/CALLER) and built['caller_source']['sha256']==CALLER_SHA and
        built['linker_source']==identity(repository/LINKER) and built['linker_source']['sha256']==LINKER_SHA and
        built['caller_macros']==[] and built['fixture_changed'] is False and built['old_harness_changed'] is False and
        built['fresh_provider_compiler_executions']==6 and built['irq_profile']==IRQ_PROFILE and
        built['original_497_byte_irq_profile_changed'] is False,'Frozen caller/linker or build scope differs')
    commands=[
        [selected_tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(repository/CALLER),'-o',built['observer']['path']],
        [selected_tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
         '-T',str(repository/LINKER),'-o',built['guest']['path'],built['observer']['path'],
         *[built['providers'][name]['object']['path'] for name in ('schedule','restore','irq','owner')]],
        [selected_tools['objcopy']['path'],'-O','elf32-i386',built['guest']['path'],built['image']['path']]]
    require(built['commands']==commands,'Exact image build commands differ')
    require(binding(built['guest']['path'],built['image']['path'],built['providers'],repository,selected_tools)==
        built['binding'],'Complete linked image binding changed')
    return built


def verify(value,repository):
    report=protocol.strict_json(Path(value).read_bytes()) if isinstance(value,(str,Path)) else value
    require(report['schema']==SCHEMA and report['status']=='PASS','Expected a complete owner guest report')
    require(report['full_linux_acceptance']=='HOLD' and report['production_default_changed'] is False and
        report['epoch_release_proved'] is False and report['complete_runtime_stack_qualified'] is False and
        report['irq_profile']==IRQ_PROFILE and report['original_497_byte_irq_profile_changed'] is False,
        'Guest report scope was broadened')
    require(set(report['tools'])==TOOL_NAMES,'Tool inventory differs')
    for row in report['tools'].values():read(row)
    read(report['qemu_qualification']);qemu=qemu_runtime.verify(report['qemu_qualification']['path'])
    require(report['tools']['qemu']==qemu['wrapper'] and report['tools']['qemu_binary']==qemu['binary'],
            'QEMU runtime qualification differs')
    require(report['source_inputs']==sources(repository),'Guest source inventory changed')
    for row in report['source_inputs'].values():read(row)
    require(set(report['frozen_source_copies'])==set(report['source_inputs']),
            'Frozen source snapshot inventory differs')
    for path,row in report['frozen_source_copies'].items():
        require(read(row)==read(report['source_inputs'][path]),'Frozen source snapshot differs')
    require(report['artifact_files']==census(Path(report['output'])),'Complete artifact inventory differs')
    built=verify_build(report['build'],repository,report['tools'])
    require([row['machine'] for row in report['machines']]==['pc','q35'],'Exact PC/Q35 campaign differs')
    seen=[verify_machine(row,built,report['tools']) for row in report['machines']]
    require(seen==report['observations'],'Saved full guest observer result differs')
    return dict(status='PASS',boots=2,hardware_irqs=sum(row['execution']['actual_hardware_irqs'] for row in seen),
        selected_frame_returns=sum(row['execution']['native_selected_frame_returns'] for row in seen),
        handoffs_confirmed_by_subsequent_actual_irq=sum(row['actual_later_irq_confirmations'] for row in seen),
        guest_executions_added=0,native_target_executions_added=0,
        full_linux_acceptance='HOLD',epoch_release_proved=False)


def census(output):
    result={}
    for path in sorted(output.rglob('*')):
        if path==output/'report.json' or path.is_dir():continue
        require(path.is_file() and not path.is_symlink() and path.stat().st_nlink==1,
                'Evidence artifact is not a unique regular file')
        result[str(path.relative_to(output))]=identity(path)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository-root',type=Path,default=ROOT)
    parser.add_argument('--owner-report',type=Path)
    parser.add_argument('--rf-compiler-dir',type=Path)
    parser.add_argument('--qemu-report',type=Path)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--timeout',type=int,default=120)
    parser.add_argument('--build-only',action='store_true')
    parser.add_argument('--verify-report',type=Path)
    args=parser.parse_args();repository=args.repository_root.resolve();load(repository)
    if args.verify_report:
        require(not(args.owner_report or args.rf_compiler_dir or args.qemu_report or args.output or args.build_only),
                'Conflicting saved replay arguments')
        print(json.dumps(verify(args.verify_report,repository),sort_keys=True));return
    require(args.output and args.owner_report and args.rf_compiler_dir and args.qemu_report and 0<args.timeout<=180,
            'Explicit owner, separate RF compiler and QEMU qualifications and fresh output required')
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(out),repository=str(repository),
        full_linux_acceptance='HOLD',production_default_changed=False,epoch_release_proved=False,
        complete_runtime_stack_qualified=False,
        irq_profile=IRQ_PROFILE,original_497_byte_irq_profile_changed=False,
        interrupt_scope='fixed one BSP, two permanent kernel integer contexts')
    try:
        selected_tools=tool_inventory(args.qemu_report)
        result.update(tools=selected_tools,source_inputs=sources(repository),
            qemu_qualification=identity(args.qemu_report))
        copies=out/'inputs';copies.mkdir();result['frozen_source_copies']={}
        for index,(path,row) in enumerate(sorted(result['source_inputs'].items())):
            saved=copies/('%03d-'%index+Path(path).name);saved.write_bytes(read(row))
            result['frozen_source_copies'][path]=identity(saved)
        result['build']=build_image(repository,args.owner_report.resolve(),args.rf_compiler_dir.resolve(),out,selected_tools)
        write_json(out/'build.json',result['build']);verify_build(result['build'],repository,selected_tools)
        if args.build_only:
            result['status']='LINKED_ONLY'
            print(json.dumps(dict(status=result['status'],build=identity(out/'build.json'),
                guest=result['build']['guest']),sort_keys=True));return
        result['machines']=[];result['observations']=[]
        for machine in ('pc','q35'):
            row=run_guest(machine,result['build'],selected_tools,out/machine,args.timeout)
            result['machines'].append(row)
            result['observations'].append(verify_machine(row,result['build'],selected_tools))
            print(machine+' owner IRQ PASS',flush=True)
        require(result['source_inputs']==sources(repository),'Guest source changed during campaign')
        result['artifact_files']=census(out);result['status']='PASS'
        result['saved_replay']=verify(result,repository)
        print(json.dumps(result['saved_replay'],sort_keys=True))
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(out/'report.json',result)


if __name__=='__main__':main()
