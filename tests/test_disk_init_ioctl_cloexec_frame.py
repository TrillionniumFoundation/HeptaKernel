#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the native ioctl frame with unchanged descriptor and FIONREAD owners.

Every real-owner call compares complete guarded roots. A separate import-double
library checks structural status and full-width reply handling only. No
privileged terminal, page table or guest executes in this host qualification.
"""
from __future__ import annotations
import argparse, ctypes as C, gzip, json, re, shutil, struct, subprocess, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Descriptor ioctl qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_disk_init_usercopy_frame as prior
import disk_init_owned_fionread_runtime_support as readable
import disk_init_usercopy_frame_build_support as native
import disk_init_usercopy_providers_build_support as providers
import userviews_contract as contract
import linux_owned_cloexec_reference as linux_reference
M=(1<<64)-1
SET,CLEAR,AVAILABLE=0x5451,0x5450,0x541b
words,sha,identity=prior.words,native.sha,native.identity


def descriptor_result(state,fd,command):
    """Decode only the selected descriptor fields used by retained F_SETFD.

    The owner does not inspect unrelated descriptors, OFDs, inode data or the
    execution-pin tail. Their validity is a separate kernel invariant.
    """
    fd &= 0xffffffff
    if fd>=8:return -9,state
    generation,obj,mode,reserved=struct.unpack_from('<4Q',state,32*fd)
    if reserved or mode>3 or (obj==0)!=(mode==0):return -5,state
    if mode==0:return -9,state
    tag,flags=struct.unpack_from('<2Q',state,256+16*fd)
    if tag!=generation or flags>1:return -5,state
    after=bytearray(state)
    struct.pack_into('<Q',after,264+16*fd,int((command&0xffffffff)==SET))
    return 0,bytes(after)


def cases():
    for mode in (1,2,3):
        for append in (0,1024):
            for target in (0,1):
                for alias in (0,1):
                    for sequence in ([SET,SET],[CLEAR,CLEAR],[SET,CLEAR,SET],[CLEAR,SET,CLEAR]):
                        yield dict(label=f'sequence-{mode}-{append}-{target}-{alias}-{sequence}',
                            mode=mode,append=append,target_flags=target,alias_flags=alias,commands=sequence)
    for pointer in (0,1,4095,0x600fff,0x40210080,0x140210080,1<<47,(1<<63)-1,M,0xffff800000000000):
        for command in (SET,CLEAR):
            yield dict(label=f'ignored-pointer-{pointer:x}-{command}',pointer=pointer,commands=[command],
                target_flags=1,alias_flags=1)
    for high in (1<<32,1<<63,0xffffffff00000000):
        for field in ('nr','fd','command'):
            for command in (SET,CLEAR):
                values=dict(nr=16,fd=0,commands=[command])
                if field=='command':values['commands']=[high|command]
                else:values[field]=high|(16 if field=='nr' else 0)
                yield dict(label=f'independent-{field}-{high:x}-{command}',pointer=M,alias_flags=1,**values)
    for fd in (2,7,8,0xffffffff,(1<<32)|7,(1<<63)|7,0xffffffff00000007,(1<<63)|8):
        for command in (SET,CLEAR,0x1234,0xffffffff):
            for pointer in (0,M):
                yield dict(label=f'badfd-{fd:x}-{command}-{pointer:x}',fd=fd,commands=[command],pointer=pointer)
    for command in (0,0x1234,0xffffffff,(1<<32)|0x1234):
        for pointer in (0,0x600080,0x40200080,1<<63):
            for target in (0,1):
                for alias in (0,1):
                    yield dict(label=f'unknown-{command:x}-{pointer:x}-{target}-{alias}',commands=[command],
                        pointer=pointer,target_flags=target,alias_flags=alias)
    for selected in range(8):
        for command in (SET,CLEAR):
            yield dict(label=f'selected-slot-{selected}-{command}',selected=selected,fd=selected,
                alias=(selected+1)%8,target_flags=1,alias_flags=0,commands=[command])
    for size in (0,4096):
        for cursor in (0,4096,1<<32,(1<<63)-1):
            yield dict(label=f'file-shape-{size}-{cursor}',size=size,cursor=cursor,commands=[SET,CLEAR])
    changes=[('selected-reserved',24,1),('selected-tag',256,99),('selected-flags',264,2),
        ('selected-mode',16,4),('selected-zero-object',8,0),('selected-object-unread',8,99),
        ('unrelated-reserved',3*32+24,1),('unrelated-tag',256+3*16,99),
        ('alias-flags-unread',280,99),('ofd-count-unread',384+40,99),
        ('ofd-flags-unread',384+32,M),('cursor-unread',384+16,1<<63),
        ('inode-size-unread',776,M),('inode-generation-unread',768,M),
        ('pin-magic-unread',8992,0),('pin-epoch-unread',9000,M),
        ('pin-active-unread',9008,M),('pin-version-unread',9016,M)]
    for label,offset,value in changes:
        yield dict(label=label,change=[offset,value],commands=[SET,CLEAR])
    for generation in (0,1,M-1,M):
        yield dict(label=f'paired-generation-{generation}',generation=generation,commands=[SET,CLEAR])
    for mode in (1,2,3):
        for pointer in (0x600000,0x600ffc):
            yield dict(label=f'retained-fionread-{mode}-{pointer:x}',mode=mode,pointer=pointer,
                commands=[SET,AVAILABLE,CLEAR,AVAILABLE])
    for at in (0,8,16,24):
        yield dict(label=f'stopped-{at}',process_word=at,status=17,commands=[SET,CLEAR])
    for i,size in enumerate((160,4096,prior.CONTEXT_BYTES)):
        for amount in (0,size-1,size+1):
            lengths=[160,4096,prior.CONTEXT_BYTES];lengths[i]=amount
            yield dict(label=f'shape-{i}-{amount}',lengths=lengths,status=1,commands=[SET,CLEAR])
    for name,value,status in [('cs',0x18,3),('ss',0x10,3),('rip',0,4),('rsp',0,4),('flags',2,5),('rcx',0,6),('r11',0,6)]:
        yield dict(label=f'frame-{name}',frame_word=[name,value],status=status,adapter_reset=True,commands=[SET,CLEAR])


def controlled_cases():
    for status in (1,2,0xffffffff):
        for command in (SET,CLEAR):
            yield dict(label=f'controlled-structural-{status}-{command}',commands=[command],
                controlled_status=status,controlled_reply=0x8877665544332211)
    for reply in (0,1,1<<32,1<<63,M,-5,-9,-25,-95,0x1234567887654321):
        for command in (SET,CLEAR):
            yield dict(label=f'controlled-full64-{reply}-{command}',commands=[command],
                controlled_status=0,controlled_reply=reply)


def reference_cases(report):
    controls=json.loads(Path(report['controls']['path']).read_bytes())
    assert set(report['campaigns'])=={'host','pc','q35'}
    observed={}
    for board,campaign in report['campaigns'].items():
        assert campaign['status']=='PASS'
        observed[board]={(row['index'],row['step']):row['observed'] for row in campaign['rows']}
    assert observed['host']==observed['pc']==observed['q35']
    for index,control in enumerate(controls):
        # This resident graph admits append, not O_NONBLOCK. Keep the observed
        # commands and flag bits exact; unsupported reference setups are omitted.
        if control['flags']&~1024:continue
        kind=control['kind']
        yield dict(label='pinned-linux-'+control['label'],reference_fixture=index,
            reference_observed=[observed['pc'][(index,step)] for step in range(len(control['commands']))],
            commands=control['commands'],nr=control['nr'],pointer=control['pointer'],
            fd=M if kind==3 else control['fd_high'],closed=kind==4,
            mode=1 if kind==1 else 2 if kind==2 else 3,append=control['flags'],
            size=control['size'],cursor=control['cursor'],
            target_flags=control['target_flags'],alias_flags=control['alias_flags'])


def observed_flags(state,fd):
    return -9 if struct.unpack_from('<Q',state,32*fd+16)[0]==0 else struct.unpack_from('<Q',state,264+16*fd)[0]


def persist_root(out,blobs,raw):
    digest=sha(raw)
    if digest not in blobs:
        path=out/'roots'/(digest+'.bin.gz');path.parent.mkdir(exist_ok=True)
        path.write_bytes(gzip.compress(raw,mtime=0))
        blobs[digest]=dict(logical_bytes=len(raw),sha256=digest,compressed=identity(path))
    return digest


def run_case(case,function,library,out,blobs):
    selected=case.get('selected',0);alias=case.get('alias',1)
    model=readable.graph.layout(mode=case.get('mode',3),cursor=case.get('cursor',7),
        size=case.get('size',64),fd=selected,alias=alias,append=case.get('append',0))
    model.fds[selected][2]=bool(case.get('target_flags',0));model.fds[alias][2]=bool(case.get('alias_flags',1))
    if case.get('closed'):
        result,_=model.operate(2,selected);assert result==0
    if 'reference_fixture' in case:
        model.inodes[0][2][:]=bytes((97+13*i)&255 for i in range(4096))
    state=readable.graph.state_of(model)
    if 'change' in case:state=readable.graph.with_word(state,*case['change'])
    if 'generation' in case:
        state=readable.graph.with_word(state,32*selected,case['generation'])
        state=readable.graph.with_word(state,256+16*selected,case['generation'])
    context=bytearray((43*i+37)&255 for i in range(prior.CONTEXT_BYTES))
    context[prior.PROCESS:prior.PROCESS+32]=bytes(32);context[prior.STATE:prior.STATE+9024]=state
    if 'process_word' in case:context[prior.PROCESS+case['process_word']:prior.PROCESS+case['process_word']+8]=words(1)
    user=bytes((29*i+71)&255 for i in range(4096));rows=[]
    for step,command in enumerate(case['commands']):
        pointer=case.get('pointer',M)
        registers=dict(zip(prior.RAW,struct.unpack('<20Q',prior.frame(16,pointer)),strict=True))
        registers.update(rax=case.get('nr',16),rdi=case.get('fd',selected),rsi=command,rdx=pointer)
        if 'frame_word' in case:registers[case['frame_word'][0]]=case['frame_word'][1]
        raw=words(*(registers[name] for name in prior.RAW));saved=words(*(registers[name] for name in prior.SAVED))
        before=[raw,user,bytes(context)];wanted=[bytearray(value) for value in before]
        roots=[prior.Guarded(value,guard) for value,guard in zip(before,(0x91,0x37,0xd5),strict=True)]
        fp,up,cp=[root.pointer for root in roots]
        entered='status' not in case;controlled='controlled_status' in case
        state=before[2][prior.STATE:prior.STATE+9024];result=owner_result=None;order=[]
        is_cloexec=(command&0xffffffff) in (SET,CLEAR)
        if entered:
            wanted[2][prior.SAVED_AT:prior.SAVED_AT+128]=saved
            wanted[2][prior.REQUEST:prior.REQUEST+136]=saved+bytes(8)
            if is_cloexec:
                if controlled:
                    order=[19];owner_result=case['controlled_status']
                    result=case['controlled_reply'] if owner_result==0 else -5
                    reply=words(case['controlled_reply'])+bytes((17*i+83)&255 for i in range(88))
                    after_state=state
                else:
                    result,after_state=descriptor_result(state,registers['rdi'],command)
                    owner_result=0;reply=words(result)+bytes(88)
                wanted[2][prior.STAGE:prior.STAGE+96]=reply
                wanted[2][prior.STATE:prior.STATE+9024]=after_state
            else:
                owner_result,metadata=readable.remaining(saved,state)
                result=readable.ioctl_result(owner_result)
                if result==0:
                    assert command&0xffffffff==AVAILABLE and 0x600000<=pointer<=0x600ffc
                    wanted[2][prior.STAGE:prior.STAGE+4]=metadata
                    wanted[1][pointer-0x600000:pointer-0x600000+4]=metadata
            wanted[2][prior.ADAPTER:prior.ADAPTER+16]=words(1,result)
            wanted[0][112:120]=words(result)
        elif case.get('adapter_reset'):
            wanted[2][prior.ADAPTER:prior.ADAPTER+16]=bytes(16)
        calls=[];errors=[]
        @prior.CALLBACK
        def callback(identifier,*arguments):
            try:
                args=[value or 0 for value in arguments];calls.append(identifier)
                assert controlled and entered and is_cloexec and identifier==19
                assert args==[cp+prior.REQUEST,128,cp+prior.STAGE,96,cp+prior.STATE,8992]
                normalized=bytearray(saved)
                for at,value in ((0,72),(32,2),(40,int((command&0xffffffff)==SET))):
                    normalized[at:at+8]=words(value)
                assert C.string_at(cp+prior.REQUEST,136)==bytes(normalized)+bytes(8)
                assert C.string_at(cp+prior.SAVED_AT,128)==saved
                assert C.string_at(cp+prior.STATE,9024)==state
                assert C.string_at(fp,160)==raw and C.string_at(up,4096)==user
                C.memmove(cp+prior.STAGE,reply,96)
                return owner_result
            except BaseException as error:
                errors.append(repr(error));return 0xffffffff
        library.install_observer(callback)
        lengths=case.get('lengths',[160,4096,prior.CONTEXT_BYTES])
        status=int(function(fp,lengths[0],up,lengths[1],cp,lengths[2]))
        assert not errors,(case,step,errors)
        assert status==case.get('status',0) and calls==order,(case,step,status,calls)
        actual=[root.read() for root in roots]
        for index,(got,expected) in enumerate(zip(actual,map(bytes,wanted),strict=True)):
            assert got==expected,(case,step,'whole-root',index,next((i for i,(a,b) in enumerate(zip(got,expected)) if a!=b),None))
        if entered and is_cloexec:
            assert actual[1]==user
            assert actual[2][prior.STAGE+96:prior.STAGE+4096]==before[2][prior.STAGE+96:prior.STAGE+4096]
            assert actual[2][prior.REQUEST:prior.REQUEST+136]==saved+bytes(8)
            assert actual[2][prior.SAVED_AT:prior.SAVED_AT+128]==saved
        if 'reference_fixture' in case:
            after_state=actual[2][prior.STATE:prior.STATE+9024]
            actual_result=struct.unpack_from('<Q',actual[0],112)[0]
            actual_result=actual_result if actual_result<1<<63 else actual_result-(1<<64)
            observation=dict(result=actual_result,target_before=observed_flags(state,selected),
                target_after=observed_flags(after_state,selected),alias_before=observed_flags(state,alias),
                alias_after=observed_flags(after_state,alias))
            assert observation==case['reference_observed'][step],(case,step,observation)
        rows.append(dict(case=case,step=step,command=command,status='PASS',structural_status=status,
            result=result,owner_result=owner_result,actual_return_u64=struct.unpack_from('<Q',actual[0],112)[0],
            calls=calls,entered=entered,real_owner=entered and not controlled,cloexec=is_cloexec,
            descriptor_flags_before=[struct.unpack_from('<Q',state,264+16*i)[0] for i in range(8)],
            descriptor_flags_after=[struct.unpack_from('<Q',actual[2],prior.STATE+264+16*i)[0] for i in range(8)],
            full_root_bytes_compared=sum(map(len,actual)),
            before_sha256=[persist_root(out,blobs,value) for value in before],
            after_sha256=[persist_root(out,blobs,value) for value in actual]))
        user,context=actual[1],bytearray(actual[2])
    return rows


def link(out,report,built,owners,controlled):
    name='controlled' if controlled else 'original-owners'
    doubles=prior.DOUBLES
    if not controlled:
        for symbol in ('vfs_fionread_syscalls','vfs_dupfd_syscalls'):
            doubles,count=re.subn(r'uint32_t '+symbol+r'\([^}]+}\n','',doubles);assert count==1
    source=out/(name+'.c');source.write_text(doubles)
    obj=out/(name+'.o');shared=out/(name+'.so')
    objects=[built['native']['path']]+([] if controlled else [row['native']['path'] for row in owners])+[str(obj)]
    commands=[[report['tools']['cc']['path'],'-O2','-fPIC','-fno-stack-protector','-c',str(source),'-o',str(obj)],
        [report['tools']['ld']['path'],'-shared','-Bsymbolic','-z','noexecstack','-o',str(shared),*objects]]
    for argv in commands:
        index=len(report['commands']);done=subprocess.run(argv,capture_output=True,timeout=60)
        for stream in ('stdout','stderr'):(out/f'command-{index}.{stream}').write_bytes(getattr(done,stream))
        report['commands'].append(dict(argv=argv,returncode=done.returncode,
            **{stream:identity(out/f'command-{index}.{stream}') for stream in ('stdout','stderr')}))
        assert done.returncode==0,done.stderr
    binding=contract.linked_binding(Path(built['native']['path']).read_bytes(),shared,imports=native.IMPORTS,exports=native.EXPORTS)
    owner_bindings=[] if controlled else providers.linked_object_bindings([Path(row['native']['path']).read_bytes() for row in owners],shared)
    library=C.CDLL(str(shared));fn=library.native_disk_init_usercopy_frame
    fn.argtypes,fn.restype=[C.c_void_p,C.c_size_t]*3,C.c_uint32
    library.install_observer.argtypes=[prior.CALLBACK];library.install_observer.restype=None
    parsed=contract.elf(shared.read_bytes());load=C.cast(fn,C.c_void_p).value-parsed['symbols'][native.EXPORT]['value']
    section=parsed['sections']['.text'];address=load+section['address']
    assert C.string_at(address,section['size'])==section['data']
    return fn,library,dict(library=identity(shared),caller_binding=binding,owner_bindings=owner_bindings),address,section['data']


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('native-report','owner-report','fionread-report','linux-reference-report','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--retained-scalar-object',type=Path)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-ioctl-cloexec-caller.v1',status='FAIL',runtime_qualified=False,
        actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD',commands=[])
    try:
        reference=json.loads(args.linux_reference_report.read_bytes())
        assert reference['schema']=='heptakernel.linux-owned-cloexec-reference.v1' and reference['status']=='PASS'
        reference_receipt=linux_reference.verify_saved(reference)
        reference_controls=list(reference_cases(reference))
        report['linux_reference_report']=identity(args.linux_reference_report)
        report['linux_reference_readback']=reference_receipt
        report['reference_scope']=dict(matched_fixtures=len(reference_controls),
            matched_calls=sum(len(case['commands']) for case in reference_controls),
            omitted_fixtures=reference['cases']-len(reference_controls),
            omitted_reason='O_NONBLOCK fixture setup exceeds the resident graph status-flag contract',
            numeric_fd_values_rebased_to_resident_slots=True,guest_address_rights_not_executed_on_host=True,
            compared='actual full64 return and target/alias descriptor flags from all three accepted Linux observations')
        built=native.verify(json.loads(args.native_report.read_bytes()))
        scalar=providers._verify_cloexec(json.loads(args.owner_report.read_bytes()))
        fionread=providers._verify_fionread(json.loads(args.fionread_report.read_bytes()))
        for name in ('native_report','owner_report','fionread_report'):report[name]=identity(getattr(args,name))
        if args.retained_scalar_object:
            assert args.retained_scalar_object.read_bytes()==Path(scalar['native']['path']).read_bytes()
            report['complete_retained_scalar_object_identical']=identity(args.retained_scalar_object)
        sources=set(native.source_paths())|set(providers.source_paths())|{linux_reference.SOURCE}
        sources.update(Path(m.__file__).resolve() for m in tuple(sys.modules.values())
            if getattr(m,'__file__',None) and Path(m.__file__).resolve().is_relative_to(ROOT) and Path(m.__file__).is_file())
        report['source_inputs']={str(path.relative_to(ROOT)):identity(path) for path in sorted(sources)}
        for name,row in report['source_inputs'].items():
            target=out/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True);data=(ROOT/name).read_bytes()
            assert sha(data)==row['sha256'];target.write_bytes(data)
        report['tools']={name:identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld')}
        report['tools']['python']=identity(sys.executable)
        rows=[];blobs={};bindings=[]
        with gzip.open(out/'calls.jsonl.gz','wt') as trace:
            for controlled in (False,True):
                function,library,binding,address,text=link(out,report,built,[scalar,fionread],controlled)
                bindings.append(binding)
                suite=list(controlled_cases()) if controlled else list(cases())+reference_controls
                for case in suite:
                    for row in run_case(case,function,library,out,blobs):
                        rows.append(row);trace.write(json.dumps(row,sort_keys=True)+'\n')
                assert C.string_at(address,len(text))==text
        native.verify(json.loads(args.native_report.read_bytes()))
        providers._verify_cloexec(json.loads(args.owner_report.read_bytes()))
        providers._verify_fionread(json.loads(args.fionread_report.read_bytes()))
        for name in ('native_report','owner_report','fionread_report'):assert identity(getattr(args,name))==report[name]
        assert identity(args.linux_reference_report)==report['linux_reference_report']
        assert linux_reference.verify_saved(reference)==reference_receipt
        for row in report['tools'].values():assert identity(row['path'])==row
        for name,row in report['source_inputs'].items():
            assert identity(ROOT/name)==row and sha((out/'inputs'/name).read_bytes())==row['sha256']
        for digest,row in blobs.items():
            assert identity(row['compressed']['path'])==row['compressed']
            raw=gzip.decompress(Path(row['compressed']['path']).read_bytes())
            assert len(raw)==row['logical_bytes'] and sha(raw)==digest
        actual=[row for row in rows if row['real_owner']]
        report.update(status='PASS',native_caller_calls=len(rows),real_owner_calls=len(actual),
            controlled_import_calls=sum('controlled_status' in row['case'] for row in rows),
            successful_cloexec_calls=sum(row['cloexec'] and row['result']==0 for row in actual),
            retained_fionread_calls=sum(row['command']&0xffffffff==AVAILABLE for row in actual),
            ebadf_returns=sum(row['result']==-9 for row in actual),enotty_returns=sum(row['result']==-25 for row in actual),
            internal_eio_returns=sum(row['result']==-5 for row in actual),
            full_root_bytes_compared=sum(row['full_root_bytes_compared'] for row in rows),
            complete_root_blobs=blobs,root_blob_logical_bytes=sum(row['logical_bytes'] for row in blobs.values()),
            root_blob_compressed_bytes=sum(row['compressed']['bytes'] for row in blobs.values()),
            trace=identity(out/'calls.jsonl.gz'),linked_bindings=bindings,
            real_cloexec_calls_have_no_instrumented_imports=True,complete_loaded_text_unchanged=True,
            selected_descriptor_only_changes=True,complete_root_and_guard_comparison=True,
            every_source_tool_report_and_root_blob_reread=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:native.write_json(out/'report.json',report)
    print(json.dumps({name:report[name] for name in ('status','native_caller_calls','real_owner_calls',
        'controlled_import_calls','successful_cloexec_calls','ebadf_returns','enotty_returns','internal_eio_returns')}))


if __name__=='__main__':main()
