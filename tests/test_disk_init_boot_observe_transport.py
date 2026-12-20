#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run five exact production observation transports with ordinary host providers.

The observer is the original admitted HIA object. Controlled loader/timer
providers only record scalar arguments and return a selected u64. Hardware
provider behavior and guest execution are not claimed by this host campaign.
"""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-observation transport requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_boot_observe_build_support as native
import disk_init_boot_observe_transport_binding as transport
from hia_object_snapshot import sealed_objects,verify_originals

SCHEMA='heptakernel.disk-init-boot-observe-transport.v2'
BOOT=ROOT/'arch/x86_64/disk_init_boot.S'
PROVIDERS=ROOT/'tests/fixtures/disk_init_boot_observe_transport.c'
MASK=(1<<64)-1
COUNTS=(0,1,(1<<32)-1,1<<32,MASK-1,MASK)
OLD_STATUS=(0,MASK,(1<<32)+1)
PROVIDER_STATUS=(0,6,17,1<<32,(1<<32)+16,MASK)
SEED=bytes.fromhex('5291d8844c5bf32f291e4f6d687247e0a966645dd75f68d0d5061f16ad4ecb51')
GUARD_BEFORE=b'\x69'*64
GUARD_AFTER=b'\xb7'*64
ROOTS={'runtime':512,'loader':16,'timer':16}
EXPORTS={name:'native_disk_init_'+name for name in
         ('memory_admit','loader_alias_retire','anon_start','timer_start','boot_progress')}


def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve(),
        Path(transport.__file__).resolve(),BOOT,PROVIDERS})


def planned_cases():
    rows=[dict(name=f'memory-{index}',kind='memory',index=index,
               count=0,old_status=0,provider_status=0) for index in range(16)]
    for kind in ('loader','timer'):
        for ci,count in enumerate(COUNTS):
            for si,status in enumerate(OLD_STATUS):
                for pi,provider in enumerate(PROVIDER_STATUS):
                    rows.append(dict(name=f'{kind}-{ci}-{si}-{pi}',kind=kind,index=0,
                        count=count,old_status=status,provider_status=provider))
    assert len(rows)==232 and len({row['name'] for row in rows})==232
    return rows


def initial_roots(case):
    result={name:bytearray(hashlib.shake_256(SEED+case['name'].encode()+name.encode()).digest(size))
            for name,size in ROOTS.items()}
    if case['kind']!='memory':
        struct.pack_into('<QQ',result[case['kind']],0,case['count'],case['old_status'])
    return {name:bytes(raw) for name,raw in result.items()}


def prediction(case,before,captured_rsp):
    after={name:bytearray(raw) for name,raw in before.items()}
    if case['kind']=='memory':
        assert 0<captured_rsp<=MASK and captured_rsp%16==0
        struct.pack_into('<Q',after['runtime'],232,captured_rsp)
        returned,path,entries,providers=0,0,1,0
    else:
        struct.pack_into('<QQ',after[case['kind']],0,(case['count']+1)&MASK,case['provider_status'])
        returned=case['provider_status'];path=int(returned!=0);entries,providers=2,1
    return {name:bytes(raw) for name,raw in after.items()},returned,path,entries,providers


def fixture_source():
    fragments=transport.production_fragments(BOOT.read_bytes())
    lines=['.text\n']
    for name in ('memory','loader','timer'):
        lines.append('.globl run_'+name+'\n.type run_'+name+',@function\nrun_'+name+':\n    subq $8,%rsp\n')
        if name=='memory':
            lines.append('    movq %rsp,captured_entry_rsp(%rip)\ndescriptor_activate_return:\nactivation_start_guard_return:\n')
        else:
            prior='pages_call_return' if name=='loader' else 'setup_call_return'
            lines.append('    xorl %eax,%eax\n'+prior+':\n    testq %rax,%rax\n    jne fatal_status\n')
            if name=='loader':lines.append('elf_pages_guard_return:\n')
        lines.append(fragments[name].decode())
        lines.append('    movq $0,transport_path(%rip)\n    addq $8,%rsp\n    ret\n.size run_'+name+',.-run_'+name+'\n')
    # Keep every production conditional jump in its exact near-jump encoding.
    lines.append('.space 256,0x90\nfatal_status:\n    movq $1,transport_path(%rip)\n    addq $8,%rsp\n    ret\n.data\n')
    for name,size in ROOTS.items():
        symbol={'runtime':'exec_fetch_context','loader':'loader_alias_retire_state','timer':'timer_start_state'}[name]
        lines.append('.balign 16\n.globl '+name+'_guarded\n'+name+'_guarded:\n.space 64\n.globl '+symbol+'\n'+symbol+':\n')
        if name=='runtime':lines.append('.globl runtime_state\nruntime_state:\n')
        lines.append('.space '+str(size)+'\n.space 64\n')
    for name,size in (('paging_request',320),('pml4',24576),('loader_alias_retire_receipt',64),
                      ('irq_state',256),('gs_descriptor',32),('irq_stack',262144)):
        lines.append('.balign 16\n.globl '+name+'\n'+name+':\n.space '+str(size)+'\n')
    lines.append('.globl irq_top\nirq_top:\n.section .note.GNU-stack,"",@progbits\n')
    return ''.join(lines).encode()


def command(output,name,argv,commands,**options):
    argv=list(map(str,argv));result=subprocess.run(argv,capture_output=True,timeout=60,**options)
    (output/(name+'.stdout')).write_bytes(result.stdout)
    (output/(name+'.stderr')).write_bytes(result.stderr)
    commands.append(dict(argv=argv,returncode=result.returncode))
    assert result.returncode==0,(name,result.stderr.decode(errors='replace'))


def native_binding(part,path):
    text=native.text_bindings({native.EXPORT:part['caller']},path)
    original=native.elf(Path(part['caller']['path']).read_bytes())
    linked=native.elf(Path(path).read_bytes())
    source=original['sections']['.hia.abi'];actual=linked['sections']['.hia.abi']
    assert source['data']==actual['data'] and source['size']==actual['size']
    assert '.hia.babi' not in linked['sections']
    return dict(text=text,abi_bytes=actual['size'],abi_sha256=native.sha(actual['data']),
                original_object_sha256=part['caller']['object_sha256'])


def replay(rows):
    planned=planned_cases();assert len(rows)==len(planned)
    counts=dict(harness_cases=0,native_entries=0,controlled_provider_calls=0,
                normal_returns=0,fatal_returns=0,memory_cases=0,loader_cases=0,timer_cases=0)
    for row,case in zip(rows,planned):
        assert row['case']==case
        before=initial_roots(case)
        assert row['before']=={name:raw.hex() for name,raw in before.items()}
        after,returned,path,entries,providers=prediction(case,before,row['captured_entry_rsp'])
        assert row['after']=={name:raw.hex() for name,raw in after.items()}
        assert row['guards']=={name:(GUARD_BEFORE+GUARD_AFTER).hex() for name in ROOTS}
        assert (row['returned'],row['path'])==(returned,path)
        observed=row['provider_observation']
        assert observed['calls']==providers
        if providers:
            assert observed['arguments']==row['expected_provider_arguments'] and all(observed['arguments'])
            assert observed['count_at_entry']==(case['count']+1)&MASK
            assert observed['status_at_entry']==case['old_status']
        else:
            assert observed==dict(calls=0,arguments=[0,0,0],count_at_entry=0,status_at_entry=0)
            assert row['expected_provider_arguments']==[]
        counts['harness_cases']+=1;counts['native_entries']+=entries
        counts['controlled_provider_calls']+=providers
        counts['normal_returns']+=int(path==0);counts['fatal_returns']+=path
        counts[case['kind']+'_cases']+=1
    assert counts==dict(harness_cases=232,native_entries=448,controlled_provider_calls=216,
        normal_returns=52,fatal_returns=180,memory_cases=16,loader_cases=108,timer_cases=108)
    return counts


def readback(report):
    assert report['schema']==SCHEMA and report['status']=='PASS'
    for field in ('native_report','fixture','caller','controlled_provider','library','trace'):
        assert native.identity(report[field]['path'])==report[field]
    part=json.loads(Path(report['native_report']['path']).read_bytes());native.verify(part)
    paths=source_paths();assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in paths}
    for path in paths:
        key=str(path.relative_to(ROOT));receipt=report['source_inputs'][key]
        assert native.identity(path)==receipt
        assert native.sha((Path(report['output'])/'inputs'/key).read_bytes())==receipt['sha256']
    for receipt in report['tools'].values():assert native.identity(receipt['path'])==receipt
    assert Path(report['fixture']['path']).read_bytes()==fixture_source()
    library=Path(report['library']['path']);parsed=native.elf(library.read_bytes())
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    assert report['native_binding']==native_binding(part,library)
    assert report['production_transport_binding']=={stage:transport.bind_site(library,library,symbols,stage,EXPORTS)
                                                    for stage in transport.STAGES}
    assert report['stack']==native.measure_stack(library)
    rows=json.loads(gzip.decompress(Path(report['trace']['path']).read_bytes()))
    counts=replay(rows);assert all(report[key]==value for key,value in counts.items())
    assert report['complete_payload_bytes_compared']==232*544
    assert report['complete_guard_bytes_compared']==232*384
    assert report['guest_executions']==report['privileged_calls']==0
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    for key in ('five_production_observer_calls_copied_verbatim','full_u64_status_forwarded_and_tested',
        'counter_wrap_observed','prior_status_observed_at_provider_entry','provider_arguments_reloaded',
        'caller_rsp_captured_before_native_call','all_root_and_guard_bytes_compared',
        'controlled_providers_not_credited_as_hardware','source_closure_unchanged'):
        assert report[key] is True
    return counts


def run(native_report,output):
    native_report=Path(native_report).resolve();output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),guest_executions=0,
        privileged_calls=0,runtime_qualified=False,full_linux_acceptance='HOLD')
    try:
        original_report=native_report.read_bytes();part=json.loads(original_report);native.verify(part)
        sources={str(p.relative_to(ROOT)):native.identity(p) for p in source_paths()}
        for relative,receipt in sources.items():
            target=output/'inputs'/relative;target.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/relative).read_bytes();assert native.sha(raw)==receipt['sha256'];target.write_bytes(raw)
        tools={name:native.identity(Path(shutil.which(name)).resolve()) for name in ('cc','ld','objdump')}
        tools['python']=native.identity(Path(sys.executable).resolve())
        source,caller,provider,library=(output/name for name in ('transport.S','transport.o','providers.o','transport.so'))
        source.write_bytes(fixture_source());commands=[]
        command(output,'caller',[tools['cc']['path'],'-m64','-c','-fPIC','-nostdlib',source,'-o',caller],commands)
        command(output,'providers',[tools['cc']['path'],'-m64','-O2','-fPIC','-ffreestanding','-fno-stack-protector',
            '-Wall','-Wextra','-Werror','-c',PROVIDERS,'-o',provider],commands)
        paths=[caller,Path(part['caller']['path']),provider]
        hashes=[native.sha(p.read_bytes()) for p in paths]
        with sealed_objects(paths,hashes) as sealed:
            command(output,'link',[tools['ld']['path'],'-shared','-Bsymbolic','--no-undefined','-z','noexecstack',
                '-o',library,*sealed['paths']],commands,pass_fds=sealed['descriptors'])
            verify_originals(paths,sealed['payloads'])
        parsed=native.elf(library.read_bytes());symbols={name:row['value'] for name,row in parsed['symbols'].items()}
        bindings={stage:transport.bind_site(library,library,symbols,stage,EXPORTS) for stage in transport.STAGES}
        original_binding=native_binding(part,library)
        loaded=C.CDLL(str(library));bias=C.cast(getattr(loaded,native.EXPORT),C.c_void_p).value-symbols[native.EXPORT]
        def mapped_text():
            for row in original_binding['text'].values():
                assert native.sha(C.string_at(bias+row['text_base'],row['text_bytes']))==row['loaded_text_sha256']
        mapped_text()
        roots={name:(C.c_ubyte*(size+128)).in_dll(loaded,name+'_guarded') for name,size in ROOTS.items()}
        variables={name:C.c_uint64.in_dll(loaded,name) for name in ('controlled_status','provider_calls',
            'provider_count_at_entry','provider_status_at_entry','transport_path','captured_entry_rsp')}
        provider_args=(C.c_uint64*3).in_dll(loaded,'provider_arguments')
        functions={name:getattr(loaded,'run_'+name) for name in ('memory','loader','timer')}
        for function in functions.values():function.argtypes=[];function.restype=C.c_uint64
        trace=[]
        for case in planned_cases():
            before=initial_roots(case)
            for name,raw in before.items():C.memmove(C.addressof(roots[name]),GUARD_BEFORE+raw+GUARD_AFTER,len(raw)+128)
            for variable in variables.values():variable.value=0
            for index in range(3):provider_args[index]=0
            variables['controlled_status'].value=case['provider_status']
            variables['transport_path'].value=MASK
            returned=functions[case['kind']]()
            rsp=variables['captured_entry_rsp'].value
            expected,expected_result,expected_path,_,_=prediction(case,before,rsp)
            assert returned==expected_result and variables['transport_path'].value==expected_path
            after={name:bytes(raw)[64:-64] for name,raw in roots.items()}
            guards={name:bytes(raw)[:64]+bytes(raw)[-64:] for name,raw in roots.items()}
            assert after==expected and all(raw==GUARD_BEFORE+GUARD_AFTER for raw in guards.values())
            argument_symbols={'loader':('paging_request','pml4','loader_alias_retire_receipt'),
                              'timer':('irq_state','gs_descriptor','irq_top')}.get(case['kind'],())
            expected_args=[bias+symbols[name] for name in argument_symbols]
            trace.append(dict(case=case,before={name:raw.hex() for name,raw in before.items()},
                after={name:raw.hex() for name,raw in after.items()},guards={name:raw.hex() for name,raw in guards.items()},
                returned=returned,path=variables['transport_path'].value,captured_entry_rsp=rsp,
                expected_provider_arguments=expected_args,provider_observation=dict(calls=variables['provider_calls'].value,
                    arguments=list(provider_args),count_at_entry=variables['provider_count_at_entry'].value,
                    status_at_entry=variables['provider_status_at_entry'].value)))
        counts=replay(trace);trace_path=output/'trace.json.gz'
        trace_path.write_bytes(gzip.compress((json.dumps(trace,sort_keys=True,separators=(',',':'))+'\n').encode(),mtime=0))
        mapped_text();native.verify(part)
        assert native_report.read_bytes()==original_report and source.read_bytes()==fixture_source()
        assert sources=={str(p.relative_to(ROOT)):native.identity(p) for p in source_paths()}
        for receipt in tools.values():assert native.identity(receipt['path'])==receipt
        report.update(status='PASS',**counts,source_inputs=sources,tools=tools,commands=commands,
            native_report=native.identity(native_report),fixture=native.identity(source),caller=native.identity(caller),
            controlled_provider=native.identity(provider),library=native.identity(library),trace=native.identity(trace_path),
            native_binding=original_binding,production_transport_binding=bindings,stack=native.measure_stack(library),
            complete_payload_bytes_compared=len(trace)*544,complete_guard_bytes_compared=len(trace)*384,
            five_production_observer_calls_copied_verbatim=True,full_u64_status_forwarded_and_tested=True,
            counter_wrap_observed=True,prior_status_observed_at_provider_entry=True,provider_arguments_reloaded=True,
            caller_rsp_captured_before_native_call=True,all_root_and_guard_bytes_compared=True,
            controlled_providers_not_credited_as_hardware=True,source_closure_unchanged=True)
        assert readback(report)==counts
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:(output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();result=run(args.native_report,args.output)
    print(json.dumps({key:result[key] for key in ('status','harness_cases','native_entries','controlled_provider_calls','guest_executions')}))
