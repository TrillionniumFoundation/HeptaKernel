#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute unchanged NONBLOCK histories with explicit106 source provenance.

The selected604 pinned-Linux campaign is separately reverified. These new
histories are host observations, not new executions of the pinned kernel.
"""
from __future__ import annotations
import argparse,hashlib,json,shutil,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('NONBLOCK Linux reference requires assertions')
import linux_ofd_nonblock_reference as baseline
import linux_nonblock_runtime_reference as original
import linux_fionbio_runtime_reference as reference_bridge
ROOT=Path(original.__file__).resolve().parents[1]
ADDITIONAL_ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/'tests/linux_reference/nonblock_runtime_init.c'
SCHEMA='heptakernel.linux-nonblock106-runtime-reference.v1'
FIELDS=('nr','rdi','rsi','rdx','r10','r8','r9','action')
MASK=(1<<64)-1
sha,identity,save=baseline.sha,baseline.identity,baseline.save


def verify_selected_reference(report):
    """Run the unchanged selected604 verifier at its recorded original root."""
    return reference_bridge.verify_selected_reference(report)


def source_roots(selected):
    roots=dict(runtime=str(ROOT),additional_tests=str(ADDITIONAL_ROOT),
        selected_reference=str(Path(selected['source_repository']).resolve()))
    assert Path(original.__file__).resolve()==ROOT/'tests/linux_nonblock_runtime_reference.py'
    assert Path(reference_bridge.__file__).resolve()==ROOT/'tests/linux_fionbio_runtime_reference.py'
    assert SOURCE.resolve()==ROOT/'tests/linux_reference/nonblock_runtime_init.c'
    return roots


def source_paths(selected):
    roots=source_roots(selected)
    paths={Path(__file__).resolve(),Path(original.__file__).resolve(),
        Path(reference_bridge.__file__).resolve(),Path(baseline.__file__).resolve(),
        SOURCE.resolve(),*map(Path,selected['source_inputs'])}
    assert all(path.is_absolute() and path==path.resolve() and path.is_file()
        and any(path.is_relative_to(Path(root)) for root in roots.values()) for path in paths)
    assert hashlib.sha1(b'blob '+str(SOURCE.stat().st_size).encode()
        +b'\0'+SOURCE.read_bytes()).hexdigest()=='7c96fe549d3815682a88356c08352afe15380823'
    return paths


def encoded_row(row):
    assert set(FIELDS)<=set(row)
    assert all(type(row[key]) is int and 0<=row[key]<=MASK for key in FIELDS)
    assert row['action']==0
    return struct.pack('<8Q',*(row[key] for key in FIELDS))


def encode(rows,payloads):
    assert len(payloads)==2 and all(0<len(raw)<=4096 for raw in payloads)
    assert 3<=len(rows)<=64 and len({row['label'] for row in rows})==len(rows)
    assert rows[0]['nr']==9 and rows[0]['rsi']==(len(rows)-1)*4096
    assert rows[-1]['nr']==60 and 0<=rows[-1]['rdi']<=124
    return struct.pack('<8s7Q',b'NBHREQ01',1,len(rows),64,
        len(payloads[0]),len(payloads[1]),4096,0)+b''.join(encoded_row(row) for row in rows)+b''.join(payloads)


def signed(value):
    return value-(1<<64) if value>>63 else value


def decode(raw,rows):
    offset=0
    def take(size):
        nonlocal offset
        value=raw[offset:offset+size]
        assert len(value)==size,('short Linux observation',offset,size,len(raw))
        offset+=size
        return value
    assert struct.unpack('<8s7Q',take(64))==(b'NBHOBS01',1,len(rows),len(rows)-1,64,4096,390,8)
    uts=take(390)
    kernel={key:uts[index*65:(index+1)*65].split(b'\0',1)[0].decode('ascii','replace')
        for index,key in enumerate(('sysname','nodename','release','version','machine','domainname'))}
    assert kernel['sysname']=='Linux' and kernel['machine']=='x86_64'
    observations=[]
    for index,row in enumerate(rows[:-1]):
        record_offset=offset
        assert struct.unpack('<Q',take(8))[0]==index
        assert take(64)==encoded_row(row),('echoed input differs',index)
        returned=struct.unpack('<Q',take(8))[0]
        memory_offset=offset;memory=take(4096)
        observations.append(dict(index=index,label=row['label'],result=returned,
            signed_result=signed(returned),record_offset=record_offset,
            memory_offset=memory_offset,memory_bytes=4096,memory_sha256=sha(memory)))
    assert observations[0]['signed_result']>=0 and observations[0]['result']%4096==0
    terminal_offset=offset
    assert take(8)==b'NBHTERM1' and take(64)==encoded_row(rows[-1])
    descriptors=[]
    for fd in range(8):
        status,cloexec,cursor=struct.unpack('<3Q',take(24))
        descriptors.append(dict(fd=fd,status_flags=signed(status),
            descriptor_flags=signed(cloexec),cursor=signed(cursor)))
    terminal_memory_offset=offset
    terminal_memory=take(4096)
    assert take(8)==b'NBHEND01' and offset==len(raw)
    return dict(kernel=kernel,rows=observations,completed_returns=len(rows)-1,
        input_syscalls=len(rows),terminal_input_offset=terminal_offset,
        terminal_memory_offset=terminal_memory_offset,terminal_memory_sha256=sha(terminal_memory),
        final_descriptors=descriptors,raw_bytes=len(raw),raw_sha256=sha(raw),
        exit_return_fabricated=False,observations_from_real_Linux_syscalls=True)


def corruption_controls(raw,rows):
    terminal=454+(len(rows)-1)*4176
    cases=[]
    for label,at in (('magic',0),('version',8),('row-count',16),('completed-count',24),
                     ('memory-size',40),('first-index',454),('echoed-input',462),
                     ('terminal-marker',terminal)):
        changed=bytearray(raw);changed[at]^=1;cases.append((label,bytes(changed)))
    cases.extend((('truncated',raw[:-1]),('trailing',raw+b'\0')))
    rejected=[]
    for label,changed in cases:
        try:decode(changed,rows)
        except (AssertionError,struct.error):rejected.append(label)
        else:raise AssertionError(('malformed observation accepted',label))
    assert len(rejected)==10
    return dict(count=10,rejected=rejected,changed_observations_executed=False,
        valid_but_different_syscall_returns_are_not_parser_errors=True)


def verify_saved(report):
    if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
    assert report['schema']==SCHEMA and report['status']=='OBSERVED'
    assert report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD'
    assert report['new_pinned_kernel_executions']==report['heptakernel_guest_executions']==0
    assert report['expected_responses_in_input'] is False
    assert report['descriptor_numbers_rebased'] is False
    for row in report['source_inputs'].values():
        assert identity(row['path'])=={k:row[k] for k in ('path','bytes','sha256')}
        assert identity(row['snapshot']['path'])==row['snapshot']
        assert row['snapshot']['sha256']==row['sha256'] and row['snapshot']['bytes']==row['bytes']
    for row in report['tools'].values():assert identity(row['path'])==row
    for key in ('init','inputs','plan','observation','stderr','selected_reference'):
        assert identity(report[key]['path'])==report[key]
    selected=json.loads(Path(report['selected_reference']['path']).read_bytes())
    checked=verify_selected_reference(selected)
    assert report['source_roots']==source_roots(selected)
    assert set(report['source_inputs'])=={str(path) for path in source_paths(selected)}
    assert report['observer_source']==identity(SOURCE)
    for index,path in enumerate(sorted(source_paths(selected))):
        item=report['source_inputs'][str(path)]
        snapshot=Path(report['output'])/'sources'/('%04d-'%index+path.name)
        assert item['snapshot']['path']==str(snapshot)
        assert snapshot.read_bytes()==path.read_bytes()
    assert selected['status']=='PASS' and selected['development_host_only'] is False
    assert selected['selected_pinned_reference_qualified'] is True and selected['host_effects_match_pinned'] is True
    assert checked==report['selected_reference_reverification']
    rows=json.loads(Path(report['plan']['path']).read_bytes())
    initial=[]
    for item in report['files']:
        for key in ('initial','final'):assert identity(item[key]['path'])==item[key]
        initial.append(Path(item['initial']['path']).read_bytes())
        final=Path(item['final']['path']).read_bytes()
        assert len(final)<=4096 and sha(final)==item['final_sha256']
        assert final.hex()==item['final_hex']
    assert Path(report['inputs']['path']).read_bytes()==encode(rows,initial)
    raw=Path(report['observation']['path']).read_bytes()
    observed=decode(raw,rows)
    assert observed==report['observed'] and corruption_controls(raw,rows)==report['corruption_controls']
    for key in ('sysname','release','version','machine'):
        assert observed['kernel'][key]==selected['campaigns']['host']['kernel'][key]
    assert report['actual_process_returncode']==rows[-1]['rdi']
    assert report['target_history_syscalls']==len(rows) and report['extra_final_fd_query_syscalls']==24
    assert report['started_monotonic_ns']<report['finished_monotonic_ns']
    return dict(status='VERIFIED',actual_host_history_syscalls=len(rows),
        full_buffer_observations=len(rows),final_fd_queries=24,
        selected_pinned_cases_reverified=604,new_pinned_kernel_executions=0,
        host_kernel_identity_matches_selected_host_observation=True)


def run(output,rows,payloads,reference_report):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    reference_report=Path(reference_report).resolve()
    report=dict(schema=SCHEMA,status='FAIL',runtime_qualified=False,full_linux_acceptance='HOLD',
        output=str(output),new_pinned_kernel_executions=0,heptakernel_guest_executions=0,
        expected_responses_in_input=False,descriptor_numbers_rebased=False,commands=[])
    def write_report():save(output/'report.json',report)
    try:
        selected=json.loads(reference_report.read_bytes())
        checked=verify_selected_reference(selected)
        assert selected['status']=='PASS' and selected['development_host_only'] is False
        assert selected['selected_pinned_reference_qualified'] is True and selected['host_effects_match_pinned'] is True
        report.update(selected_reference=identity(reference_report),selected_reference_reverification=checked,
            source_roots=source_roots(selected),observer_source=identity(SOURCE))
        sources={}
        for index,path in enumerate(sorted(source_paths(selected))):
            item=identity(path);target=output/'sources'/('%04d-'%index+path.name)
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
            item['snapshot']=identity(target);sources[str(path)]=item
        gcc=Path(shutil.which('gcc') or '').resolve();assert gcc.is_file()
        tools=dict(gcc=identity(gcc),python=identity(Path(sys.executable).resolve()))
        program=output/'linux-observer'
        command=[str(gcc),'-O2','-fno-builtin','-fno-stack-protector','-fno-pie','-no-pie',
            '-nostdlib','-static','-Wl,--build-id=none','-o',str(program),str(SOURCE)]
        compiled=subprocess.run(command,capture_output=True,timeout=60)
        (output/'compile.stdout').write_bytes(compiled.stdout);(output/'compile.stderr').write_bytes(compiled.stderr)
        report['commands'].append(command);assert compiled.returncode==0,compiled.stderr.decode(errors='replace')
        plan=output/'plan.json';save(plan,rows)
        inputs=output/'inputs.bin';inputs.write_bytes(encode(rows,payloads))
        files=[]
        for name,payload in zip(('alpha','beta'),payloads,strict=True):
            path=output/(name+'-initial.bin');path.write_bytes(payload)
            files.append(dict(name=name,initial=identity(path)))
        work=output/'filesystem';work.mkdir()
        started=time.monotonic_ns()
        process=subprocess.run([str(program)],input=inputs.read_bytes(),capture_output=True,cwd=work,timeout=60)
        finished=time.monotonic_ns()
        observation=output/'observed.bin';observation.write_bytes(process.stdout)
        stderr=output/'run.stderr';stderr.write_bytes(process.stderr)
        report.update(started_monotonic_ns=started,finished_monotonic_ns=finished,
            actual_process_returncode=process.returncode,observation=identity(observation),stderr=identity(stderr),
            init=identity(program),inputs=identity(inputs),plan=identity(plan),source_inputs=sources,tools=tools)
        write_report()
        assert process.returncode==rows[-1]['rdi'],('actual raw exit differs',process.returncode,process.stderr)
        observed=decode(process.stdout,rows)
        for item in files:
            path=work/item['name'];content=path.read_bytes();assert len(content)<=4096
            item.update(final=identity(path),final_hex=content.hex(),final_sha256=sha(content))
        report.update(status='OBSERVED',observed=observed,files=files,
            target_history_syscalls=len(rows),extra_final_fd_query_syscalls=24,
            corruption_controls=corruption_controls(process.stdout,rows),
            selected_pinned_same_history_equivalence_claimed=False,
            selected_pinned_reference_cases=604,host_history_is_separate_fresh_execution=True)
        write_report();report['reverification']=verify_saved(report);write_report()
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:write_report()
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ('plan','alpha','beta','linux-reference','output'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args()
    report=run(args.output,json.loads(args.plan.read_bytes()),
        [args.alpha.read_bytes(),args.beta.read_bytes()],args.linux_reference)
    print(json.dumps(dict(status=report['status'],actual_host_history_syscalls=report['target_history_syscalls'],
        new_pinned_kernel_executions=0,report=str(args.output/'report.json'))))


if __name__=='__main__':main()
