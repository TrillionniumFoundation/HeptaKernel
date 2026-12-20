#!/usr/bin/env python3
"""Read every archived byte and replay saved transport data without execution."""
import hashlib,json,struct,tarfile
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parent
ARCHIVE=ROOT/'complete-evidence.tar.gz'
MANIFEST=ROOT/'archive-manifest.json'
MASK=(1<<64)-1
VALUES=(0,1,22,(1<<32)-1,1<<32,(1<<32)+1,1<<63,(1<<63)+7,MASK-21,MASK-7,MASK-1,MASK)
COUNTS=((0,7),(1,MASK),((1<<32)+3,1<<63),(MASK,MASK-1))
PRIORS=((0,MASK),((1<<63)+31,(1<<32)+0x1234))
EXPECTED=dict(native_entries=368,boot_observe_native_entries=16,total_native_function_entries=384,
    controlled_terminal_calls=560,controlled_idt_calls=368,controlled_tss_calls=192,
    memory_capture_entries=16,refusal_entries=352,repeated_root_calls=184)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def identity(raw):return dict(bytes=len(raw),sha256=sha(raw))
def main():
    manifest_raw=MANIFEST.read_bytes();assert identity(manifest_raw)==dict(bytes=95764,sha256='5006a6df65e778aa901bfa9c31993775107bb41870bfb78dc546932c142d748a')
    manifest=json.loads(manifest_raw);raw=ARCHIVE.read_bytes()
    assert identity(raw)==dict(bytes=2025439,sha256='9021d5ea5b5ea63c2f4a62d97ff57110f874a0c734276f70b78d95b77f213c6c')
    assert manifest['artifact_files']==len(manifest['files'])==531
    assert manifest['status']=='PASS'and manifest['all_original_run_artifacts_included']
    files={}
    with tarfile.open(ARCHIVE,'r:gz')as archive:
        for member in archive.getmembers():
            name=member.name;path=PurePosixPath(name)
            assert member.isfile() and not path.is_absolute()and '..'not in path.parts
            assert name not in files and name in manifest['files'],name
            stream=archive.extractfile(member);assert stream is not None
            data=stream.read();assert identity(data)==manifest['files'][name],name
            files[name]=data
    assert set(files)==set(manifest['files'])
    transport=json.loads(files['transport/report.json'])
    driver=json.loads(files['orchestration/driver-report.json'])
    assert files['transport/report.json']==(ROOT/'transport-report.json').read_bytes()
    assert files['orchestration/driver-report.json']==(ROOT/'driver-report.json').read_bytes()
    assert files['orchestration/driver.py']==(ROOT/'driver.py').read_bytes()
    assert transport['schema']=='heptakernel.disk-init-activation-start-transport.v2'
    assert transport['status']==driver['status']=='PASS'
    assert driver['actual_counts']==EXPECTED
    assert {key:transport[key]for key in EXPECTED}==EXPECTED
    assert transport['guest_executions']==transport['privileged_calls']==0
    assert transport['runtime_qualified']is False and transport['full_linux_acceptance']=='HOLD'
    assert transport['memory_admission_boundary_only']is True
    assert transport['memory_admission_provider_linked']is False
    assert transport['original_privileged_terminal_objects_linked']is False
    assert driver['candidate_patch_only']is True and driver['candidate_source_commit']is None
    assert driver['original_base_commit']=='6ecc1e90e29ef065b6a0885526fdd034226fe293'
    assert driver['producer_inputs_unchanged']and driver['candidate_sources_unchanged']
    assert driver['sources_exact_original_git_blobs_except_declared_patch']
    assert files['producer-snapshot-before.json']==files['producer-snapshot-after.json']
    assert len(driver['patch'])==7
    patch={}
    for name,row in driver['patch'].items():
        data=files['candidate-sources/'+name]
        assert identity(data)==dict(bytes=row['candidate_bytes'],sha256=row['candidate_sha256']),name
        patch[name]=identity(data)
    source_counts={}
    for prefix in ('activation-component','boot-observe-component','transport'):
        report=json.loads(files[prefix+'/report.json'])
        assert report['status']==('PASS'if prefix=='transport'else'COMPILED')
        for name,row in report['source_inputs'].items():
            data=files[prefix+'/inputs/'+name]
            assert identity(data)=={key:row[key]for key in ('bytes','sha256')},name
        source_counts[prefix]=len(report['source_inputs'])
    assert identity(files['transport/traces.json'])=={key:transport['traces'][key]for key in ('bytes','sha256')}
    seed=files['transport/seed.bin'];assert len(seed)==32
    assert identity(seed)=={key:transport['seed'][key]for key in ('bytes','sha256')}
    traces=json.loads(files['transport/traces.json']);assert len(traces)==368
    index=0;terminals=0;successes=0;repeats=0;cases=[(0,s)for s in VALUES]+[(s,MASK)for s in VALUES[1:]]
    for counts in COUNTS:
        for priors in PRIORS:
            for idt_status,tss_status in cases:
                before=struct.pack('<4Q',counts[0],priors[0],counts[1],priors[1])
                runtime=hashlib.shake_256(seed+struct.pack('<6Q',*counts,*priors,idt_status,tss_status)).digest(512)
                for repeat in range(2):
                    row=traces[index];index+=1
                    assert (row['idt_status'],row['tss_status'],row['repeat'])==(idt_status,tss_status,repeat)
                    assert bytes.fromhex(row['before_observation'])==before
                    assert bytes.fromhex(row['before_runtime'])==runtime
                    words=list(struct.unpack('<4Q',before));words[0]=(words[0]+1)&MASK
                    events=[[1,transport['idtr_scalar'],*words]];words[1]=idt_status
                    if idt_status==0:
                        words[2]=(words[2]+1)&MASK;events.append([2,32,*words]);words[3]=tss_status
                    result=idt_status if idt_status else tss_status
                    observation=[len(events),0]+[word for event in events for word in event]
                    observation+=[0]*(50-len(observation))
                    assert row['result']==result and row['observations']==observation
                    after=struct.pack('<4Q',*words);want=bytearray(runtime);telemetry=row['telemetry']
                    assert telemetry['entry_rsp']!=0 and telemetry['entry_rsp']%16==0
                    if result==0:
                        struct.pack_into('<Q',want,232,telemetry['entry_rsp'])
                        assert (telemetry['admitted'],telemetry['fatal'],telemetry['fatal_status'])==(1,0,0)
                        successes+=1
                    else:
                        assert (telemetry['admitted'],telemetry['fatal'],telemetry['fatal_status'])==(0,1,result)
                    assert row['boot_observe_native_entries']==int(result==0)
                    assert bytes.fromhex(row['after_observation'])==after
                    assert bytes.fromhex(row['after_runtime'])==want
                    before,runtime=after,bytes(want);terminals+=len(events);repeats+=repeat
    assert (index,terminals,successes,repeats)==(368,560,16,184)
    binding=transport['production_transport_binding'];observer=binding['memory_rsp_observation']
    assert len(bytes.fromhex(binding['memory_rsp_capture_bytes_hex']))==34
    assert binding['status_bits']==binding['terminal_status_bits']==observer['status_bits']==64
    assert (observer['event'],observer['root_bytes'],observer['value_kind'])==(2,[512],'caller-rsp-u64')
    assert observer['full_width_failure_guard']is True
    assert binding['memory_rsp_value_capture_bytes_hex']==observer['value_capture_bytes_hex']=='4889e1'
    report=dict(schema='heptakernel.activation-transport-archive-readback.v1',status='PASS',
        archive=identity(raw),manifest=identity(manifest_raw),artifact_files=len(files),
        complete_member_bytes=sum(len(data)for data in files.values()),
        source_inputs_verified=source_counts,candidate_sources=patch,
        original_base_commit=driver['original_base_commit'],candidate_patch_only=True,
        candidate_source_commit=None,source_fix_published_as='4490005b400431e9360cf58e2dfd5c987ec856ef',
        original_actual_counts=EXPECTED,replayed_saved_trace_entries=index,
        replayed_complete_payload_bytes=index*544,original_guard_bytes_checked_by_native_run=transport['guard_bytes_compared'],
        additional_native_entries=0,additional_linux_syscalls=0,additional_guest_executions=0,
        executes_archived_programs=False,full_runtime_qualified=False,full_linux_acceptance='HOLD')
    (ROOT/'archive-readback.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({key:report[key]for key in ('status','artifact_files','complete_member_bytes',
        'source_inputs_verified','replayed_saved_trace_entries','replayed_complete_payload_bytes',
        'additional_native_entries','additional_guest_executions')},sort_keys=True))
if __name__=='__main__':main()
