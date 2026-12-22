#!/usr/bin/env python3
"""Review original guest evidence without loading or executing native code.

This driver uses this preserved workspace and the exact supplied raw archive.
Its virtual read-only Path view maps original AI395 identities to already
hashed archive bytes; it never rewrites original receipts or qualifies the
external QEMU/Python/host-tool executables as local tools.
"""
from __future__ import annotations
import ctypes
import hashlib
import json
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tarfile
from unittest.mock import patch

BASE = Path('/workspace/scratch/6caa50edc224/ext2-dir-guest-r1')
ROOT = BASE / 'HeptaKernel'
ARCHIVE = BASE / 'evidence-r2/raw-evidence.tar.xz'
REMOTE = '/home/qq/.heptakernel-active-6caa/ext2-dir-emit-guest-r1'
REPORT = BASE / 'root-review-r2.json'
sha = lambda b: hashlib.sha256(b).hexdigest()
expected_archive = '5eb3cd4857f3f4f9cffe45d0353ff69108c85a35892ccf81b6d3f300773077b0'

def main():
    raw = ARCHIVE.read_bytes()
    assert len(raw) == 2438464 and sha(raw) == expected_archive
    data, inventory = {}, {}
    with tarfile.open(ARCHIVE, 'r|xz') as archive:
        for member in archive:
            name = PurePosixPath(member.name)
            assert member.isfile() and not member.issym() and not member.islnk()
            assert not name.is_absolute() and '..' not in name.parts
            assert str(name) == member.name and member.name not in data
            payload = archive.extractfile(member).read()
            assert len(payload) == member.size
            data[member.name] = payload
            inventory[member.name] = dict(bytes=len(payload), mode=member.mode,
                                          sha256=sha(payload))
    assert len(data) == 3215 and sum(v['bytes'] for v in inventory.values()) == 292815999
    manifest = json.loads(data['manifest.json'])
    assert data['manifest.json'] == (BASE / 'evidence-r2/manifest.json').read_bytes()
    entries = {r['path']: r for r in manifest['files']}
    assert len(entries) == len(manifest['files']) and set(data) == set(entries) | {'manifest.json'}
    by_original = {}
    for name, row in entries.items():
        assert inventory[name] == {k: row[k] for k in ('bytes', 'mode', 'sha256')}
        assert row['original_path'] not in by_original
        by_original[row['original_path']] = name
    assert manifest['original_run_statuses'] == {'campaign-r1':'FAIL','campaign-r2':'PASS','saved-r2':'PASS'}

    def read(path):
        return data[by_original[str(path)]]
    def jread(path):
        return json.loads(read(path))
    def original_identity(row):
        b = read(row['path'])
        assert len(b) == row['bytes'] and sha(b) == row['sha256'], row['path']
        return b
    def cohort(name):
        return jread(REMOTE + '/' + name + '/report.json')
    failed, fresh, saved = (cohort(n) for n in ('campaign-r1','campaign-r2','saved-r2'))
    for name, wanted in [('campaign-r1','FAIL'),('campaign-r2','PASS'),('saved-r2','PASS')]:
        r = cohort(name)
        assert r['status'] == wanted and r['default_runtime_integrated'] is False
        assert r['full_linux_acceptance'] == 'HOLD'
        prefix = 'payload' + REMOTE + '/' + name + '/'
        actual = {p[len(prefix):]: v for p,v in inventory.items()
                  if p.startswith(prefix) and p != prefix + 'report.json'}
        assert actual == r['artifacts'], name
    assert (failed['actual_subject_compilations'],failed['actual_core_gate_compilations'],
            failed['actual_native_gate_calls'],failed['actual_guest_executions']) == (10,1,1,0)
    assert failed['guest_results'] == [] and failed['runtime_qualified'] is False
    assert (fresh['actual_subject_compilations'],fresh['actual_core_gate_compilations'],
            fresh['actual_native_gate_calls'],fresh['actual_guest_executions'],
            fresh['actual_coordinator_calls'],fresh['actual_native_snapshot_calls'],
            fresh['actual_native_sector_reads']) == (10,1,1,8,84,8,106500)
    assert (saved['actual_subject_compilations'],saved['actual_core_gate_compilations'],
            saved['actual_native_gate_calls'],saved['actual_guest_executions'],
            saved['actual_native_owner_calls']) == (0,0,1,0,0)
    assert original_identity(saved['original_report']) == read(REMOTE+'/campaign-r2/report.json')
    terminal = json.loads((BASE/'evidence-r2/terminal-observation-r2.json').read_bytes())
    assert terminal == jread(REMOTE+'/terminal-observation-r2.json')
    for name in ('campaign-r1','campaign-r2','saved-r2'):
        original_identity(terminal['runs'][name]['report'])
        assert terminal['runs'][name]['scalars'] == {
            k:v for k,v in cohort(name).items() if not isinstance(v,(list,dict))}

    # The original process statuses and streams, including the failed cohort,
    # remain separate. No process is started by this review.
    compilers = 0
    for cohort_name, r in [('campaign-r1',failed),('campaign-r2',fresh)]:
        out = REMOTE+'/'+cohort_name
        for name,row in r['objects'].items():
            source = original_identity(row['source'])
            obj = original_identity(row['object'])
            original_identity(row['linked_object'])
            original_identity(row['compiler'])
            assert row['identical_real_compilations'] == len(row['compile_outputs']) == 2
            for i, value in enumerate(row['compile_outputs']):
                assert original_identity(value) == obj
                stem = out+'/objects/'+name+'/compile-'+str(i)
                command, status = jread(stem+'.command.json'), jread(stem+'.status.json')
                assert command['argv'] == [row['compiler']['path']]
                assert command['stdin_bytes'] == len(source) and command['stdin_sha256'] == sha(source)
                assert command['environment'] == {'PATH':''}
                assert status['status']=='PASS' and status['exit_code']==0
                assert status['process_started'] is True and status['output_capture_complete'] is True
                assert status['timed_out'] is False and read(stem+'.stderr') == b''
                assert status['stdout_bytes']==len(obj) and read(stem+'.stdout')==obj
                compilers += 1
        gate = r['gate']
        source = original_identity(gate['source']); obj = original_identity(gate['object'])
        original_identity(gate['shared'])
        stem = out+'/gate/gate.compile'
        cmd, st = jread(stem+'.command.json'), jread(stem+'.status.json')
        assert cmd['stdin_bytes']==len(source) and cmd['stdin_sha256']==sha(source)
        assert st['exit_code']==0 and st['status']=='PASS' and st['process_started'] is True
        assert st['timed_out'] is False and st['output_capture_complete'] is True
        assert read(stem+'.stdout')==obj and read(stem+'.stderr')==b''
        compilers += 1
    assert compilers == 22
    for name in ('campaign-r1','campaign-r2','saved-r2'):
        out=REMOTE+'/'+name
        assert jread(out+'/admission/gate-call.json') == dict(status='PASS',actual_native_gate_calls=1,code=0)
        gate_result=read(out+'/admission/gate-output.bin')
        assert gate_result[:8]==b'HIALVO01' and struct.unpack_from('<3Q',gate_result,8)==(4,7,3)
        order=struct.unpack_from('<4Q',gate_result,32)
        assert set(order)==set(range(4)) and all(order.index(i)<order.index(3) for i in range(3))
        assert gate_result[64:]==b'\0'*(len(gate_result)-64)
    for name,expected in [('launch-r1.json',[1]),('launch-r2.json',[0,0])]:
        launches=jread(REMOTE+'/'+name)
        assert [r['exit_code'] for r in launches]==expected
        for row in launches:
            original_identity(row['stdout']); original_identity(row['stderr'])
            assert row['finished_unix']>=row['started_unix']

    assert len(fresh['sources'])==80
    assert set(fresh['sources'])==set(fresh['qualifications']['source_paths'])
    current_local=0
    for name,row in fresh['sources'].items():
        b=read(REMOTE+'/HeptaKernel/'+name)
        assert row==dict(bytes=len(b),sha256=sha(b))
        assert b==read(REMOTE+'/campaign-r2/inputs/'+name)
        local=ROOT/name
        if local.is_file():
            assert local.read_bytes()==b
            current_local+=1
    packet=json.loads((BASE/'candidate-files.json').read_bytes())
    for row in packet:
        if row['path'].startswith('validation/'):
            p=BASE/'evidence-r2'/Path(row['path']).name
        else:
            p=ROOT/row['path']
        b=p.read_bytes()
        assert len(b)==row['bytes'] and sha(b)==row['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==row['blob']
        if not row['path'].startswith('validation/'):
            assert read(REMOTE+'/HeptaKernel/'+row['path'])==b

    # Import only the retained pure Python oracle and binary parsers. Block all
    # subprocess launch and native library loading for the remaining review.
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    import ext2_dir_emit_guest_support as support
    def prohibited(*args,**kwargs):
        raise AssertionError('This review may not execute native code or commands')
    original_read=Path.read_bytes
    def archive_read(self):
        key=str(self)
        if key in by_original:
            return read(key)
        assert not key.startswith('/home/qq/'), key
        return original_read(self)
    relocated_identities=[]
    def original_identity_paths(value):
        if isinstance(value,list):
            return [original_identity_paths(v) for v in value]
        if not isinstance(value,dict):
            return value
        result={k:original_identity_paths(v) for k,v in value.items()}
        if {'path','bytes','sha256'} <= result.keys() and result['path'].startswith(str(ROOT)+'/'):
            local=Path(result['path'])
            remote=REMOTE+'/HeptaKernel/'+str(local.relative_to(ROOT))
            b=original_read(local)
            assert b==read(remote) and len(b)==result['bytes'] and sha(b)==result['sha256']
            relocated_identities.append(dict(local=str(local),original=remote))
            result['path']=remote
        return result
    with patch.object(Path,'read_bytes',archive_read), patch.object(subprocess,'Popen',prohibited), patch.object(ctypes,'CDLL',prohibited):
        cases=support.cases()
        assert [c['name'] for c in cases]==['real-1024','real-2048','real-4096','maximum']
        assert fresh['component_contract']==original_identity_paths(support.linear.check_contract())
        assert len(relocated_identities)==11
        for name,row in fresh['objects'].items():
            obj=read(row['object']['path'])
            if name=='snapshot':
                assert support.original_guest.native_binding(obj,read(row['linked_object']['path']),support.EXPORTS[name])==row['binding']
                assert read(row['source']['path'])==support.snapshot_builder.compose_source()
            else:
                assert support.ordinary_object(obj,name)==row['binding']
                assert read(row['source']['path'])==read(REMOTE+'/HeptaKernel/'+support.SOURCES[name])
        ordinary=[read(fresh['objects'][n]['object']['path']) for n in support.ORDINARY]
        assert support.common.bundle(ordinary)==read(REMOTE+'/campaign-r2/admission/bundle.bin')
        assert read(REMOTE+'/campaign-r2/admission/bundle.bin')==read(REMOTE+'/saved-r2/admission/bundle.bin')
        # Static gate text binding; the original caller's loaded-memory check
        # is retained as evidence and is not presented as a new root load.
        for r in (failed,fresh):
            obj=support.common.elf(read(r['gate']['object']['path']))
            so=support.common.elf(read(r['gate']['shared']['path']))
            code=obj['sections']['.text']['data']
            assert so['sections']['.text']['data']==code
            assert sha(code)==r['gate']['binding']['complete_text_sha256']
        # Demonstrate the preserved first linker failure from its real ELF.
        bad=support.elf(read(REMOTE+'/campaign-r1/builds/real-1024/guest.elf'))
        assert any(s['type']==1 and s['address']==0 and s['flags']==6 for s in bad['segments'])
        observations=[]
        independent_walks=[]
        case_receipts=[]
        for case in cases:
            built=fresh['builds'][case['name']]
            for k in ('observer','linked','image','include'):
                original_identity(built[k])
            assert read(built['include']['path'])==support.case_include(case)
            assert built['plan']==case['plan'] and built['image_input']==dict(bytes=len(case['image']),sha256=sha(case['image']))
            linked,converted=read(built['linked']['path']),read(built['image']['path'])
            binding=support.executable_binding(fresh['objects'],linked,converted,case['plan'])
            assert binding==built['binding']
            disassembly=read(str(PurePosixPath(built['observer']['path']).parent/'disassemble.stdout'))
            assert support.original_guest.observer_io_binding(read(built['observer']['path']),disassembly)==built['observer_io_binding']
            for board in ('pc','q35'):
                out=REMOTE+'/campaign-r2/guests/'+case['name']+'-'+board
                row=jread(out+'/report.json')
                assert row==fresh['guest_results'][len(observations)]
                assert row['status']=='PASS' and row['guest_process_started'] is True
                assert row['guest_launch_attempted'] is True and row['guest_return_code']==33 and row['timed_out'] is False
                assert row['board']==board and row['case']==case['name']
                assert row['disk']==row['final_disk'] and row['disk_unchanged'] is True
                assert original_identity(row['disk'])==case['image']
                assert original_identity(row['debug'])==b'EXT2EMIT_PASS\n'
                assert read(out+'/qemu.stdout')==b'' and read(out+'/qemu.stderr')==b''
                assert jread(out+'/qemu.command.json')==row['command']
                argv=row['command']['argv']
                assert argv[argv.index('-machine')+1]==board and argv[argv.index('-kernel')+1]==built['image']['path']
                assert all(json.loads(argv[i+1])['read-only'] is True for i,v in enumerate(argv) if v=='-blockdev')
                trace=original_identity(row['trace'])
                observation=support.observe(trace,case,binding,linked)
                assert observation==row['observation']==saved['observations'][len(observations)]
                observations.append(observation)
                # Second cursor parser follows actual context bytes and decodes
                # every dirent in full real-directory walks against debugfs.
                pos=0
                dtype_by_mode={0o010000:1,0o020000:2,0o040000:4,0o060000:6,0o100000:8,0o120000:10,0o140000:12}
                for group,request in enumerate(case['plan']):
                    cursor=request['cursor']; decoded=[]; call_count=0
                    for iteration in range(128):
                        words=struct.unpack_from('<24Q',trace,pos)
                        assert words[3:6]==(group,iteration,cursor)
                        code=words[6]; pos+=192
                        assert trace[pos:pos+40]==support.plan_bytes([request]); pos+=40
                        context=trace[pos+64:pos+64+support.CONTEXT_BYTES]
                        pos+=support.CONTEXT_BYTES+128
                        output=trace[pos+64:pos+64+support.OUTPUT_BYTES]
                        pos+=support.OUTPUT_BYTES+128
                        after=struct.unpack_from('<Q',context,8)[0]
                        call_count+=1
                        if code<1<<63:
                            at=0
                            while at<code:
                                ino,cookie,size=struct.unpack_from('<QQH',output,at)
                                assert size>=24 and size%8==0 and at+size<=code
                                name=output[at+19:at+size].split(b'\0',1)[0]
                                assert name and b'/' not in name
                                decoded.append((ino,name,output[at+18]))
                                at+=size
                            assert at==code
                        if not request['walk'] or code==0:
                            break
                        assert 0<code<=support.OUTPUT_BYTES and after>cursor
                        cursor=after
                    else:
                        raise AssertionError('Actual context cursor failed to terminate')
                    if request['walk'] and case['name']!='maximum':
                        fixture=case['fixtures'][request['inode']]
                        wanted=[]
                        for line in fixture['listing'].splitlines():
                            if line==b'':
                                continue
                            cells=line.split(b'/')
                            assert len(cells)==8 and cells[0]==cells[-1]==b''
                            if int(cells[1])==0:
                                assert line==b'/0/000000/0/0//0/'
                                continue
                            wanted.append((int(cells[1]),cells[5],dtype_by_mode[int(cells[2],8)&0o170000]))
                        assert decoded==wanted and after==len(fixture['directory'])
                        independent_walks.append(dict(case=case['name'],board=board,inode=request['inode'],
                            records=len(decoded),calls=call_count,final_cursor=after))
                assert trace[pos:pos+8]==b'HEX2EMF1'
                case_receipts.append(dict(case=case['name'],board=board,trace_bytes=len(trace),trace_sha256=sha(trace),
                    coordinator_calls=observation['coordinator_calls'],sector_reads=observation['native_sector_reads']))
        assert len(observations)==8 and sum(r['coordinator_calls'] for r in observations)==84
        assert sum(r['native_sector_reads'] for r in observations)==106500
        assert len(independent_walks)==12 and sum(r['records'] for r in independent_walks)==498
        # Recheck the original controls as pure byte observations; no new guest.
        first=cases[0];built=fresh['builds'][first['name']]
        trace=read(REMOTE+'/campaign-r2/guests/real-1024-pc/trace.bin')
        controls=fresh['observer_controls']
        assert controls==saved['observer_controls']
        assert controls['original_trace']==dict(bytes=len(trace),sha256=sha(trace))
        assert len(controls['controls'])==5
        for row in controls['controls']:
            if 'offset' in row:
                altered=bytearray(trace)
                assert altered[row['offset']]==row['original']
                altered[row['offset']]^=1
                assert altered[row['offset']]==row['changed']
                changed=bytes(altered)
            else:
                assert row['removed_bytes']==1
                changed=trace[:-1]
            try:
                support.observe(changed,first,built['binding'],read(built['linked']['path']))
            except AssertionError:
                pass
            else:
                raise AssertionError('Root byte observation accepted altered trace')

    # All four original tool trees are included and were hashed above. Check
    # their precise supplied binary identities; external emulator executable
    # bytes are not in this archive and are not claimed to be reread here.
    q=fresh['qualifications']
    for row in (q['ordinary']['core_binary'],q['ordinary']['views_binary'],q['kernel_binary'],q['disjoint_binary']):
        original_identity(row)
    original_identity(q['ordinary']['core_original_bootstrap'])
    qemu=q['qemu']
    qm=json.loads(original_identity(qemu['manifest']))
    original_identity(qemu['launcher'])
    assert {r['path']:{k:r[k] for k in ('bytes','mode','sha256')} for r in qm['files']}==qemu['complete_file_inventory']
    assert len(qm['files'])==169
    result=dict(schema='heptakernel.ext2-dir-emit-guest-root-review.v1',status='PASS',
        archive=dict(bytes=len(raw),sha256=sha(raw),members=len(data),all_member_bytes=292815999),
        all_archive_member_hash_size_mode_and_safe_inventory_checked=True,
        exact_cohort_sources_checked=80,matching_local_source_files=current_local,
        publication_blob_identities_checked=len(packet),original_compiler_processes_checked=22,
        original_contract_path_identities_relocated_after_complete_byte_match=11,
        original_native_gate_receipts_checked=3,original_terminal_statuses=manifest['original_run_statuses'],
        four_complete_source_object_executable_bindings_checked=True,
        complete_actual_guest_traces_reobserved=8,original_coordinator_calls_reobserved=84,
        original_native_snapshot_calls_observed=8,original_sector_reads_observed=106500,
        original_byte_mutation_controls_reobserved=5,real_complete_walks=independent_walks,
        full_real_directory_records_compared_against_debugfs=498,cases=case_receipts,
        original_qemu_manifest_members=169,external_qemu_runtime_bytes_reread_by_root=False,
        external_python_and_host_tool_executables_reread_by_root=False,
        actual_new_compilations=0,actual_new_native_calls=0,actual_new_guest_executions=0,
        default_runtime_integrated=False,full_linux_acceptance='HOLD',
        driver=dict(bytes=Path(__file__).stat().st_size,sha256=sha(Path(__file__).read_bytes())))
    REPORT.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps(result,sort_keys=True))

if __name__=='__main__':
    main()
