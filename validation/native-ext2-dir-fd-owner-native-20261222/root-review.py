#!/usr/bin/env python3
"""Independent retained-byte and tuple-model review; no native code execution."""
from pathlib import Path, PurePosixPath
import collections,ctypes,functools,hashlib,json,lzma,stat,struct,subprocess,sys,tarfile
from unittest.mock import patch
ACTIVE=Path('/home/qq/.heptakernel-active-6caa')
BASE=ACTIVE/'ext2-dir-fd-owner-native-r2'
PREVIOUS=ACTIVE/'ext2-dir-fd-owner-native-r1'
ROOT=BASE/'HeptaKernel'
OUTPUT=ACTIVE/'ext2-dir-fd-owner-root-review-r2'
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(b):return dict(bytes=len(b),sha256=sha(b))
def read_identity(row):
    b=Path(row['path']).read_bytes()
    assert identity(b)=={k:row[k] for k in ('bytes','sha256')},row['path']
    return b
def read_json(path):return json.loads(Path(path).read_bytes())
def forbidden(*args,**kwargs):raise AssertionError('Root review cannot execute native code or commands')
def artifact_inventory(root):
    root=Path(root)
    return [dict(path=str(p.relative_to(root)),**identity(p.read_bytes()),mode=stat.S_IMODE(p.stat().st_mode))
        for p in sorted(root.rglob('*')) if p.is_file() and p!=root/'report.json' and not p.name.endswith('.new')]
def check_compilation_records(report):
    count=0
    for group,rows in report['compilation_execution_records'].items():
        assert report['actual_'+group+'_compilations']==len(rows)
        for row in rows:
            command=json.loads(read_identity(row['command']))
            status=json.loads(read_identity(row['status']))
            assert row['process_started'] is True and row['exit_code']==0
            assert status['process_started'] is True and status['exit_code']==0 and status['status']=='PASS'
            assert status['output_capture_complete'] is True and status['timed_out'] is False
            assert len(command['argv'])==1 and command['environment']=={'PATH':''}
            count+=1
    return count
def check_sources(report):
    built=json.loads(read_identity(report['build_report']))
    assert len(built['sources'])==81
    for path,row in built['sources'].items():
        b=read_identity(row);rel=path.split('/HeptaKernel/',1)[1]
        assert (Path(built['output'])/'inputs'/rel).read_bytes()==b
    return built

native=read_json(BASE/'campaign-r1/native/report.json')
saved=read_json(BASE/'campaign-r1/saved/report.json')
prior_native=read_json(PREVIOUS/'campaign-r1/native/report.json')
prior_saved=read_json(PREVIOUS/'campaign-r1/saved/report.json')
assert sha((BASE/'campaign-r1/native/report.json').read_bytes())=='b9347e495b235e74b22b7a682647c75d7bc3f422e1c228a0c3572ac9271d46b6'
assert sha((BASE/'campaign-r1/saved/report.json').read_bytes())=='171d1c55660a14209a6232ba8ff22d2f4fef6872a1e09fba088be6749fd90090'
for report,calls in ((prior_native,452),(prior_saved,452),(native,453),(saved,453)):
    assert report['status']=='PASS' and report['native_counts_finalized'] is True
    assert report['owner_calls_completed']==report['owner_call_attempts']==calls
    assert report['control_calls_completed']==report['control_call_attempts']==3
    assert report['actual_native_gate_calls']==report['native_gate_call_attempts']==4
    assert report['entry_call_attempts']==report['entry_calls_completed']
    assert sum(report['entry_calls_completed'].values())==calls+3
    assert report['actual_guest_executions']==0 and report['default_runtime_integrated'] is False
    assert report['full_linux_acceptance']=='HOLD'
    assert report['artifacts']==artifact_inventory(report['output'])
    assert report['new_linux_ext2_mount_or_syscall_calls']==report['new_e2fsprogs_commands']==report['new_toolchain_bootstraps']==0
assert [check_compilation_records(r) for r in (prior_native,prior_saved,native,saved)]==[17,0,17,0]
built=check_sources(native);prior_built=check_sources(prior_native)
source_rows={path:dict(row) for path,row in built['sources'].items()}
for name in ('owner','coordinator','linear','snapshot','emitter'):
    assert built[name+'_compiled']['object']['sha256']==prior_built[name+'_compiled']['object']['sha256']
assert built['owner_compiled']['source']['sha256']=='28cb78b83d0f020e17fbaf108df9c7fdcff9a3e0235a1af0d893d5cad32a6700'
assert read_identity(saved['original'])==(BASE/'campaign-r1/native/report.json').read_bytes()
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_fd_owner_reference as model
import ext2_dir_fd_owner_support as support
import test_ext2_dir_fd_owner as runner
import hia_link_scalar_support as elfs


publication=BASE/'publication-r1'
archive=publication/'raw-evidence.tar.xz';archive_bytes=archive.read_bytes()
assert identity(archive_bytes)==dict(bytes=7081352,sha256='4d5c6adbef4500f40e248a02ec906f97811591f0c1fcd9d14aebfae2cbe92f9b')
manifest_bytes=(publication/'manifest.json').read_bytes()
assert identity(manifest_bytes)==dict(bytes=1118785,sha256='20e3b034e702433e8e0668d816c188966f42a3d08a3348e3c66325e7cfc93f10')
manifest=json.loads(manifest_bytes)
assert all(row['path'].startswith('payload/') for row in manifest['files'])
entries={row['path'][len('payload/'):]:row for row in manifest['files']}
assert len(entries)==len(manifest['files'])==4297
roots=manifest['canonical_roots']
def original_path(name):
    label,relative=name.split('/',1)
    return Path(roots[label])/relative
seen=set();payload_bytes=0
with tarfile.open(archive,'r|xz') as stream:
    for member in stream:
        name=PurePosixPath(member.name)
        assert member.isfile() and not name.is_absolute() and '..' not in name.parts
        assert str(name)==member.name and member.name not in seen
        seen.add(member.name);b=stream.extractfile(member).read()
        assert len(b)==member.size
        if member.name=='manifest.json':
            assert b==manifest_bytes
            continue
        assert member.name.startswith('payload/')
        key=member.name[len('payload/'):];row=entries[key]
        assert identity(b)=={k:row[k] for k in ('bytes','sha256')} and member.mode==row['mode']
        original=original_path(key)
        assert not original.is_symlink() and original.read_bytes()==b
        assert stat.S_IMODE(original.stat().st_mode)==member.mode
        payload_bytes+=len(b)
assert seen=={'manifest.json'}|{'payload/'+k for k in entries}
assert len(seen)==4298 and payload_bytes==58130147
summary=read_json(publication/'summary.json');assert summary['status']=='PASS'
assert summary['complete_executed_total']==dict(compiler_invocations=35,guest_executions=0,native_gate_calls=16,owner_entry_calls=1810,semantic_control_calls=12)
for row in summary['candidate_sources']:
    b=read_identity(row)
    assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==row['git_blob']
    assert (ROOT/row['relative']).read_bytes()==b
diagnostic=json.loads(read_identity(summary['pre_campaign_diagnostic']['receipt']))
assert diagnostic['status']=='PASS'
assert diagnostic['actual_compilations']==1 and diagnostic['actual_native_calls']==diagnostic['actual_guest_executions']==0
diag_source=read_identity(diagnostic['source']);diag_object=read_identity(diagnostic['object'])
read_identity(diagnostic['compiler'])
diag_command=json.loads(read_identity(diagnostic['command']))
diag_status=json.loads(read_identity(diagnostic['compiler_status']))
assert diag_command['argv']==[diagnostic['compiler']['path']]
assert diag_command['stdin_bytes']==len(diag_source) and diag_command['stdin_sha256']==sha(diag_source)
assert diag_status['status']=='PASS' and diag_status['exit_code']==0 and diag_status['process_started'] is True
assert diag_status['output_capture_complete'] is True and diag_status['timed_out'] is False
assert diag_status['stdout_bytes']==len(diag_object) and diag_status['stderr_bytes']==0
assert (PREVIOUS/'owner-compile-diagnostic-r1/owner.compile.stdout').read_bytes()==diag_object
assert (PREVIOUS/'owner-compile-diagnostic-r1/owner.compile.stderr').read_bytes()==b''
assert diagnostic['object']['sha256']==built['owner_compiled']['object']['sha256']
assert summary['pre_campaign_diagnostic']['actual_compilations']==1 and summary['pre_campaign_diagnostic']['actual_native_calls']==0

def compiled_bytes(row,source):
    assert read_identity(row['source'])==source
    obj=read_identity(row['object']);read_identity(row['compiler'])
    assert len(row['outputs'])==len(row['commands'])==len(row['statuses'])==row['identical_real_compilations']==2
    for out,cmd,st in zip(row['outputs'],row['commands'],row['statuses']):
        assert read_identity(out)==obj
        command=json.loads(read_identity(cmd));status=json.loads(read_identity(st))
        assert command['argv']==[row['compiler']['path']]
        assert command['stdin_bytes']==len(source) and command['stdin_sha256']==sha(source)
        assert status['stdout_bytes']==len(obj) and status['stderr_bytes']==0
        assert status['status']=='PASS' and status['exit_code']==0 and status['process_started'] is True
        assert status['output_capture_complete'] is True and status['timed_out'] is False
        stem=Path(cmd['path']).with_name(Path(cmd['path']).name.removesuffix('.command.json'))
        assert Path(str(stem)+'.stderr').read_bytes()==b''
    text=elfs.elf(obj)['sections']['.text']['data']
    assert identity(text)==dict(bytes=row['text_bytes'],sha256=row['text_sha256'])
def check_gate(row):
    b=read_identity(row['gate_output']);read_identity(row['gate_workspace'])
    assert support.gate_header(b)==row['provider_before_caller_order']
    assert json.loads(read_identity(row['gate_status']))==dict(actual_return=0,output=row['gate_output'],workspace=row['gate_workspace'])
    assert row['prelink_code']==0


def check_linked(row):
    check_gate(row);objects=[Path(r['path']) for r in row['objects']]
    for obj in row['objects']:read_identity(obj)
    shared=read_identity(row['shared'])
    assert read_identity(row['bundle'])==support.common.bundle([p.read_bytes() for p in objects])
    check=support.text_binding(row['shared']['path'],objects)
    assert check==row['binding']['text'] and row['binding']['complete_loaded_text_unchanged'] is True
    final=elfs.elf(shared);text=final['sections']['.text'];intervals=[];edges=0;names=[]
    for index,path in enumerate(objects):
        original=elfs.elf(path.read_bytes())
        exports=sorted((n,s) for n,s in original['symbols'].items() if s['info']==18 and s['section']==1)
        assert len(exports)==(3 if index==0 else 1)
        addresses={final['symbols'][n]['value']-s['value'] for n,s in exports};assert len(addresses)==1
        begin=addresses.pop();code=bytearray(original['sections']['.text']['data'])
        reloc=original['sections']['.rela.text']['data'];assert len(reloc)%24==0
        for at in range(0,len(reloc),24):
            site,info,addend=struct.unpack_from('<QQq',reloc,at);target=original['records'][info>>32]['name']
            assert info&0xffffffff==4 and addend==-4 and code[site-1:site+4]==b'\xe8\0\0\0\0'
            struct.pack_into('<i',code,site,final['symbols'][target]['value']-4-(begin+site));edges+=1
        offset=begin-text['address'];end=offset+len(code)
        assert 0<=offset<=end<=text['size'] and text['data'][offset:end]==code
        assert all(end<=left or right<=offset for left,right in intervals)
        intervals.append((offset,end));names.extend(n for n,_ in exports)
    assert len(intervals)==5 and edges==5 and len(set(names))==7
    return dict(objects=5,rel32_edges=5,exports=7,complete_text_bytes=text['size'],sha256=sha(text['data']))
with patch.object(subprocess,'Popen',forbidden),patch.object(ctypes,'CDLL',forbidden):
    support.verify_build(built)
    for name,filename in [('owner','ext2_dir_fd_owner'),('coordinator','ext2_dir_emit_batch'),
        ('linear','ext2_dir_linear'),('snapshot','ext2_dir_snapshot'),('emitter','linux_dirent64_batch')]:
        compiled_bytes(built[name+'_compiled'],(ROOT/'src'/(filename+'.hepta')).read_bytes())
    links=[check_linked(built['linked'])]
    changes=runner.mutation_sources();assert [r['name'] for r in native['controls']]==list(changes)
    for control in native['controls']:
        change=changes[control['name']]
        assert read_identity(control['derived_author'])==change['author_source']
        assert control['changed_from']==change['changed_from'] and control['changed_to']==change['changed_to']
        compiled_bytes(control['compiled'],change['source']);links.append(check_linked(control['linked']))
    for gate in saved['gate_replays']:check_gate(gate)
    assert len(saved['gate_replays'])==4

native_journal=lzma.decompress(read_identity(native['case_journal']))
assert native_journal==lzma.decompress(read_identity(saved['case_journal']))
assert lzma.decompress(read_identity(prior_native['case_journal']))==lzma.decompress(read_identity(prior_saved['case_journal']))
rows=[json.loads(line) for line in native_journal.splitlines()]
assert len(rows)==456
@functools.lru_cache(maxsize=12)
def decompressed(path):return lzma.decompress(Path(path).read_bytes())
def buffer(row):
    assert row['file']=='buffers/'+row['sha256']+'.xz'
    path=Path(native['output'])/row['file'];compressed=path.read_bytes()
    assert len(compressed)==row['compressed_bytes'] and sha(compressed)==row['compressed_sha256']
    assert (Path(saved['output'])/row['file']).read_bytes()==compressed
    raw=decompressed(str(path))
    assert identity(raw)=={k:row[k] for k in ('bytes','sha256')}
    return raw
def expected_input(row,wanted):
    for k in ('name','origin','exported'):assert row[k]==wanted[k],(k,row['name'])
    for k in ('image','context','output'):assert buffer(row[k])==wanted[k],(k,row['name'])
    assert row['expected_linear_return']==wanted['linear_return']
    if wanted['linear_payload'] is None:assert row['expected_linear_payload'] is None
    else:assert buffer(row['expected_linear_payload'])==wanted['linear_payload']
count=0
for i,wanted in enumerate(model.selected_cases()):
    expected_input(rows[i],wanted);count+=1
assert count==215 and [r['name'] for r in rows[:count]]==native['selected_cases']
for row,wanted in zip(rows[-3:],model.control_cases().values()):expected_input(row,wanted)
context_bytes=output_bytes=mapping_bytes=0
for index,row in enumerate(rows):
    image,before,out=(buffer(row[k]) for k in ('image','context','output'))
    after,out_after=(buffer(row[k]) for k in ('context_after','output_after'))
    payload=buffer(row['expected_linear_payload']) if row['expected_linear_payload'] is not None else None
    expected=model.oracle(row['exported'],image,before,out,linear_return=row['expected_linear_return'],linear_payload=payload)
    assert expected==(row['expected_return'],buffer(row['expected_context']),buffer(row['expected_output']))
    matched=expected==(row['actual_return'],after,out_after)
    assert matched==row['whole_buffer_oracle_matches']==row['expected_to_match']
    assert row['ordinal']==(index+1 if index<453 else index-452)
    assert (row['target']=='owner')==(index<453) and row['image_unchanged']
    if len(before)==model.CONTEXT:
        assert before[:128]==after[:128] and row['request_unchanged']
        assert before[18784:19200]==after[18784:19200] and row['unused_scratch_unchanged']
        assert before[model.STATE+768:model.STATE+8992]==after[model.STATE+768:model.STATE+8992]
        assert row['canonical_inodes_unchanged']
    assert len(row['guarded_memory'])==3
    for j,(initial,final,salt) in enumerate(((image,image,137),(before,after,151),(out,out_after,173))):
        guard=row['guarded_memory'][j];length=len(initial);size=((length+64+4095)//4096)*4096
        assert len(final)==length and guard['logical_bytes']==length and guard['mapped_bytes']==size
        prefix=bytes([salt])*(size-length)
        assert guard['initial_complete_mapping_sha256']==sha(prefix+initial)
        assert guard['observed_complete_mapping_sha256']==guard['expected_complete_mapping_sha256']==sha(prefix+final)
        assert guard['canaries_unchanged'] and guard['complete_mapping_matches'] and guard['exact_logical_end_has_prot_none_page']
        assert guard['readonly_mapping'] is (j==0)
        mapping_bytes+=size
    context_bytes+=len(before);output_bytes+=len(out)


# Regenerate the request plan against a read-only journal adapter. Every next
# request uses the retained actual prior context; no native function is loaded.
observed_plan=dict(owner_calls_completed=0)
next_row=0
class ReadOnlyBuffers:
    def get(self,row):return buffer(row)
def journal_step(functions,case,report,store,log,*,target='owner',expect_match=True):
    global next_row
    row=rows[next_row];next_row+=1
    assert target=='owner' and expect_match is True and row['target']=='owner'
    expected_input(row,case)
    report['owner_calls_completed']+=1
    assert row['ordinal']==report['owner_calls_completed']
    return row
with patch.object(runner,'record_call',journal_step),patch.object(subprocess,'Popen',forbidden),patch.object(ctypes,'CDLL',forbidden):
    runner.exercise({},observed_plan,ReadOnlyBuffers(),None)
assert next_row==observed_plan['owner_calls_completed']==453
for key in ('selected_cases','dup2_replaced_directory_binding_cleared','lifecycle_trace',
            'exhaustion_trace','maximum_walk','image_reference','fixtures'):
    assert observed_plan[key]==native[key]==saved[key]
assert native['lifecycle_trace']['calls']==32 and native['exhaustion_trace']['calls']==13
assert native['maximum_walk']['live_records']==1026 and sum(x['live_records'] for x in native['fixtures'])==249
assert native['maximum_walk']['owner_calls']==88 and sum(x['owner_calls'] for x in native['fixtures'])==105
for record,row in zip(native['control_observations'],rows[-3:]):
    assert record['discrepancy_detected'] and not row['whole_buffer_oracle_matches']
    assert record['expected_return']==row['expected_return'] and record['actual_return']==row['actual_return']
    assert record['expected_context_sha256']==row['expected_context']['sha256']
    assert record['actual_context_sha256']==row['context_after']['sha256']
    assert record['expected_output_sha256']==row['expected_output']['sha256']
    assert record['actual_output_sha256']==row['output_after']['sha256']
assert native['control_observations']==saved['control_observations']
# Independently inspect key actual canonical/typed transitions.
steps=native['lifecycle_trace']['steps']
assert [s['ordinal'] for s in steps]==list(range(216,248))
assert steps[2]['result']==(-22)&model.MASK and steps[2]['state']['ofds'][0][2]==12
assert steps[3]['state']['fds'][0][1]==steps[3]['state']['fds'][1][1]==1
assert steps[6]['state']['ofds'][0][2]==1036 and steps[8]['state']['ofds'][0][2]==0
assert steps[14]['state']['fds'][3][1]!=steps[14]['state']['fds'][0][1]
assert steps[16]['result']==0 and steps[16]['state']['ofds'][0][2]==2048
assert steps[23]['state']['typed'][0]==[0]*8
assert steps[24]['state']['typed'][0][0]==2 and steps[24]['state']['ofds'][0][2]==0
assert all(row==[0]*8 for row in steps[-1]['state']['typed'])
replaced=rows[214];assert replaced['name']=='dup2-replaces-directory-last-alias'
after=buffer(replaced['context_after'])
assert after[model.ROWS+64:model.ROWS+128]==bytes(64)
prior_rows=[json.loads(line) for line in lzma.decompress(read_identity(prior_native['case_journal'])).splitlines()]
assert len(prior_rows)==455
without_added=rows[:214]+rows[215:]
for old,new in zip(prior_rows,without_added):
    old_value=dict(old);new_value=dict(new)
    if new_value['target']=='owner' and new_value['ordinal']>215:new_value['ordinal']-=1
    assert old_value==new_value
for path,row in source_rows.items():read_identity(row)
for report in (native,saved,prior_native,prior_saved):
    assert report['artifacts']==artifact_inventory(report['output'])
assert identity(archive.read_bytes())==identity(archive_bytes)


result=dict(schema='heptakernel.ext2-dir-fd-owner-root-review.v1',status='PASS',
    archive=dict(path=str(archive),**identity(archive_bytes),members=4298,payload_files=4297,payload_bytes=58130147),
    complete_archive_hash_size_mode_inventory_and_original_path_bytes_checked=True,
    final_source_inputs_checked=81,prior_source_inputs_checked=81,
    original_compiler_records_checked=35,pre_campaign_diagnostic_original_receipt_checked=True,
    original_execution_counts=summary['complete_executed_total'],
    final_native_owner_calls_observed=453,final_saved_owner_calls_observed=453,
    unique_final_journal_rows_recomputed=456,final_selected_cases_regenerated=215,
    persistent_lifecycle_steps_reobserved=32,persistent_capacity_steps_reobserved=13,
    complete_walks_regenerated=7,complete_live_records_compared=1275,
    maximum_live_records=1026,real_directory_records=249,
    actual_prior_context_carried_into_next_request=True,
    original_and_saved_journal_bytes_equal=True,
    prior_passing_journal_matches_final_except_added_case=True,
    compiled_semantic_controls_reobserved=3,
    complete_context_bytes_recomputed=context_bytes,complete_output_bytes_recomputed=output_bytes,
    recorded_complete_mapping_bytes_rehashed=mapping_bytes,static_link_bindings=links,
    original_loaded_memory_binding_reexecuted_by_root=False,
    root_new_compiler_invocations=0,root_new_native_calls=0,root_new_guest_executions=0,
    default_runtime_integrated=False,full_linux_acceptance='HOLD',
    review_driver=identity(Path(__file__).read_bytes()))
target=OUTPUT/'root-review.json'
target.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(status='PASS',report=str(target),**identity(target.read_bytes()),
    archive_members=4298,journal_rows=456,full_records=1275),sort_keys=True))
