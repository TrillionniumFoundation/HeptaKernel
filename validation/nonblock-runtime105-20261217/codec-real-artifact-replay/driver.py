#!/usr/bin/env python3
# Independent read-only replay against preserved failed native105 artifacts.
import copy, hashlib, importlib.util, json, os, sys, time, traceback
from pathlib import Path
OUT=Path('/data/heptakernel-284970-build/nonblock-inventory-codec-replay11')
D=Path('/data/heptakernel-284970-build/native105-8d254b2dcefd')
ROOT=D/'source'
BUILD=D/'output/runtime/revisions/20261217T201955Z-b0c977761141/build'
SOURCE_COMMIT='8d254b2dcefd0f8f797521038b64df7155ca9b6f'
CODEC_SHA='0a24aaa3a0d7eb075cd0727db69af2f9efaf9498fdb9652559094b2f38021feb'
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
def identity(path):
    path=Path(path);data=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest(),
        mode=path.stat().st_mode&0o7777)
def save(name,data):
    path=OUT/name
    with path.open('x',encoding='utf-8') as handle:json.dump(data,handle,indent=2,sort_keys=True);handle.write('\n')
    return identity(path)
def mark(phase,**fields):print(json.dumps(dict(phase=phase,**fields),sort_keys=True),flush=True)
def differences(left,right,path=''):
    rows=[]
    if type(left) is not type(right):
        return [dict(path=path,left_type=type(left).__name__,right_type=type(right).__name__,
            left_value=left,right_value=right,left_repr=repr(left),right_repr=repr(right))]
    if isinstance(left,dict):
        if left.keys()!=right.keys():rows.append(dict(path=path,kind='keys',left_only=sorted(left.keys()-right.keys()),right_only=sorted(right.keys()-left.keys())))
        for key in sorted(left.keys()&right.keys()):
            rows.extend(differences(left[key],right[key],path+'/'+str(key).replace('~','~0').replace('/','~1')))
    elif isinstance(left,(list,tuple)):
        if len(left)!=len(right):rows.append(dict(path=path,kind='length',left=len(left),right=len(right)))
        for index,(a,b) in enumerate(zip(left,right)):rows.extend(differences(a,b,path+'/'+str(index)))
    elif left!=right:rows.append(dict(path=path,kind='value',left_value=left,right_value=right))
    return rows
def equal_paths(value,target,path=''):
    result=[]
    if isinstance(value,dict):
        if len(value)==len(target) and value==target:result.append(path)
        for key,child in value.items():
            if isinstance(child,(dict,list)):result.extend(equal_paths(child,target,path+'/'+str(key)))
    elif isinstance(value,list):
        for index,child in enumerate(value):
            if isinstance(child,(dict,list)):result.extend(equal_paths(child,target,path+'/'+str(index)))
    return result
summary=dict(schema='heptakernel.native105-original-inventory-codec-static-replay.v1',
    status='FAIL',source_commit=SOURCE_COMMIT,original_build_status='FAIL',
    original_ensure_status='ENSURE_FAILED',new_codec_git_blob='9d958c53db4d963c34168d8ca97eeef2ee55d9cf',
    native_compilations=0,native_executions=0,guest_executions=0,privileged_host_executions=0,
    full_runtime_verification_claimed=False,whole_runtime_qualification_claimed=False,
    source_is_complete_git_checkout=False,original_diagnosis10_status='UNKNOWN_NOT_REPLAYED')
before={};started=time.time()
try:
    import disk_init_nonblock_runtime_build_support as native
    import disk_init_tls_runtime_binding_support as tls_binding
    import disk_init_bootcall_runtime_binding_support as boot_binding
    assert Path(native.__file__).resolve()==ROOT/'tests/disk_init_nonblock_runtime_build_support.py'
    assert Path(tls_binding.__file__).resolve()==ROOT/'tests/disk_init_tls_runtime_binding_support.py'
    assert Path(boot_binding.__file__).resolve()==ROOT/'tests/disk_init_bootcall_runtime_binding_support.py'
    assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
    runtime=json.loads((BUILD/'report.json').read_bytes())
    original_native=json.loads((BUILD/'native/report.json').read_bytes())
    inventory_path=Path(runtime['executable']['nonblock_metadata_inventory']['path'])
    assert inventory_path==BUILD/'nonblock-metadata-inventory.json'
    assert runtime['status']=='FAIL' and original_native['status']=='COMPILED'
    paths={BUILD/'report.json',BUILD/'native/report.json',BUILD/'link-report.json',inventory_path,
        D/'evidence/build01/summary.json',D/'evidence/build01/stderr',D/'evidence/source-freeze-before.json',
        Path(native.__file__),Path(tls_binding.__file__),Path(boot_binding.__file__),
        Path('/usr/bin/python3.12')}
    paths.update(ROOT/name for name in runtime['source_inputs'])
    paths.update(Path(name) for name in runtime['native']['object_paths'])
    paths.update(Path(runtime['executable'][key]['path']) for key in ('linked','image','observer','linker'))
    before={str(path):identity(path) for path in sorted(paths)}
    for name,row in runtime['source_inputs'].items():
        observed=before[str(ROOT/name)]
        assert observed['sha256']==row['sha256'] and observed['bytes']==row['bytes']
    summary['original_inputs']=save('original-inputs-before.json',before)
    summary['original_runtime_report']=before[str(BUILD/'report.json')]
    summary['original_native_report']=before[str(BUILD/'native/report.json')]
    summary['original_inventory']=before[str(inventory_path)]
    summary['original_runtime_error']=runtime.get('error')
    summary['source_inputs_count']=len(runtime['source_inputs'])
    summary['original_native_source_inputs_count']=len(original_native['source_inputs'])
    summary['original_native_equals_runtime_native']=original_native==runtime['native']
    mark('original_inputs_bound',source_inputs=len(runtime['source_inputs']),objects=len(runtime['native']['object_paths']))
    receipt=runtime['executable']['nonblock_metadata_inventory']
    assert before[str(inventory_path)]['sha256']==receipt['sha256']
    assert before[str(inventory_path)]['bytes']==receipt['bytes']
    raw=inventory_path.read_bytes();saved=json.loads(raw)
    authored=native.metadata_inventory(runtime['native'])
    original_authored=native.metadata_inventory(original_native)
    assert authored==original_authored==native.metadata_inventory(runtime['native'])
    original_diff=differences(saved,authored)
    summary['original_differences']=save('original-differences.json',original_diff)
    summary['original_difference_count']=len(original_diff)
    summary['original_difference_paths']=[row['path'] for row in original_diff]
    summary['original_json_equals_in_memory']=saved==authored
    save('original-saved-inventory.json',saved)
    expected=[]
    signature_names=(
        (('native_disk_init_stop_report',),('native_disk_init_stop_start',)),
        (('native_disk_init_idt_activate','native_disk_init_tss_activate'),('native_disk_init_activation_start',)),
        (('native_disk_init_cr3_reload','native_disk_init_pic_mask_all'),('native_disk_init_paging_activate',)))
    for index,(imports,exports) in enumerate(signature_names):
        expected += ['/callers/'+str(index)+'/imports/'+name for name in imports]
        expected += ['/callers/'+str(index)+'/exports/'+name for name in exports]
    assert sorted(summary['original_difference_paths'])==sorted(expected) and len(original_diff)==8
    assert all(row['left_type']=='list' and row['right_type']=='tuple'
        and row['left_value']==list(row['right_value']) for row in original_diff)
    mark('original_typed_diff_confirmed',count=8,paths=summary['original_difference_paths'])
    codec_path=OUT/'source/nonblock_inventory_codec.py'
    codec_id=identity(codec_path);assert codec_id['sha256']==CODEC_SHA
    assert codec_id['git_blob_sha1']==summary['new_codec_git_blob']
    summary['additional_source']=codec_id
    spec=importlib.util.spec_from_file_location('independent_nonblock105_codec_replay11',codec_path)
    codec=importlib.util.module_from_spec(spec);spec.loader.exec_module(codec)
    saved_before=copy.deepcopy(saved);authored_before=copy.deepcopy(authored)
    decoded=codec.loads_inventory(raw)
    assert decoded==authored
    assert codec.to_json_inventory(authored)==saved
    assert codec.to_json_inventory(decoded)==saved
    assert saved==saved_before and authored==authored_before
    assert len(differences(decoded,authored))==0
    summary['decoded_equals_authored']=True
    summary['encoded_equals_original_saved_json']=True
    summary['original_values_unmutated']=True
    mark('exact_codec_roundtrip_passed',signatures=8)
    stored=runtime['executable']['executable_binding'];results=[];decoded_proofs=[];decoded_boot=[]
    for key in ('linked','image'):
        path=Path(runtime['executable'][key]['path'])
        assert identity(path)['sha256']==runtime['executable'][key]['sha256']
        final=native.image_elf(path.read_bytes())
        proof=tls_binding.bind_inventory(final,decoded)
        authored_proof=tls_binding.bind_inventory(final,authored)
        assert proof==authored_proof
        assert proof['native_object_count']==105
        assert proof['nonblock_object']==stored['nonblock_owner_native_text']
        assert proof['nonblock']==stored['nonblock_binding']
        assert proof['metadata_inventory']==stored['nonblock_complete_metadata_inventory']
        negative=dict(rejected=False)
        try:boot_binding.bind_inventory(final,saved)
        except AssertionError:
            negative=dict(rejected=True,error='AssertionError',traceback=traceback.format_exc())
        assert negative['rejected'], 'original raw JSON must retain the actual typed binder failure'
        save('original-raw-json-bootcall-rejection-'+str(final['bits'])+'.json',negative)
        boot=boot_binding.bind_inventory(final,decoded)
        boot_authored=boot_binding.bind_inventory(final,authored)
        assert boot==boot_authored
        assert boot['native_object_count']==105 and boot['caller_count']==3 and boot['provider_count']==5
        assert boot['complete_runtime_metadata_inventory']==stored['nonblock_complete_metadata_inventory']
        babi=stored['nonblock_complete_metadata_inventory']['sections']['.hia.babi']
        assert boot['metadata_bytes']==babi['bytes']==2656
        assert boot['metadata_sha256']==babi['sha256']
        assert boot['metadata_member_bytes']==[member['bytes'] for member in babi['members']]
        tls_path=save('tls-binding-'+str(final['bits'])+'.json',proof)
        boot_path=save('bootcall-binding-'+str(final['bits'])+'.json',boot)
        matches=equal_paths(stored,boot)
        row=dict(image=identity(path),bits=final['bits'],tls_proof=tls_path,bootcall_proof=boot_path,
            decoded_tls_exactly_equals_original_in_memory_tls=True,
            decoded_bootcall_exactly_equals_original_in_memory_bootcall=True,
            complete_metadata_exactly_equals_original_saved_binding=True,
            nonblock_text_and_contract_exactly_equal_original_saved_binding=True,
            original_raw_json_rejected_by_unmodified_bootcall_binder=True,
            original_saved_complete_bootcall_match_paths=matches)
        results.append(row);decoded_proofs.append(proof);decoded_boot.append(boot)
        mark('unmodified_dual_binder_pass',bits=final['bits'],objects=105,raw_rejected=True,complete_saved_bootcall_matches=matches)
    assert decoded_proofs[0]==decoded_proofs[1] and decoded_boot[0]==decoded_boot[1]
    summary['images']=results;summary['both_elf_proofs_equal']=True
    summary['status']='ORIGINAL_ARTIFACT_PLUS_EXPLICIT_CODEC_STATIC_REPLAY_PASS'
except BaseException as error:
    summary['error']=repr(error);summary['traceback']=traceback.format_exc();traceback.print_exc()
finally:
    after={path:identity(path) for path in before}
    summary['original_inputs_after']=save('original-inputs-after.json',after)
    summary['original_inputs_unchanged']=before==after
    if before!=after:summary['status']='FAIL_ORIGINAL_INPUT_CHANGED'
    summary['duration_seconds']=time.time()-started
    summary['python']=identity('/usr/bin/python3.12')
    summary_id=save('summary.json',summary)
    mark('completed',status=summary['status'],summary=summary_id,original_inputs_unchanged=summary['original_inputs_unchanged'])
sys.exit(0 if summary['status']=='ORIGINAL_ARTIFACT_PLUS_EXPLICIT_CODEC_STATIC_REPLAY_PASS' else 1)
