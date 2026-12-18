"""Read and retain every available old98 stack artifact byte; execute no subject."""
import hashlib,io,json,pathlib,stat,zipfile
ROOT=pathlib.Path('/tmp/heptakernel-8180-original98-stack-recovery')
ZIP=ROOT/'original-artifact.zip'
PREFIX='__w/_temp/heptakernel-combined-outline-original98-stack-restoration/'
def ident(raw):
    return {'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
raw=ZIP.read_bytes()
assert len(raw)==14142108 and hashlib.sha256(raw).hexdigest()=='73011d4f0e8673dfe7a79de18906e282aa2d2608846a1794349b623e43b58a3b'
outer_id=ident(raw)
rows={};texts={}
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    for info in z.infolist():
        name=info.filename
        p=pathlib.PurePosixPath(name)
        assert name.startswith(PREFIX) and not p.is_absolute() and '..' not in p.parts
        assert p.as_posix()==name and name not in rows and not info.is_dir()
        assert stat.S_ISREG(info.external_attr>>16) and not stat.S_ISLNK(info.external_attr>>16)
        assert 0<=info.file_size<=67108864
        b=z.read(info)
        assert len(b)==info.file_size
        mode=stat.S_IMODE(info.external_attr>>16)
        assert mode==0o600
        rows[name]={**ident(b),'mode':mode,'zip_CRC32':info.CRC}
        if name.endswith('original.zip'):
            nested=b
        else:
            relative=name[len(PREFIX):]
            dest=ROOT/'original-restoration'/relative
            dest.parent.mkdir(parents=True,exist_ok=True)
            with dest.open('xb') as out: assert out.write(b)==len(b)
            dest.chmod(mode)
            assert dest.read_bytes()==b
            texts[relative]=rows[name]
assert len(rows)==14 and sum(x['bytes'] for x in rows.values())==14670283
r=json.loads((ROOT/'original-restoration/run/report.json').read_bytes())
assert r['status']=='COMPLETE_ORIGINAL126_INPUT_RESTORATION_NO_ANALYZER'
assert r['source_commit']=='5fec0c8ca80b549b48cd1da62ad5d9e364209c41'
assert r['actual_new_Analyzer_result'] is None and r['new_Analyzer_calls']==0
assert ident(nested)=={k:r['original_ZIP'][k] for k in ('bytes','sha256','git_blob')}
inner={}
with zipfile.ZipFile(io.BytesIO(nested)) as z:
    for info in z.infolist():
        assert info.filename not in inner and not info.is_dir()
        assert 0<=info.file_size<=67108864
        b=z.read(info);assert len(b)==info.file_size
        inner[info.filename]={**ident(b),'mode':stat.S_IMODE(info.external_attr>>16),'zip_CRC32':info.CRC}
assert len(inner)==58
report={'schema':'heptakernel.original98-stack-available-artifact-custody.v1',
 'status':'COMPLETE_AVAILABLE_ZIP_READ_BUT_ACTUAL_STACK_OUTPUT_MISSING',
 'run_id':50147726389,'job_id':154636784296,'artifact_id':17164699455,
 'source_head':'5fec0c8ca80b549b48cd1da62ad5d9e364209c41',
 'official_API_conclusion':'success','outer_ZIP':outer_id,
 'all14_available_regular_members_read_CRC_identity_and_mode_checked':True,
 'outer_payload_bytes':14670283,'outer_members':rows,
 'preserved_raw_restoration_files':texts,'original_inspector_ZIP':ident(nested),
 'all58_nested_original_inspector_members_read_CRC_identity_checked':True,
 'nested_original_inspector_members':inner,
 'original_restoration_report':ident((ROOT/'original-restoration/run/report.json').read_bytes()),
 'original_restoration_status':r['status'],
 'original_restoration_claimed_input_files':r['original_126_file_count'],
 'original_restoration_claimed_input_bytes':r['original_126_payload_bytes'],
 'restoration_report_is_not_Analyzer_evidence':True,
 'missing_from_complete_available_outer_ZIP':[
  'the126 separately restored raw input paths','the new collector output tree',
  'the new Analyzer child report and result/stdout/stderr',
  'the new collector parent report and original evidence.tar.gz',
  'the seven original external setup paths'],
 'actual_original_CI_Analyzer_execution_evidence':'UNRESOLVED: the original step is API-success but its original output bytes are absent from this artifact; no zero-call or PASS conclusion is inferred.',
 'official_job_logs_tool_error':'Transport closed on two original read attempts; no log bytes substituted.',
 'actual_old_CI_stack_qualification':False,
 'separate_complete_local_five_root_results_unchanged':True,
 'new99_or_thirteen_root_qualification_inferred':False,
 'new_Analyzer_or_Inspector_or_compiler_or_linker_or_native_calls':0,
 'artifact_payload_code_executed':False,
 'full_linux_acceptance':'HOLD'}
out=ROOT/'available-artifact-custody.json'
with out.open('xb') as f: f.write((json.dumps(report,indent=2,sort_keys=True)+'\n').encode())
print(json.dumps({'status':report['status'],'review':ident(out.read_bytes()),'preserved_files':len(texts),'original_inner_members':len(inner)}))
