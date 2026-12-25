#!/usr/bin/env python3
"""Replay the exact pinned anonymous ELF32 data-only metadata evidence; no network or target execution."""
import argparse,hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def run(*args,**kw):return subprocess.run([str(x) for x in args],check=True,capture_output=True,**kw).stdout
def main():
 p=argparse.ArgumentParser()
 for n in ('root','manifest','compiler','prior-source','report'):p.add_argument('--'+n,required=True,type=Path)
 a=p.parse_args();r=a.root.resolve();c=a.compiler.resolve();assert sha(c)=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
 m=json.loads(a.manifest.read_text());assert m['count']==m['materialized_exact']==48
 for f in m['source_files']:
  path=(r/f['replay_relative_path']).resolve();assert path.is_relative_to(r)
  b=path.read_bytes();blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
  assert blob==f['git_blob']==f['materialized_git_blob'] and sha(path)==f['sha256'] and f['exact']
 env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1')
 def test(tag,out,extra=()):
  run(sys.executable,r/'tests'/('hia_neutral_elf32_'+tag+'_v1.py'),'--compiler',c,'--report',out,*extra,env=env)
 common=('--data-provider-source',r/'data/src/hia_neutral_rodata_elf32_object_v1.hepta','--shape-source',r/'shape/src/hia_neutral_elf32_section_shape_v1.hepta','--shape-oracle',r/'shape/tests/fixtures/hia_neutral_elf32_section_shape_v1/oracle.c','--shape-python',r/'shape/tests/hia_neutral_elf32_section_shape_native_v1.py')
 reports=[]
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for tag in ('symrel_validate','symrel_staged','symrel_four_stage','metadata_composition','info_link_profile_composition','staged_metadata_chain'):
   replay=d/(tag+'.json')
   if tag in ('symrel_validate','symrel_staged','symrel_four_stage'):extra=()
   elif tag=='metadata_composition':extra=common
   elif tag=='info_link_profile_composition':extra=common+('--info-link-source',r/'shape/src/hia_neutral_elf32_section_shape_info_link_v1.hepta','--info-link-python',r/'shape/tests/hia_neutral_elf32_section_shape_info_link_v1.py')
   else:extra=('--data-provider-source',r/'data/src/hia_neutral_rodata_elf32_object_v1.hepta','--shape-python',r/'shape/tests/hia_neutral_elf32_section_shape_native_v1.py','--info-link-python',r/'shape/tests/hia_neutral_elf32_section_shape_info_link_v1.py','--shape-phase-source',r/'shape/src/hia_neutral_elf32_info_link_staged_v1.hepta','--shape-phase-python',r/'shape/tests/hia_neutral_elf32_info_link_staged_native_v1.py')
   test(tag,replay,extra)
   original=r/'validation'/('hia-neutral-elf32-'+tag.replace('_','-')+'-v1-20261225')/'report.json';a0,b0=json.loads(original.read_text()),json.loads(replay.read_text());same=original.read_bytes()==replay.read_bytes();row={'report':tag,'prior_sha256':sha(original),'fresh_remote_sha256':sha(replay),'byte_equal':same}
   if tag=='symrel_validate':
    ao=a0['actual_C_profiles'].pop('UBSan');bo=b0['actual_C_profiles'].pop('UBSan');assert a0==b0
    oldsource=a.prior_source.resolve();newsource=r/'tests/fixtures/hia_neutral_elf32_symrel_validate_v1/reference.c';assert oldsource.read_bytes()==newsource.read_bytes()
    old=d/'old.so';new=d/'new.so'
    for source,out in ((oldsource,old),(newsource,new)):run('cc','-std=c11','-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined','-fPIC','-shared',source,'-o',out)
    assert sha(old)==ao and sha(new)==bo
    ot=d/'old.text';nt=d/'new.text';run('objcopy','--dump-section','.text='+str(ot),old);run('objcopy','--dump-section','.text='+str(nt),new);assert ot.read_bytes()==nt.read_bytes()
    assert str(oldsource).encode() in run('strings',old) and str(newsource).encode() in run('strings',new)
    row.update({'all_other_report_fields_equal':True,'only_field_difference':'actual_C_profiles.UBSan','published_ubsan_sha256':ao,'fresh_path_ubsan_sha256':bo,'rebuild_same_old_source_path_matches_published':True,'rebuild_fresh_source_path_matches_fresh_report':True,'ubsan_machine_text_sha256':sha(ot),'ubsan_machine_text_equal':True,'source_bytes_exact':True,'source_path_string_observed_in_each_elf':True})
   else:assert same
   reports.append(row)
 final={'schema':'hia-neutral-elf32-remote-cold-replay-v1','status':'PASS_FIVE_EXACT_REPORTS_ONE_EXPLICIT_SOURCE_PATH_HASH_DIFFERENCE','materialization_sha256':sha(a.manifest),'materialized_remote_files':48,'report_comparisons':reports,'scope':'Six cold experiment replays using only exact remotely fetched neutral source/test/receipt files with prequalified compiler. Five full reports byte-identical; one reports only sanitizer ELF absolute-source-path hash difference, isolated by recompiling checksum-identical source under both original and fresh paths and comparing equal machine .text. All original semantic/stack/guard/HOLD findings remain. No kernel or production adoption, no input object linking or execution.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(final,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':final['status'],'materialized_remote_files':48,'exact_reports':sum(x['byte_equal'] for x in reports)}))
if __name__=='__main__':main()
