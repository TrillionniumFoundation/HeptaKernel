#!/usr/bin/env python3
"""Replay both fixed anonymous metadata checkers separately; same ABI is mutually exclusive."""
import argparse,hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args()
 old=R/'validation/hia-neutral-elf32-section-shape-v1-20261224/report.json';runner=R/'tests/hia_neutral_elf32_section_shape_native_v1.py'
 assert sha(old.read_bytes())=='24ad4ab3fb6a5a2a22682cbe1a0955792e142146d00ad242749f56334341960c'
 assert sha(runner.read_bytes())=='964fe9cb3d48dcde50adf5e04438a93bac8ca8677a935537a873b40b5d9d4b43'
 alt=R/'src/hia_neutral_elf32_section_shape_stack_alt_v1.hepta'
 subprocess.run([sys.executable,str(R/'tools/author_hia_neutral_elf32_section_shape_stack_alt_v1.py'),'--check'],check=True,stdout=subprocess.PIPE)
 with tempfile.TemporaryDirectory(dir=a.report.parent) as td:
  d=Path(td);out=[]
  for key,source in [('old',R/'src/hia_neutral_elf32_section_shape_v1.hepta'),('alt-a',alt),('alt-b',alt)]:
   p=d/(key+'.json');subprocess.run([sys.executable,str(runner),'--compiler',str(a.compiler),'--source',str(source),'--report',str(p)],check=True,stdout=subprocess.PIPE);out.append(p.read_bytes())
  assert out[0]==old.read_bytes() and out[1]==out[2]
  b,c=map(json.loads,out[:2])
  for k in ('rows','native_calls','actual_C_calls','actual_C_profiles','classes_reject_accept','input_transcript_sha256','input_retained_all','actual_guard','fixture_sha256','guard_fixture_sha256','mutant_rejected_valid_and_accepted_bad_magic'):assert b[k]==c[k],k
  assert c['actual_guard']['status']=='PASS' and b['static_stack']['engineering_hold']==1
  e='native_hia_neutral_elf32_section_shape_v1'
  report={'scope':'One structurally distinct same-ABI bounded anonymous ELF32 metadata shape alternative, nonnested passes, exact original fixture and checked semantics. No input execution, loading, code payload interpretation, or arbitrary admission.','prior_commit':'6ead313f3ec75da6764b5fae006b93c9b0c8f704','prior_report_sha256':sha(out[0]),'actual_prior_report_identical':True,'alternate_two_cold_identical':True,'old_static':b['static_stack']['entries'][e],'new_static':c['static_stack']['entries'][e],'alternate':c,'unique_export_increment':0,'original_HOLD_retained':True,'whole_linux_acceptance':'HOLD'}
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'old_stack':report['old_static'],'new_stack':report['new_static'],'new_report_sha256':sha(a.report.read_bytes())}))
if __name__=='__main__':main()
