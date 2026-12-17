from pathlib import Path
from types import SimpleNamespace
import hashlib,json,os,sys,time,traceback
root=Path('/data/heptakernel-284970-build/tls99-clean-published-source03/source')
out=Path('/data/heptakernel-284970-build/tls99-clean-component-replay02')
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
def identity(path):
 p=Path(path).resolve();b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
report=dict(schema='heptakernel.tls99-clean-published-component-replay.v1',status='RUNNING',
 published_source_commit='abc4e79ae6f3dd9fa29622199ab43e59a6689495',source_root=str(root),
 exact_complete_git_checkout=False,source_scope='all-published-nonvalidation-files',
 guest_executions=0,privileged_host_executions=0,full_runtime_qualified=False,full_linux_acceptance='HOLD',phases=[])
def save():(out/'summary.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
def phase(name):report['phases'].append(dict(name=name,started_monotonic_ns=time.monotonic_ns()));save();print('START '+name,flush=True)
try:
 prep=root.parent/'prepare-completion04.json';prepared=json.loads(prep.read_bytes())
 assert prepared['status']=='PASS' and prepared['source_files']==2939 and prepared['all_published_nonvalidation_files_match']
 assert prepared['published_source_commit']==report['published_source_commit']
 report['source_preparation']=identity(prep)
 for name,row in prepared['source_inventory'].items():
  p=root/name;assert identity(p)['sha256']==row['sha256'],name
 assert identity('/usr/bin/python3.12')['sha256']=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
 report['python']=identity('/usr/bin/python3.12');report['python_version']=sys.version
 config=Path('/home/qian-qi/heptakernel-284970-build/runtime103-default-compiler-inputs.json')
 assert identity(config)['sha256']=='4abdfd009e75a2b328e4c31fc2e2a8fb954146a5ceb20d885e396ddd0c45afa7'
 cfg=json.loads(config.read_bytes());argv=cfg['compiler_arguments'];assert cfg['input_count']==15 and len(argv)==30
 cli=dict(zip(argv[::2],argv[1::2]));assert len(cli)==15
 args=SimpleNamespace(**{key[2:].replace('-','_'):Path(value) for key,value in cli.items()})
 report['compiler_configuration']=identity(config)
 import disk_init_tls_owner_build_support as owner
 import disk_init_usercopy_plan_build_support as plan
 import disk_init_usercopy_transfer_build_support as transfer
 import disk_init_tls_get_copyout_build_support as native
 import test_disk_init_tls_get_copyout as host
 for module in (owner,plan,transfer,native,host):
  assert Path(module.__file__).resolve().is_relative_to(root)
 providers=out/'providers';providers.mkdir()
 phase('fresh-tls-owner')
 a=owner.build(providers/'tls-owner',core_compiler=args.core_compiler,disjoint_compiler_dir=args.disjoint_compiler_dir);owner.verify(a)
 report['tls_owner']=identity(providers/'tls-owner/report.json')
 phase('fresh-usercopy-plan')
 b=plan.build(providers/'usercopy-plan',args);plan.verify(b)
 report['usercopy_plan']=identity(providers/'usercopy-plan/report.json')
 phase('fresh-privileged-transfer-object')
 c=transfer.build(providers/'transfer',args);transfer.verify(c)
 report['transfer']=identity(providers/'transfer/report.json')
 phase('fresh-component-native')
 built=native.build(out/'component',user_views_compiler_dir=args.user_views_compiler_dir,
  provider_reports=dict(tls_owner=providers/'tls-owner/report.json',usercopy_plan=providers/'usercopy-plan/report.json',transfer=providers/'transfer/report.json'))
 native.verify(built);report['component']=identity(out/'component/report.json')
 phase('complete-original-host-campaign')
 tested=host.run(out/'component/report.json',out/'host')
 assert tested['status']=='PASS' and tested['native_entry_calls']==1963
 assert tested['protected_shape_cases']==36 and tested['rejected_native_variants']==12
 report['host']=identity(out/'host/report.json');report['counts']=tested['counts'];report['return_counts']=tested['return_counts']
 report.update(native_entry_calls=tested['native_entry_calls'],protected_shape_cases=tested['protected_shape_cases'],
  rejected_native_variants=tested['rejected_native_variants'],explicit_privileged_transfer_double=True)
 phase('complete-input-readback')
 owner.verify(a);plan.verify(b);transfer.verify(c);native.verify(built)
 for name,row in prepared['source_inventory'].items():assert identity(root/name)['sha256']==row['sha256'],name
 assert identity(prep)==report['source_preparation'] and identity(config)==report['compiler_configuration']
 report.update(status='PASS',all2939_published_source_files_reread=True,original_receipts_modified=False,
  completed_monotonic_ns=time.monotonic_ns())
except BaseException as error:report.update(status='FAIL',error=repr(error));traceback.print_exc();raise
finally:
 save();print(json.dumps({k:v for k,v in report.items() if k not in ('phases','return_counts')}),flush=True)
