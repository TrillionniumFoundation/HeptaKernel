from pathlib import Path
import importlib.util,json
p=Path('/tmp/heptakernel-a10c-llist-ci-increment-v1/llist-report-readback.py')
s=importlib.util.spec_from_file_location('ci_reader',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
base=Path('/tmp/heptakernel-a10c-linux-llist-native-local-v1')
r=m.verify_component(base/'campaign-r1/correct/build/report.json',base/'campaign-r1/correct/native/report.json',base/'source')
report=dict(schema='heptakernel.llist-ci-saved-native-reader-check.v1',status='PASS',scope='saved original local reports and raw maps only; no CI execution',component=r,new_compiler_invocations=0,new_native_calls=0,new_guests=0)
(p.parent/'saved-native-readback-report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({'status':'PASS','observed_candidate_calls':r['observed_candidate_calls'],'observed_reference_calls':r['observed_reference_calls'],'new_native_calls':0}))
