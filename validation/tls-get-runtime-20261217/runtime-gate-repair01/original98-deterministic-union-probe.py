import json,hashlib
from pathlib import Path
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work98-runtime')
DATA=Path('/data/heptakernel-284970-build')
path=DATA/'verify98-build04/runtime/revisions/20261217T083227Z-ee0c1dfe2c07/build/report.json'
native=json.loads(path.read_bytes())['native'];old=json.loads(Path(native['preserved_boot_observe_runtime_report']['path']).read_bytes())
def identity(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
own=[ROOT/'tests/disk_init_tls_frame_runtime_build_support.py',ROOT/'tests/disk_init_tls_runtime_binding_support.py',ROOT/'docs/native-disk-init-tls-frame-runtime.md']
part={str(ROOT/n):v for n,v in native['tls_frame']['source_inputs'].items()}
expected={**old['source_inputs'],**part,**{str(p):identity(p) for p in own}}
actual=native['source_inputs']
result=dict(schema='heptakernel.tls98-deterministic-source-closure-diagnosis.v1',status='OBSERVED',actual_count=len(actual),predecessor_count=len(old['source_inputs']),component_count=len(part),own_count=len(own),expected_count=len(expected),equality=actual==expected,
 missing_from_candidate={k:actual[k] for k in sorted(set(actual)-set(expected))},
 extra_in_candidate={k:expected[k] for k in sorted(set(expected)-set(actual))},
 changed_rows={k:dict(actual=actual[k],expected=expected[k]) for k in sorted(set(expected)&set(actual)) if expected[k]!=actual[k]},
 runtime_report=identity(path),source_files=[identity(p) for p in own],
 disclaimer='Read-only closure comparison; no source changes, no verifier assertions disabled, no test re-execution.')
out=DATA/'tls98-deterministic-source-closure-diagnosis-01';assert not out.exists();out.mkdir();(out/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True));print(json.dumps(dict(report=identity(out/'report.json'))))
