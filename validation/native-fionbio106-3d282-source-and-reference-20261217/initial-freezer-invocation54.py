import hashlib,json,subprocess,sys
from pathlib import Path
PARAMS=json.loads((Path(__file__).resolve().parent/'pipeline-parameters.json').read_bytes())
D=Path(PARAMS['root']);ROOT=D/'source';EV=D/'evidence'
assert hashlib.sha256(Path('/usr/bin/python3.12').read_bytes()).hexdigest()=='6aadb2fdb67d93edade833a074619e6be6b060d25ef47b0cebb6f0aa952bd410'
tool=ROOT/'tools/freeze_disk_init_fionbio_source.py'
raw=tool.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='e284108774d6870c5ee4a96ed698fdb22cc5119c'
argv=[sys.executable,'-I','-S','-B',str(tool),'--repository',str(ROOT),
 '--source-commit',PARAMS['candidate_commit'],'--source-tree',PARAMS['candidate_tree'],
 '--git-manifest',str(EV/'candidate-git-source-manifest.json'),'--output',str(EV/'source-freeze-before.json')]
with (EV/'source-freezer-command.json').open('x') as f:json.dump(argv,f,indent=2);f.write('\n')
subprocess.run(argv,stdin=subprocess.DEVNULL,check=True)
saved=json.loads((EV/'source-freeze-before.json').read_bytes())
assert saved['source_commit']==PARAMS['candidate_commit'] and saved['source_tree']==PARAMS['candidate_tree']
assert saved['staged_file_count']==len(saved['all_files'])==PARAMS['expected_staged_files']==3037
assert saved['source_count']==len(saved['source_inputs'])==616 and saved['native_source_count']==549
assert not saved['full_git_checkout'] and not saved['git_metadata_verified'] and not saved['problems']
print(json.dumps(dict(status='EXACT_SOURCE_FREEZE_PASS',source_commit=saved['source_commit'],
 staged_files=saved['staged_file_count'],runtime_sources=616,native_sources=549,
 actual_producer_git_blob_sha1='e284108774d6870c5ee4a96ed698fdb22cc5119c'),sort_keys=True),flush=True)
