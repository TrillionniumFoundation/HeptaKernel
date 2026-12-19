from pathlib import Path
import base64,hashlib,json,os,stat
root=Path('/workspace/scratch/8180d1087e74/source-review-02')
out=root/'ready-bit-scan-unit-01'
pins=json.loads("[{\"to\":\"fixture.c\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/x86_ready_choose_bit_scan_fixture.c\",\"bytes\":9217,\"sha256\":\"506def97c78727f597750cd7cc60013536a7d09ba1d513ab5152d45c715384ab\",\"git_blob\":\"abb995870b5e89eac8d2bd6033cd601e2129c0b8\"},{\"to\":\"candidate.o\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/root-scalar-compile-01/ready-bit-scan-1.o\",\"bytes\":3096,\"git_blob\":\"00bfb86a8087279d831e8b56691a7f3e401625ca\",\"sha256\":\"ad9548589a7112e95ece090d1db74bf4aa3b55d9ab369e9a36ea6c9bad7d9f31\"},{\"to\":\"source.hepta.in\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/root-scalar-compile-01/ready-bit-scan.hepta.in\",\"bytes\":2291,\"git_blob\":\"e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c\",\"sha256\":\"ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa\"},{\"to\":\"provider-source.hepta.in\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/provider-source.hepta.in\",\"bytes\":2118,\"sha256\":\"f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e\",\"git_blob\":\"e14280f013433cae97b001e80c2accbfbb2a4f32\"},{\"to\":\"provider-original.o.b64\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/provider-original.o.b64\",\"bytes\":4569,\"sha256\":\"c2cf7095ead0fa61ada8679854cc1fc2222050f224460f3ec4bac386d1a8a4a7\",\"git_blob\":\"37e4758df5f85130aa6261b39fd243eddc9b86e5\"},{\"to\":\"provider-compile-report.json\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/provider-compile-report.json\",\"bytes\":2299,\"sha256\":\"770780f9f94b430bd726bbaef6222834600567e8c09224ac966261659312cf87\",\"git_blob\":\"37607b80afbd329b285c3cc08bac469acdca075d\"},{\"to\":\"provider-canonical-report.json\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/provider-canonical-report.json\",\"bytes\":2849,\"sha256\":\"141c82a5e306bf70286433cdccbb7a89c81895a9fe4227a24563b131ea2dfe27\",\"git_blob\":\"1505b2fa15c4ac8a04a59702fbc8e5481b2e22c4\"},{\"to\":\"expected-recipe.json\",\"from\":\"/workspace/scratch/8180d1087e74/source-review-02/ready-bit-scan-fixture/expected-recipe.json\",\"bytes\":3859,\"sha256\":\"f72ca3ed64c145a938438d52ddf349c5a5cd3e50daf47fb21f938b4b02190bc8\",\"git_blob\":\"282f5cf9de8fe28c0cc4ad20b3a9ef988b9236ef\"}]")
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
raws={}
for pin in pins:
 path=Path(pin['from'])
 assert stat.S_ISREG(path.lstat().st_mode)
 raw=path.read_bytes()
 assert ident(raw)=={k:pin[k] for k in ('bytes','sha256','git_blob')},pin['to']
 raws[pin['to']]=raw
encoded=raws['provider-original.o.b64']
provider=base64.b64decode(encoded.strip(),validate=True)
assert base64.b64encode(provider)+b'\n'==encoded
assert ident(provider)=={'bytes':3424,'sha256':'f62d42087cadc622dbd84e9613d7cd6e66ca55fb70539878c60b8f0eed8f67d1','git_blob':'79ee83ea6227d2fe89ca2ab1c26d5e24bd27a055'}
raws['provider.o']=provider
compiler=json.loads((root/'ns-time-unit-01/preparation.json').read_bytes())['compiler']
assert ident(Path(compiler['path']).read_bytes())=={k:compiler[k] for k in ('bytes','sha256','git_blob')}
recipe=json.loads(raws['expected-recipe.json'])
out.mkdir(mode=0o700)
for name,raw in raws.items():
 with (out/name).open('xb') as f:f.write(raw)
 os.chmod(out/name,0o600)
 assert (out/name).read_bytes()==raw
argv=[compiler['path']]+recipe['future_execution']['build_flags']+[str(out/'fixture.c'),str(out/'candidate.o'),str(out/'provider.o'),'-o',str(out/'ready-bit-scan-unit')]
record={'schema':'heptakernel.ready-bit-scan-ordinary-unit-preparation.v1','status':'INPUTS_STAGED_NO_C_OR_UNIT_LAUNCH','source_commit':'b15e136c48072ada713e0e29d861db68cd7fbc2d','inputs':[{'path':n,**ident(b)} for n,b in raws.items()],'compiler':compiler,'compiler_argv':argv,'compiler_environment':{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(out)},'compile_timeout_seconds':30,'unit_argv':[str(out/'ready-bit-scan-unit')],'unit_timeout_seconds':30,'expected_calls':345052,'expected_complete_cycles':7100,'expected_group_counts':recipe['expected_group_counts'],'provider_original_recovered_from_full_base64':True,'provider_compiler_campaign_replayed':False,'HIA_compiler_calls':0,'C_build_calls':0,'unit_processes':0,'old_native_path_resumed':False}
data=(json.dumps(record,indent=2)+'\n').encode()
with (out/'preparation.json').open('xb') as f:f.write(data)
assert (out/'preparation.json').read_bytes()==data
print(json.dumps({'inputs':len(raws),'provider_object':ident(provider),'preparation':ident(data),'C_build_calls':0,'unit_processes':0}))
