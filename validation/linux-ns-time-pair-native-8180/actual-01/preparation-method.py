from pathlib import Path
import hashlib, json, os, stat
root = Path('/workspace/scratch/8180d1087e74/source-review-02')
out = root / 'ns-time-unit-01'
pins = [
 ('fixture.c', root/'ns-time-c11-fixture-01/linux_ns_time_pair_fixture.c', 17682, 'df40ff9813519b90d06667137395687d0f2c29428b5dd74b7870bc6a8baa9c46', 'f9c53de67352dc1f6d81c7c006ed740656727ac7'),
 ('candidate.o', root/'root-scalar-compile-01/ns-time-pair-1.o', 3968, '194e4f873c35d328e928fa520df54a0ab0b045cc6a040051ff626fd16d7022e2', 'e34be1f63e9d662bcd92c354c760db0689ce061f'),
 ('source.hepta.in', root/'root-scalar-compile-01/ns-time-pair.hepta.in', 3657, 'eb91b4f5d5ef343374dd9590594927fb813124eb9b70ca74f78c29310af16969', 'e43b9d61a39a7d3c27772270493eeedefb920d49'),
 ('expected-recipe.json', root/'ns-time-c11-fixture-01/expected-recipe.json', 8758, 'd24dc5040447ca6f0c924a31e4debd9532ed1aa49f00d4197d6658abccc78324', '8a0a57d38364d6da7357a6bcc52b8c88fe3e392b')
]
def identity(raw):
 return {'bytes':len(raw), 'sha256':hashlib.sha256(raw).hexdigest(), 'git_blob':hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()}
originals={}
for name, path, size, sha, git in pins:
 assert stat.S_ISREG(path.lstat().st_mode) and path.stat().st_size==size
 raw=path.read_bytes()
 assert identity(raw)=={'bytes':size,'sha256':sha,'git_blob':git}
 originals[name]=raw
compiler=Path('/usr/bin/x86_64-linux-gnu-gcc-14')
compiler_raw=compiler.read_bytes()
assert identity(compiler_raw)=={'bytes':1162264,'sha256':'a23ecab8ff08f09ad8c80602c2c5df7f49e09c25905cb8975902e101bf72635f','git_blob':'64bfade7b0b4c125a28c6a56b8c5acd951304923'}
out.mkdir(mode=0o700)
for name, raw in originals.items():
 with (out/name).open('xb') as f: f.write(raw)
 os.chmod(out/name,0o600)
 assert (out/name).read_bytes()==raw
argv=[str(compiler),'-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic-errors','-fno-lto','-fno-pie','-no-pie','-Wl,--build-id=none','-Wl,-z,noexecstack',str(out/'fixture.c'),str(out/'candidate.o'),'-o',str(out/'ns-time-unit')]
record={'schema':'heptakernel.ns-time-ordinary-unit-preparation.v1','status':'INPUTS_STAGED_NO_COMPILER_OR_UNIT_LAUNCH','source_commit':'2986e5842356aeec4dde4548e385fafed55e46ea','inputs':[{'path':name,**identity(raw)} for name,raw in originals.items()],'compiler':{'path':str(compiler),**identity(compiler_raw)},'compiler_argv':argv,'compiler_environment':{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(out)},'compile_timeout_seconds':30,'unit_argv':[str(out/'ns-time-unit')],'unit_timeout_seconds':20,'expected_stdout':json.loads(originals['expected-recipe.json'])['future_recipe']['expected_if_future_test_succeeds']['stdout_utf8'],'HIA_compiler_calls':0,'C_build_calls':0,'unit_processes':0,'old_native_path_resumed':False}
raw=(json.dumps(record,indent=2)+'\n').encode()
with (out/'preparation.json').open('xb') as f:f.write(raw)
assert (out/'preparation.json').read_bytes()==raw
print(json.dumps({'output':str(out),'preparation':identity(raw),'inputs':len(pins),'C_build_calls':0,'unit_processes':0}))
