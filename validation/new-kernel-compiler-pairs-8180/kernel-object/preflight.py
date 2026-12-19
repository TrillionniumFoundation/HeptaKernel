from pathlib import Path
import hashlib,json,stat
root=Path("/tmp/heptakernel-8180-kernel-compile-01")
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
report=json.loads((root/'compiler-build-01/report.json').read_text())
original=json.loads((root/'compiler-build-original-execution.json').read_text())
assert original['terminal']['exit_code']==0
assert report['status']=='PASS_COMPILATION_PAIR_AND_ELF_DATA_REVIEW' and report['actual_compiler_calls']==2 and report['first_failure'] is None
one=(root/'compiler-build-01/output-1').read_bytes()
two=(root/'compiler-build-01/output-2').read_bytes()
assert one==two and ident(one)==report['output']
assert report['output']['sha256']=='970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4'
for n in (1,2):
 assert (root/('compiler-build-01/stderr-'+str(n))).read_bytes()==b''
 assert report['commands'][n-1]['returncode']==0
assert (root/'compiler-build-01.stderr').read_bytes()==b''
spec_raw=(root/'kernel-object-spec.json').read_bytes()
assert ident(spec_raw)=={'bytes':663,'sha256':'9d8d841391fbfec045efd19f705ce12550f87131e7c809df02f5b5845496585c','git_blob':'dd527e8dfebd4a31047016076e5cbf0b9f3a2cde'}
spec=json.loads(spec_raw)
assert spec['kind']=='kernel_object' and spec['expected_exports']==['f0','f1']
for k in ('compiler','source'):
 row=spec[k]; data=Path(row['path']).read_bytes()
 assert ident(data)=={n:row[n] for n in ('bytes','sha256','git_blob')}
src=Path(spec['source']['path']).read_bytes()
assert src.startswith(b'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\n') and src.splitlines()[1]==b'exports(f0,f1)'
own=(root/'observe-new-compiler-pair.py').read_bytes()
assert ident(own)=={'bytes':16788,'sha256':'90d4c184f56373aab19145e6c71bf640bd9f06a9ada34e3eab002aef5cbc3550','git_blob':'627578352368a4fd7f0323ce3b5db314c467f3b7'}
for name in ('kernel-object-01','kernel-object-01.stdout','kernel-object-01.stderr'):
 assert not (root/name).exists() and not (root/name).is_symlink()
print(json.dumps({'status':'ACTUAL_COMPILER_PAIR_AND_NEW_KERNEL_SPEC_PASS','compiler_output':ident(one),'complete_outputs_equal':True,'historical_compiler_complete_sha256_equal':True,'spec':ident(spec_raw),'source':ident(src),'observer':ident(own),'new_compiler_calls':0,'kernel_object_executions':0},sort_keys=True))
