"""Original signed numeric test adapter; read only the two approved wide C headers, not excluded wide division lineage source."""
import pathlib,sys,hashlib,re,json
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]);repo=R/'hk_math_values_20261224/repo';remote=pathlib.Path(sys.argv[2])
sha=lambda b:hashlib.sha256(b).hexdigest()
assert sha((remote/'math64.h').read_bytes())=='818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4'
assert sha((remote/'vdso.h').read_bytes())=='3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75'
raw=(remote/'original-run.py').read_text()
a=raw.index('def source_c():');b=raw.index('\ndef refs(',a);code=raw[a:b]
def verify_lock():return {'include/linux/math64.h':(remote/'math64.h').read_text(),'include/vdso/math64.h':(remote/'vdso.h').read_text()}
g={'verify_lock':verify_lock,'re':re};exec(compile(code,'exact-approved-wide-source-c','exec'),g);source_c=g['source_c']
