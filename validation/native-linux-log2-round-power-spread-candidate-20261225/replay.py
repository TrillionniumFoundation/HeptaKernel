"""Replay exact original qualification in two cold processes against independent candidate."""
import pathlib,sys,json,subprocess,hashlib
P=pathlib.Path(__file__).resolve().parent;R=pathlib.Path(sys.argv[1]).resolve();H=R/'hk_math_values_20261224';repo=H/'repo'
src=P/'candidate.hepta';h=repo/'tests/linux_reference/log2_values_locked/include/linux/log2.h'
provider=H/'ordinary_math_v23_remote_sources/external/pr434/src/linux_bit_scan_v1.hepta'
C=R/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
orig=repo/'validation/native-linux-log2-values-20261224'
assert hashlib.sha256(src.read_bytes()).hexdigest()=='59ca285c1de3e1243bc4141b611a81a0cd80eeedfcb66e8a52e7493d5596059d'
old=json.loads((orig/'receipt.json').read_text())
r=json.loads(subprocess.check_output([sys.executable,str(orig/'run.py'),str(h),str(provider),str(src),str(C)]))
assert r['object_sha256']=='19566e18c3ff9f74c3e9cf1c96961d25cf987b53467ae09bbc9bdbb491efd695'
assert {k:v for k,v in r.items() if k not in ('source_blob','source_sha256','object_sha256')}=={k:v for k,v in old.items() if k not in ('source_blob','source_sha256','object_sha256')}
pathlib.Path(sys.argv[2]).write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
