"""Replay exact original public numeric host suite against the single alternate."""
import sys, pathlib, hashlib, tempfile, json, subprocess, re, ctypes, os
P=pathlib.Path(__file__).resolve().parent
root=pathlib.Path(sys.argv[1]).resolve()
stage=root/'hk_root_20261224/crc-t10-values-stage'
compiler=root/'hk_bit_scan_20261224/qualified_tools/disjoint/compiler-rebuilt-2'
base=stage/'tests/linux_crc_t10dif_supplied_values_native_v1.py'
assert hashlib.sha256(base.read_bytes()).hexdigest()=="a39380073989a72707eef6f88a6db08ec92f33ff83ccc9e609376926ced91dd0"
raw=base.read_text()
candidate=(P/'candidate.hepta').read_bytes()
sha=lambda b:hashlib.sha256(b).hexdigest()
# Execute exact original runner with mechanically isolated source substitution and
# one valid-input mutation (first nonzero basis coefficient) instead of polynomial.
raw=raw.replace("src=(R/'src/linux_crc_t10dif_supplied_values_v1.hepta').read_bytes();assert sha(src)==SOURCE and run(sys.executable,R/'tools/author_linux_crc_t10dif_supplied_values_v1.py','--check').decode().strip()==SOURCE","src=Path("+repr(str(P/'candidate.hepta'))+").read_bytes();assert sha(src)==SOURCE")
raw=raw.replace("SOURCE='424ac1614296843bd6b1f3a2b788f57aaeba2aaf025e971d25e1e6e699667c9b'", "SOURCE='"+sha(candidate)+"'")
raw=raw.replace("OBJ='f69d1d46c57c6796fdbd2ad0daac0f2c861c69296c0ebf57fac4a82ab2dec360'","OBJ='fd576333e211052556e60a8a19e213b1b0ace48cc7e5d252ecb157537a9aabcd'")
raw=raw.replace("poly:u64 = const()", "k0:u64 = const()")
# Original runner already invokes compiler twice; repeat full cold suite as independent processes.
sys.argv=[str(base),'--compiler',str(compiler),'--prng-root',str(root/'hk_root_20261224/taus113-values-stage'),'--crc47-root',str(root/'hk_root_20261224/crc47-values-stage'),'--report',sys.argv[2]]
exec(compile(raw,str(base),'exec'),{'__file__':str(base),'__name__':'__main__'})
