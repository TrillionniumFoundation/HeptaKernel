#!/usr/bin/env python3
import pathlib,hashlib,sys,subprocess
P=pathlib.Path;here=P(__file__).resolve().parent;root=here.parent.parent
orig=root/'tests/test_linux_cordic_v1_native.py';raw=orig.read_bytes()
assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()=='40bd86915873307c34114e7cb6f75b113394faf5'
s=raw.decode().replace("PROVIDER=ROOT/'src/linux_cordic_scalar_v1.hepta'","PROVIDER=ROOT/'validation/native-linux-cordic-stack-candidate-20261224/candidate.hepta'").replace("assert PROVIDER.read_bytes().endswith(table)","assert (ROOT/'src/linux_cordic_scalar_v1.hepta').read_bytes().endswith(table)\n    assert run([sys.executable,ROOT/'validation/native-linux-cordic-stack-candidate-20261224/author.py',ROOT/'src/linux_cordic_scalar_v1.hepta'])==PROVIDER.read_bytes()")
s=s.replace('v_0_1:i64 = const() {"value":2949120}',f'v_0_1:u64 = const() {{"value":{2949120+(1740967<<22)}}}').replace('v_0_1:i64 = const() {"value":2900000}',f'v_0_1:u64 = const() {{"value":{2900000+(1740967<<22)}}}')
sys.path.insert(0,str(root/'tests'));exec(compile(s,str(orig),'exec'),{'__file__':str(orig),'__name__':'__main__'})
