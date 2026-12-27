#!/usr/bin/env python3
"""Same strict ordinary fixed-frame analyzer, six scalar provider roster only."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
p=here.parent/'native-linux-int-sqrt-two-export-newton-candidate-20261224/static.py';b=p.read_bytes()
assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='38b5009b13528c83f0e7d110f4a067c07020f377'
s=b.decode()
a="names=['native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1']"
n=['native_linux_div64_u64_scalar_v1','native_linux_div64_u64_remainder_scalar_v1','native_linux_div_s64_scalar_v1','native_linux_div_s64_remainder_scalar_v1','native_linux_div64_s64_scalar_v1','native_linux_div64_s64_remainder_scalar_v1']
assert s.count(a)==1
exec(compile(s.replace(a,'names='+repr(n)),str(p),'exec'),globals())
