#!/usr/bin/env python3
"""Reuse unchanged ordinary decoder for the two exact reciprocal scalar exports."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
p=here.parent/'native-linux-int-sqrt-two-export-newton-candidate-20261224/static.py';b=p.read_bytes()
assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='38b5009b13528c83f0e7d110f4a067c07020f377'
s=b.decode();a="names=['native_linux_int_sqrt32_v1','native_linux_int_sqrt64_v1']";assert s.count(a)==1
exec(compile(s.replace(a,"names=['native_linux_reciprocal_value_packed_v1','native_linux_reciprocal_divide_scalar_v1']"),str(p),'exec'),globals())
