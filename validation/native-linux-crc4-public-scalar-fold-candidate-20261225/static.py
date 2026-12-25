#!/usr/bin/env python3
"""Exact existing strict ordinary singleton frame decoder, only scalar name changed."""
import pathlib,hashlib
here=pathlib.Path(__file__).resolve().parent
p=here.parent/'native-linux-intlog2-binary-normalize-candidate-20261224/static.py';b=p.read_bytes()
assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='5bc7749272edc55b572adc1da9ae8bbb6d3e860a'
s=b.decode();assert s.count('native_linux_intlog2_scalar_v1')==1
exec(compile(s.replace('native_linux_intlog2_scalar_v1','native_linux_crc4_supplied_values_v1'),str(p),'exec'),globals())
