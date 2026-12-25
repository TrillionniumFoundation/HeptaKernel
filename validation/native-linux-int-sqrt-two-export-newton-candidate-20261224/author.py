#!/usr/bin/env python3
"""Original complete two-export provider with only the qualified Newton scalar substituted."""
import pathlib,re,hashlib,sys
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
old,new=[pathlib.Path(p).read_bytes() for p in sys.argv[1:3]]
assert blob(old)=='890bf1f86f1b5bf55ad7a501a67d93d79ab16222'
assert blob(new)=='8d9fc94851eddf3a5d9d61abd7733d893f51aad2'
def funcs(b):return {m.group(1):m.group(0) for m in re.finditer(rb'^fn (\w+)\(.*?^end\n',b,re.M|re.S)}
a,b=funcs(old),funcs(new);assert set(a)=={b'native_linux_int_sqrt32_v1',b'native_linux_int_sqrt64_v1'} and set(b)=={b'native_linux_int_sqrt64_v1'}
assert a[b'native_linux_int_sqrt64_v1'].splitlines()[0]==b[b'native_linux_int_sqrt64_v1'].splitlines()[0]
out=old.replace(a[b'native_linux_int_sqrt64_v1'],b[b'native_linux_int_sqrt64_v1'])
c=funcs(out);assert c[b'native_linux_int_sqrt32_v1']==a[b'native_linux_int_sqrt32_v1'] and c[b'native_linux_int_sqrt64_v1']==b[b'native_linux_int_sqrt64_v1']
sys.stdout.buffer.write(out)
