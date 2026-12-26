#!/usr/bin/env python3
"""Only replace the three ordinary q*divisor subtraction remainders with existing checked remainder."""
import hashlib,pathlib,sys,re
raw=pathlib.Path(sys.argv[1]).read_bytes()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
assert blob(raw)=="cd6c9a1eeecc4dbcc1bbea3e61e8dd71b4e07a61" and hashlib.sha256(raw).hexdigest()=="7f2ba0104328b17855498fd3269511ae67b35d51847e4df9b2734cfdb6e14103"
original=raw
replacements=[
(b'  q:u64 = int.div.checked(n,d)\n  prod:u64 = int.mul.wrap(q,d)\n  r:u64 = int.sub.wrap(n,prod)',b'  r:u64 = int.rem.checked(n,d)'),
(b'  q:i64 = int.div.checked(n,wide)\n  prod:i64 = int.mul.wrap(q,wide)\n  r:i64 = int.sub.wrap(n,prod)',b'  r:i64 = int.rem.checked(n,wide)'),
(b'  q:i64 = int.div.checked(n,d)\n  prod:i64 = int.mul.wrap(q,d)\n  r:i64 = int.sub.wrap(n,prod)',b'  r:i64 = int.rem.checked(n,d)')]
for a,b in replacements:
    assert raw.count(a)==1;raw=raw.replace(a,b)
def fs(b):return {m.group(1):m.group(0) for m in re.finditer(rb'^fn (\w+)\(.*?^end\n',b,re.M|re.S)}
a,b=fs(original),fs(raw);assert len(a)==len(b)==6 and set(a)==set(b)
assert all(a[n].splitlines()[0]==b[n].splitlines()[0] for n in a)
assert sum(a[n]!=b[n] for n in a)==3 and all(a[n]==b[n] for n in a if b'remainder' not in n)
sys.stdout.buffer.write(raw)
