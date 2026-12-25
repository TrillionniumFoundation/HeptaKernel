#!/usr/bin/env python3
"""Ordinary anonymous scalar rotation, fixed prior narrow duplicated right rotation."""
import argparse,hashlib,re
from pathlib import Path
def gen(raw):
 assert hashlib.sha256(raw).hexdigest()=="c4d14da942ae438f85d633cd649c5c6a2edb6532d6b75f5b67718b11fc30a955"
 s=raw.decode()
 for w in (8,16,32):
  p=rf'^fn native_linux_rol{w}_v1\(.*?^end\n';m=re.search(p,s,re.M|re.S);assert m
  head=m.group().split('  zero:u64 =')[0]
  new=head+f'''  width:u64 = const() {{"value":{w}}}
  word:u64 = bit.and(value,width_mask)
  amount:u64 = bit.and(shift,shift_mask)
  inverse:u64 = int.sub.wrap(width,amount)
  upper:u64 = int.shl.checked(word,width)
  duplicated:u64 = bit.or(upper,word)
  right:u64 = int.shr.checked(duplicated,inverse)
  result:u64 = bit.and(right,width_mask)
  ret(result)
end
'''
  s=s[:m.start()]+new+s[m.end():]
 for f in ('rol','ror'):
  p=rf'^fn native_linux_{f}64_v1\(.*?^end\n';m=re.search(p,s,re.M|re.S);assert m
  n=m.group().replace('  width_mask:u64 = const() {"value":18446744073709551615}\n','').replace('  word:u64 = bit.and(value,width_mask)\n','').replace('.checked(word,','.checked(value,').replace('  result:u64 = bit.and(merged,width_mask)\n  ret(result)','  ret(merged)')
  s=s[:m.start()]+n+s[m.end():]
 return s.encode()
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();b=gen(a.prior.read_bytes())
 if a.check:assert b==a.output.read_bytes()
 else:a.output.write_bytes(b)
 print(hashlib.sha256(b).hexdigest())
if __name__=='__main__':main()
