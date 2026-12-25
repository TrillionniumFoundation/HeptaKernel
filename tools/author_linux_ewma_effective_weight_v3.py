#!/usr/bin/env python3
"""Fixed anonymous scalar arithmetic identity; no clock or actual state."""
import hashlib,argparse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
PINS={'lp':'e1900805c732363cbd99184fdf8c2016df98db49950934d4700a510765c39421','ilp':'10813b3f1f5766e5b1ba87b1a2a9094337d20454f2fac389cad74ffbdd0aad1f'}
def derive(raw,kind):
 assert hashlib.sha256(raw).hexdigest()==PINS[kind]
 sym='native_linux_ewma_add_copied'+('_ilp32' if kind=='ilp' else '')+'_v1'
 i=raw.index(b'fn '+sym.encode()+b'(');j=raw.index(b'\nend\n',i)+5;b=raw[i:j]
 v=b'ii' if kind=='ilp' else b'i'
 old=b'  shifted:u64 = int.shl.checked('+v+b',w)\n'
 assert b.count(old)==1
 c=b.replace(old,b'  effective:u64 = select(first,z,w)\n  shifted:u64 = int.shl.checked('+v+b',effective)\n')
 old=b'  mix:u64 = int.shr.checked(numerator,w)\n  result:u64 = select(first,scaled,mix)\n  ret(result)\n';assert c.count(old)==1
 return raw[:i]+c.replace(old,b'  mix:u64 = int.shr.checked(numerator,effective)\n  ret(mix)\n')+raw[j:]
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args()
 for kind,stem in [('lp','linux_ewma'),('ilp','linux_ewma_ilp32')]:
  src=R/'src'/(stem+'_copied_values_v1.hepta');out=R/'src'/(stem+'_effective_weight_v3.hepta');b=derive(src.read_bytes(),kind)
  if a.check:assert out.read_bytes()==b
  else:out.write_bytes(b)
if __name__=='__main__':main()
