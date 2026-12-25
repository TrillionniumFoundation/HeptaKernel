#!/usr/bin/env python3
"""Combine three pure unsigned <=1 checks, exact supplied scalar identity."""
import argparse,hashlib
from pathlib import Path
OLD=b'''  pok:bool = compare.le(profile,one)
  tok:bool = compare.le(target,one)
  mok:bool = compare.le(mode,one)
  pt:bool = bool.and(pok,tok)
  valid:bool = bool.and(pt,mok)
'''
NEW=b'''  pt:u64 = bit.or(profile,target)
  combined:u64 = bit.or(pt,mode)
  valid:bool = compare.le(combined,one)
'''
IDENTITY=b'''  mask:u64 = const() {"value":18446744073709551615}
  result:u64 = bit.and(iv,mask)
  ret(result)
'''
def derive(raw):
 assert hashlib.sha256(raw).hexdigest()=='df8cf090e1357a2ec8854142659ab5e900942667160f0e03d42dd10443fef901'
 assert raw.count(OLD)==3 and raw.count(IDENTITY)==1
 return raw.replace(OLD,NEW).replace(IDENTITY,b'  ret(iv)\n')
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--candidate',type=Path,required=True);a=p.parse_args();assert derive(a.prior.read_bytes())==a.candidate.read_bytes()
if __name__=='__main__':main()
