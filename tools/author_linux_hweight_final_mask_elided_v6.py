#!/usr/bin/env python3
"""Remove one redundant high-word byte mask, never touch other scalar widths."""
import hashlib,argparse
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def derive(s):
 assert hashlib.sha256(s).hexdigest()=='5af2a09c3f12a7ec8e5c303173640435d70d8a2790ec7e672520cff282ab816f'
 i=s.index(b'fn native_linux_hweight64_value_v1(');j=s.index(b'\nend\n',i)+5;b=s[i:j]
 old=b'  lowbyte:u64 = const() {"value":255}\n  result:u64 = bit.and(sum_shifted,lowbyte)\n  ret(result)\n'
 assert b.count(old)==1 and b.count(b'  byte_shift:u64 = const() {"value":56}\n')==1 and b.count(b'  sum_shifted:u64 = int.shr.checked(product,byte_shift)\n')==1
 # Logical shift of unsigned64 by56 leaves only 8 bits.
 return s[:i]+b.replace(old,b'  ret(sum_shifted)\n')+s[j:]
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--check',action='store_true');a=p.parse_args();out=derive(a.prior.read_bytes())
 if a.check:assert a.output.read_bytes()==out
 else:a.output.write_bytes(out)
if __name__=='__main__':main()
