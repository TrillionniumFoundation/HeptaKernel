#!/usr/bin/env python3
"""Only eliminate unused final select and tautological u64 projection in fixed anonymous scalar candidate."""
from pathlib import Path
import argparse,hashlib,re,json
BASE=Path(__file__).resolve().parents[1]
PIN='ce0204948abb04e97f0d1b60a010e866e691002dcb6aa6fd735a6d2c87f9a145'
def derive(raw):
 assert hashlib.sha256(raw).hexdigest()==PIN
 proof=[]
 def transform(m):
  name,body=m.group(1),m.group(0)
  narrow=name in ('native_linux_fls32_v1','native_linux_ffs32_v1')
  k=4 if narrow else 5
  s=f'  w{k}:u64 = select(take{k},up{k},w{k-1})\n'
  assert body.count(s)==1 and len(re.findall(r'\bw'+str(k)+r'\b',body))==1
  out=body.replace(s,'')
  assert len(re.findall(r'\bw'+str(k)+r'\b',out))==0
  if not narrow:
   assert out.count('  input_mask:u64 = const() {"value":18446744073709551615}\n  word:u64 = bit.and(value,input_mask)\n')==1
   assert len(re.findall(r'\binput_mask\b',out))==2 and len(re.findall(r'\bword\b',out))==3
   out=out.replace('  input_mask:u64 = const() {"value":18446744073709551615}\n  word:u64 = bit.and(value,input_mask)\n','').replace('compare.gt(word,zero)','compare.gt(value,zero)').replace('init(word)','init(value)')
   assert not re.search(r'\b(?:input_mask|word)\b',out)
  else:
   assert '  input_mask:u64 = const() {"value":4294967295}\n  word:u64 = bit.and(value,input_mask)\n' in out
  proof.append(dict(function=name,dead_SSA_name='w'+str(k),original_occurrences=1,remaining_occurrences=0,all_ones_identity_removed=not narrow,zero_branch_unchanged_except_identity_operand=True))
  return out
 result=re.sub(r'^fn (\w+)\([^\n]+\n[\s\S]*?^end\n',transform,raw.decode(),flags=re.M)
 assert len(proof)==5 and sum(x['all_ones_identity_removed'] for x in proof)==3
 return result.encode(),proof
def main():
 p=argparse.ArgumentParser();p.add_argument('--prior',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--proof',type=Path,required=True);a=p.parse_args()
 b,proof=derive(a.prior.read_bytes());a.output.write_bytes(b);a.proof.write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
