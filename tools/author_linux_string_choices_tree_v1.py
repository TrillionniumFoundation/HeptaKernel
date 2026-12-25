#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
import argparse,hashlib,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def generate(old):
 assert hashlib.sha256(old).hexdigest()=="92eb89cded1dcb98fa1a77726edf32a580ab94cda5d623ccc71e99c9395a630d"
 s=old.decode();a=s.index("  jump select0(idx,actual)");b=s.index("block select0(",a);values=re.findall(r"block value\d+\(.*?\n  ret\(chosen\d+\)\n",s[b:],re.S);assert len(values)==11
 nodes=[]
 def branch(lo,hi):
  if hi-lo==1:return f"value{lo}"
  mid=(lo+hi)//2;name=f"node_{lo}_{hi}";left=branch(lo,mid);right=branch(mid,hi)
  q=f"q_{lo}_{hi}";t=f"t_{lo}_{hi}";k=f"k_{lo}_{hi}";c=f"c_{lo}_{hi}"
  def call(dest):return f"{dest}({t})" if dest.startswith("value") else f"{dest}({q},{t})"
  nodes.append(f'block {name}({q}:u64,{t}:bool)\n  {k}:u64 = const() {{"value":{mid}}}\n  {c}:bool = compare.lt({q},{k})\n  branch {c} {call(left)} {call(right)}\n')
  return name
 entry=branch(0,11);out=s[:a]+f"  jump {entry}(idx,actual)\n"+"".join(reversed(nodes))+"".join(values)+"end\n"
 assert set(re.findall(r"block value\d+\(.*?\n  ret\(chosen\d+\)\n",out,re.S))==set(values)
 return out.encode()
def main():
 p=argparse.ArgumentParser();p.add_argument("--old",type=Path,default=ROOT/"src/linux_string_choices_literal_v1.hepta");p.add_argument("--output",type=Path,default=ROOT/"src/linux_string_choices_tree_v1.hepta");p.add_argument("--check",action="store_true");a=p.parse_args();b=generate(a.old.read_bytes())
 if a.check:assert a.output.read_bytes()==b
 else:a.output.write_bytes(b)
if __name__=="__main__":main()
