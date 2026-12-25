#!/usr/bin/env python3
"""Reproduce exactly the original semantic verifier prefix, omitting timing suffix only."""
import argparse,hashlib
from pathlib import Path
def main():
 p=argparse.ArgumentParser();p.add_argument('--original',required=True,type=Path);p.add_argument('--output',required=True,type=Path);a=p.parse_args();s=a.original.read_bytes()
 assert hashlib.sha256(s).hexdigest()=='6bf9d48ccd0909110ccfffe98dd7b3addf7d0bcaf89d7bf9b5146e59bb8dbff3'
 mark=b' # Common original benchmark fixture;';assert s.count(mark)==1;pre=s[:s.index(mark)]
 assert len(pre)==17071 and hashlib.sha256(pre).hexdigest()=='1e44c89c0bdd890bb65cb602a2ce1594ce856bf9c1ea1d8dcad7e89788fada75'
 assert pre.endswith(b"(b/'semantic.json').write_text(json.dumps(semantic,sort_keys=True,indent=2)+'\\n')\n")
 out=pre+b" print(json.dumps({'status':semantic['status'],'mutants':len(bad),'timing':'NOT_RUN'}))\nif __name__=='__main__':main()\n"
 assert hashlib.sha256(out).hexdigest()=='eb050c470c15de89b5ba02cd9402fcfb69ac0359fc96e7fb540fdb03c1bf1d46'
 a.output.write_bytes(out)
if __name__=='__main__':main()
