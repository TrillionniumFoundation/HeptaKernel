#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Final structural flattening: root performs independent header calls, no extra wrapper frame."""
import argparse,hashlib
from pathlib import Path
from author_hia_neutral_i386_branch_object_compact_v1 import author as compact
R=Path(__file__).resolve().parents[1];OUT=R/'src/hia_neutral_i386_branch_object_direct_v1.hepta'
def author():
 s=compact().decode().replace('native_hia_neutral_i386_branch_object_compact_v1','native_hia_neutral_i386_branch_object_direct_v1')
 a=s.index('fn write_headers(');b=s.index('fn threshold(',a)
 h=s[s.index('  h0:',a):s.index('  z:u64',a)].replace('call(out)','call(go)')
 s=s[:a]+s[b:]
 return s.replace('  gh:u64 = call(go) {"function":"write_headers"}\n',h).encode()
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();raw=author()
 if a.check:assert OUT.read_bytes()==raw
 else:OUT.write_bytes(raw)
 print(hashlib.sha256(raw).hexdigest())
