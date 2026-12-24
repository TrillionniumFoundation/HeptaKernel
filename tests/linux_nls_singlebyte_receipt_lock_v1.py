#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a fixed ordinary mapping lock from an exact passing original-C receipt."""
from linux_string_native_v1 import ROOT,sha
import linux_nls_singlebyte_native_v1 as v
from linux_nls_singlebyte_roster_native_v1 import profiles,ROSTER
from pathlib import Path
import argparse,json,struct
assert __debug__
def main():
    p=argparse.ArgumentParser();p.add_argument('profile');p.add_argument('receipt',type=Path);a=p.parse_args();key=a.profile;filename,s,b,k=profiles()[key];v.PAGES=k;raw=v.locked(v.BASE/filename,s,b);tables,rev=v.read_tables(raw);r=json.loads(a.receipt.read_text());assert r['status']=='PASS' and r['profile']==key and r['original_source_sha256']==s and r['original_git_blob']==b and r['source_sha256']==sha((ROOT/'src'/('linux_nls_'+key+'_values_v1.hepta')).read_bytes());assert r['original_c_comparisons']==407838 and len(r['graph']['modules'])==2 and r['graph']['linked_relocations']==0
    assert r['original_table_sha256']=={n:sha(struct.pack('<256H',*v) if n=='charset2uni' else bytes(v)) for n,v in tables.items()}
    out=[]
    for x,u in enumerate(tables['charset2uni']):
        back=tables[rev[u>>8]][u&255] if u>>8 in rev else 0
        if x and back!=x:out.append(dict(byte=x,unicode=u,reverse_byte=back))
    assert len(out)==r['original_nonroundtrip_forward_byte_count']
    slug=key.replace('_','-');d=ROOT/'validation'/('native-linux-nls-'+slug+'-values-v1-20261224');d.mkdir(parents=True,exist_ok=True);receipt=d/'report.json';receipt.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
    l={n:r[n] for n in ('compiler_sha256','linux_revision','source_sha256','original_source_sha256','original_git_blob','original_table_sha256','original_reverse_pages','scope','full_linux','production_symbols_replaced')};l['native_modules']=r['graph']['modules'];l['original_file']='fs/nls/'+filename;l['historical_packed_generator']='tests/linux_nls_cp437_native_v1.py';l['runner']='tests/linux_nls_singlebyte_roster_native_v1.py';l['roster_sha256']=sha(ROSTER.read_bytes());l['receipt_sha256']=sha(receipt.read_bytes());l['original_forward_reverse_nonidentity']=out;lock=ROOT/'compatibility'/('native-linux-nls-'+slug+'-values-v1-linux-source-lock.json');lock.write_text(json.dumps(l,indent=2,sort_keys=True)+'\n');print(key,r['original_noaccess_rows'],r['original_zero_case_table_fallback_rows'],out)
if __name__=='__main__':main()
