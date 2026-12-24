#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Frozen PR source/evidence boundary audit. No native replay or live kernel operation."""
import argparse,collections,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OUT=ROOT/'validation/native-linux-sched-candidate-boundary-v1-20261224'
SNAP=OUT/'remote-snapshot.json';PATHS=OUT/'changed-paths.txt'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(v):return hashlib.sha256(v).hexdigest()
def blob(v):return hashlib.sha1(('blob %d\0'%len(v)).encode()+v).hexdigest()
def identity(p):
    v=(ROOT/p).read_bytes();return dict(path=str(p),sha256=sha(v),git_blob=blob(v))
def generate(snapshot,paths):
    s=json.loads(snapshot.read_text());p=s['pr'];assert p['number']==439 and p['draft'] is True and p['merged'] is False and p['state']=='open'
    assert p['base_sha']=='f4113c532949b4673af53295927d7eaf39285ca5' and p['head_sha']=='04a4db27469ac88276579ac3066bc062f33157c2'
    raw=paths.read_bytes();assert sha(raw)==s['changed_paths_sha256'];changed=raw.decode().splitlines();assert len(changed)==len(set(changed))==p['changed_files']==888 and changed==sorted(changed)
    allowed={'compatibility','docs','src','tests','tools','validation'};top=collections.Counter(x.split('/')[0] for x in changed);assert set(top)==allowed
    srcs=[x for x in changed if x.startswith('src/')];assert len(srcs)==112 and all(x.endswith('.hepta') for x in srcs)
    pinned={r['path']:r for r in s['sources']};assert len(pinned)==112 and set(pinned)==set(srcs) and all(x['base_absent'] is True for x in pinned.values())
    local={str(x.relative_to(ROOT)) for x in (ROOT/'src').glob('linux_sched_*.hepta')};own={x for x in srcs if x.startswith('src/linux_sched_')};assert len(own)==110 and own==local
    source_ids={x:identity(x) for x in srcs};assert all(source_ids[x]['git_blob']==pinned[x]['blob'] for x in srcs)
    bysha={source_ids[x]['sha256']:x for x in own};assert len(bysha)==110
    binds=collections.defaultdict(list);object_ids=collections.defaultdict(set)
    def add(h,o,path,r,kind):
        if h not in bysha or not isinstance(o,str):return
        assert len(o)==64 and r.get('compiler_sha256')==PIN and r.get('deployment') is not True and (r.get('live_scheduler_calls') in (None,0))
        x=bysha[h];object_ids[x].add(o);binds[x].append(dict(receipt=path,kind=kind,object_sha256=o,object_cold_flag=r.get('native_cold_objects_identical') is True,link_cold_flag=r.get('linked_shared_cold_identical') is True,original_scope_flag=r.get('full_upstream_verified') is True,zero_live_flag=r.get('live_scheduler_calls')==0,no_deployment_flag=r.get('deployment') is False))
    receipt_pins={r['path']:r for r in s['receipt_paths']};assert len(receipt_pins)==139
    for path,e in receipt_pins.items():
        assert e['verified'] is True and identity(path)['git_blob']==e['blob'] and path in changed
        r=json.loads((ROOT/path).read_text());assert r['status']=='PASS'
        add(r.get('source_sha256'),r.get('native_object_sha256'),path,r,'direct')
        for v in r.get('provider_identities',{}).values() if isinstance(r.get('provider_identities'),dict) else ():
            if isinstance(v,dict):add(v.get('source') or v.get('source_sha256'),v.get('object') or v.get('object_sha256'),path,r,'linked_provider')
    assert set(binds)==own and all(len(v)==1 for v in object_ids.values())
    optin=collections.defaultdict(list);entry_names=set();opt_pins={r['path']:r for r in s['optin_paths']};assert len(opt_pins)==18
    for path,e in opt_pins.items():assert e['verified'] is True and identity(path)['git_blob']==e['blob'] and path in changed
    for path in sorted(opt_pins):
        if not path.startswith('compatibility/'):continue
        v=json.loads((ROOT/path).read_text());name=Path(path).stem;rec=f'validation/{name}-20261224/receipt.json'
        # Compatibility and validation names share the same native-linux-sched prefix.
        assert rec in opt_pins
        r=json.loads((ROOT/rec).read_text());rr=rec.replace('/receipt.json','/remote-replay.json')
        assert rr in opt_pins and r['status']=='PASS' and r['manifest_sha256']==identity(path)['sha256'] and r['deployment'] is False and r['live_scheduler_calls']==0
        paired=json.loads((ROOT/rr).read_text());assert paired['receipts_byte_identical'] is True and paired['receipt_sha256_both']==identity(rec)['sha256']
        for row in v['rows']:
            if row['kind']!='hia':continue
            src='src/'+row['module']+'.hepta'
            if src in own:
                assert source_ids[src]['sha256']==row['source_sha256'] and row['object_sha256'] in object_ids[src]
                optin[src].append(name)
        for e in v.get('entries',[]):entry_names.add(e)
    rows=[]
    for x in sorted(own):
        bb=binds[x];direct=[v for v in bb if v['kind']=='direct'];primary=sorted(direct or bb,key=lambda v:(not(v['object_cold_flag'] and v['link_cold_flag']),not v['original_scope_flag'],v['receipt']))[0]
        assert any(v['zero_live_flag'] and v['no_deployment_flag'] for v in bb)
        flags={k:any(y[k] for y in bb) for k in ('object_cold_flag','link_cold_flag','original_scope_flag','zero_live_flag','no_deployment_flag')}
        both=any(y['object_cold_flag'] and y['link_cold_flag'] for y in bb)
        entry='native_'+Path(x).stem
        rows.append(dict(source=source_ids[x],base_absent=True,qualified_object_identity=next(iter(object_ids[x])),primary_evidence=primary,distinct_pass_receipt_paths=len({v['receipt'] for v in bb}),direct_receipt_exists=bool(direct),historical_evidence_flags=flags,both_cold_flags_in_one_receipt=both,clean_optin_closure_membership=sorted(optin[x]),clean_optin_entry_symbol=entry in entry_names,actual_original_kernel_replacement=False))
    d=dict(status='PASS',scope='frozen historical candidate source/object/readback boundary; independent opt-in membership distinguished from direct entry and actual kernel replacement; no new replay',pr=p,changed_path_categories=dict(top),source_candidates=len(rows),external_provider_paths=[dict(source=source_ids[x],base_absent=True) for x in sorted(set(srcs)-own)],source_paths_readback=len(srcs),candidate_direct_receipt_count=sum(r['direct_receipt_exists'] for r in rows),candidate_linked_provider_only_count=sum(not r['direct_receipt_exists'] for r in rows),pass_receipt_paths_readback=len(receipt_pins),object_identity_conflicts=0,
      any_explicit_cold_object_flag=sum(r['historical_evidence_flags']['object_cold_flag'] for r in rows),any_explicit_cold_link_flag=sum(r['historical_evidence_flags']['link_cold_flag'] for r in rows),both_cold_flags_in_same_receipt=sum(r['both_cold_flags_in_one_receipt'] for r in rows),any_original_locked_source_scope_flag=sum(r['historical_evidence_flags']['original_scope_flag'] for r in rows),
      clean_optin_closure_candidate_modules=sum(bool(r['clean_optin_closure_membership']) for r in rows),clean_optin_explicit_entry_modules=sum(r['clean_optin_entry_symbol'] for r in rows),optin_manifest_receipt_paths_readback=len(opt_pins),snapshot_sha256=sha(snapshot.read_bytes()),changed_paths_sha256=sha(raw),actual_original_kernel_replacements=0,live_scheduler_calls=0,deployment=False,rows=rows)
    return (json.dumps(d,sort_keys=True,separators=(',',':'))+'\n').encode()
def main():
    a=argparse.ArgumentParser();a.add_argument('--snapshot',type=Path,default=SNAP);a.add_argument('--paths',type=Path,default=PATHS);a.add_argument('--check',action='store_true');p=a.parse_args();d=generate(p.snapshot,p.paths)
    if p.check:assert d==(OUT/'ledger.json').read_bytes()
    else:(OUT/'ledger.json').write_bytes(d)
    q=json.loads(d);print(json.dumps({k:v for k,v in q.items() if k!='rows'},sort_keys=True))
if __name__=='__main__':main()
