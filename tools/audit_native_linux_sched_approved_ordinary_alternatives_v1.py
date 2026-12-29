#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only approved ordinary candidate metadata and strict alternative audit."""
import argparse,collections,hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'validation/native-linux-sched-approved-ordinary-alternative-audit-v1-20261224/receipt.json'
P1_INDEX='validation/native-linux-six-pr-ordinary-current-static-v1-20261224/source-index.json'
P1_WITNESS='validation/native-linux-six-pr-ordinary-provider-selection-v1-20261224/selected-02.json'
P1_WITNESS_INDEX='validation/native-linux-six-pr-ordinary-provider-selection-v1-20261224/witness-index.json'
P1_SELECT='validation/native-linux-six-pr-ordinary-provider-selection-v1-20261224/receipt.json'
P1_VERIFY='validation/native-linux-six-pr-ordinary-provider-selection-v1-20261224/verification.json'
P1_COMPONENT='validation/native-linux-six-pr-ordinary-components-v1-20261224/inventory.json'
V3=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v3-20261224/ledger.json'
V4=ROOT/'validation/native-linux-sched-candidate-boundary-delta-v4-20261224/ledger.json'
UNION=ROOT/'compatibility/native-linux-sched-supplied-union-optin-v1.json'
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def row(root,path):
    raw=(root/path).read_bytes();return dict(path=path,bytes=len(raw),sha256=sha(raw),blob=blob(raw))
def old_stack(group,alt):
    path='validation/native-linux-sched-supplied-'+group+'-stack'+('-alt' if alt else '')+'-v1-20261224/receipt.json'
    r=json.loads((ROOT/path).read_text());g=bool(r['old_engineering_gate_pass']);a=all(x['guard']['status']=='PASS' for x in r['results'])
    return dict(stack_receipt=row(ROOT,path),strict_gate='PASS' if g else 'HOLD',actual_guard='PASS' if a else 'HOLD',formula_bytes={k:v['old_engineering_formula_bytes'] for k,v in r['results'][0]['static']['entries'].items() if k.startswith('native_linux_sched_supplied_')})
def evaluate(meta,remote_root):
    assert meta['head']=='5a02f6e29d3b6f334760462111fe8ca3a13ac410'
    for r in meta['paths']:assert row(remote_root,r['path'])==r
    idx=json.loads((remote_root/P1_INDEX).read_text());widx=json.loads((remote_root/P1_WITNESS_INDEX).read_text())
    witness=json.loads((remote_root/P1_WITNESS).read_text());sel=set(witness)
    assert len(sel)==len(witness)==381
    for q in ('frozen_prefer_known_machine_provenance','frozen_prefer_other_actual_object_identities'):
        t=widx[q]['selected_identity'];wrow=row(remote_root,P1_WITNESS);assert (wrow['blob'],wrow['sha256'],wrow['bytes'])==(t['git_blob'],t['sha256'],t['bytes'])
    sources=[]
    for name,v in idx['source_shards'].items():
        path=str(Path(P1_INDEX).parent/name);actual=row(remote_root,path)
        assert (actual['blob'],actual['sha256'],actual['bytes'])==(v['git_blob'],v['sha256'],v['bytes'])
        sources.extend(json.loads((remote_root/path).read_text()))
    byblob={r['blob']:r for r in sources};assert len(byblob)==len(sources)==idx['exact_source_blobs']==459
    assert sel<=set(byblob)
    exportnames=[e for b in sel for e in byblob[b]['exports']]
    assert len(exportnames)==len(set(exportnames))==1042
    receipt=json.loads((remote_root/P1_SELECT).read_text());verification=json.loads((remote_root/P1_VERIFY).read_text())
    assert not receipt['actual_new_link'] and not receipt['actual_kernel_caller_qualified'] and not receipt['production_changed']
    assert verification['status']=='PASS_INDEPENDENT_INTEGER_WITNESS_VERIFICATION_STATIC_ONLY' and not verification['actual_new_link']
    own={x['blob']:x for x in sources if any(o['pr']==439 for o in x['occurrences'])}
    assert len(own)==58 and len(set(own)&sel)==55
    groups=collections.defaultdict(list)
    for r in sources:
        for e,abi in r['exports'].items():groups[(e,json.dumps(abi,sort_keys=True))].append(r)
    relevant={e:rs for (e,abi),rs in groups.items() if len(rs)>1 and any(r['blob'] in own for r in rs)}
    assert set(relevant)=={'native_linux_sched_supplied_xxh64_v1','native_linux_sched_supplied_crc64_be_v1','native_linux_sched_supplied_crc64_nvme_v1','native_linux_sched_supplied_adler32_v1'}
    components=json.loads((remote_root/P1_COMPONENT).read_text())['components']
    v3=json.loads(V3.read_text());v4=json.loads(V4.read_text())
    old_by_blob={r['source_blob']:r for r in v3['source_versions']}
    oldrows={}
    for name,rs in relevant.items():
        assert len(rs)==2 and all(r['blob'] in own and r['blob'] in old_by_blob for r in rs)
        assert sum(r['blob'] in sel for r in rs)==1
        for r in rs:
            v=old_by_blob[r['blob']]
            p=v['source_path'];identity=row(ROOT,p);assert identity['blob']==v['source_blob'] and identity['sha256']==v['source_sha256']
            group=v['group'];assert group in ('xxh64','crc64','adler32')
            alt='_stack_alt_' in p;stack=old_stack(group,alt)
            if r['blob'] in oldrows:assert oldrows[r['blob']]['stack']==stack
            else:
                selection=r['blob'] in sel
                comp=[x for x in components if r['blob'] in x['sources']]
                if selection:assert len(comp)==1
                else:assert not comp
                oldrows[r['blob']]=dict(source=identity,group=group,alternative=alt,exports=sorted(r['exports']),static_witness_selected=selection,static_component=(dict(index=comp[0]['component'],disposition=comp[0]['disposition'],sources=len(comp[0]['sources'])) if comp else None),stack=stack)
    assert len(oldrows)==6
    selected_hold=[x for x in oldrows.values() if x['static_witness_selected'] and x['stack']['strict_gate']=='HOLD']
    assert len(selected_hold)==1 and selected_hold[0]['group']=='xxh64' and selected_hold[0]['static_component']['disposition']=='HOLD_LARGE_COMPONENT_NO_LINK'
    current_rows=[x for x in v4['source_versions'] if x['group'] in {y['group'] for y in v4['source_versions'] if y['source_version_kind']=='mutually_exclusive_alternative'}]
    assert len(current_rows)==14 and all(x['source_blob'] not in byblob for x in current_rows)
    assert not v4['selected_or_adopted_source_paths'] and not v4['production_promoted']
    old_eligible=[x for x in oldrows.values() if x['stack']['strict_gate']==x['stack']['actual_guard']=='PASS']
    new_eligible=[x for x in current_rows if x['strict_gate']==x['actual_guard']=='PASS']
    assert len(old_eligible)==2 and len(new_eligible)==5
    groups=collections.defaultdict(list)
    for x in oldrows.values():groups[x['group']].append((x['source']['path'],x['stack']['strict_gate'],x['stack']['actual_guard'],x['exports']))
    for x in current_rows:groups[x['group']].append((x['source_path'],x['strict_gate'],x['actual_guard'],x['exports']))
    assert len(groups)==10 and all(len(x)==2 for x in groups.values())
    eligible=[];blocked=[];strict_names=set();all_names=set()
    for k,vs in groups.items():
        eligible_here=[r for r in vs if r[1]==r[2]=='PASS'];assert len(eligible_here)<=1
        assert vs[0][3]==vs[1][3]
        all_names.update(vs[0][3])
        if eligible_here:eligible.append({'group':k,'eligible_source_path':eligible_here[0][0],'export_names':eligible_here[0][3]});strict_names.update(eligible_here[0][3])
        else:blocked.append(k)
    assert len(eligible)==7 and len(strict_names)==8 and len(all_names)==11 and sorted(blocked)==['word-mask-chain','word-vector-shift','xxh64']
    union=json.loads(UNION.read_text());ue={x for c in union['closures'].values() for x in c['entries']};assert not (ue&all_names)
    return dict(status='HOLD_STRICT_GLOBAL_SELECTION_NOT_ESTABLISHED',audit_completed=True,scope='approved ordinary numeric #439 same-ABI alternatives only, plus fixed #434 static metadata; no unapproved source/object bodies, no compilation/link/real kernel or global admission',p1_metadata=meta,old_static_witness_counts=dict(approved_sources=459,selected_sources=381,distinct_export_names=1042,own_approved_sources=58,own_selected_sources=55,actual_new_link=False,actual_kernel_caller_qualified=False,strict_stack_gate_not_a_static_objective=True),historical_own_same_abi_rows=sorted(oldrows.values(),key=lambda x:x['source']['path']),current_delta_v4_alternative_rows=current_rows,old_static_selected_HOLD_source=selected_hold[0]['source'],old_static_selected_HOLD_not_newly_linked=True,strict_eligible_source_paths=sorted(eligible,key=lambda x:x['group']),eligible_alternative_source_versions=7,strict_eligible_export_names=8,all_same_ABI_export_names=11,all_same_ABI_contract_groups=10,blocked_groups_without_strict_candidate=sorted(blocked),old_static_1042_not_strict_count=True,own_v3_ledger=row(ROOT,str(V3.relative_to(ROOT))),own_v4_ledger=row(ROOT,str(V4.relative_to(ROOT))),historical_optin_manifest=row(ROOT,str(UNION.relative_to(ROOT))),historical_optin_same_abi_entries_overlap=0,actual_selection_changes=0,new_native_calls=0,new_original_C_rows=0,actual_original_kernel_replacements=0,production_promoted=False)
def main():
    p=argparse.ArgumentParser();p.add_argument('--p1-metadata-root',type=Path,required=True);p.add_argument('--build-from-verified-meta',type=Path);a=p.parse_args()
    if a.build_from_verified_meta:
        meta=json.loads(a.build_from_verified_meta.read_text());r=evaluate(meta,a.p1_metadata_root);OUT.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
    else:
        r=json.loads(OUT.read_text());assert evaluate(r['p1_metadata'],a.p1_metadata_root)==r
    print(json.dumps({'status':r['status'],'eligible_same_abi_sources':r['eligible_alternative_source_versions'],'eligible_export_names':r['strict_eligible_export_names'],'all_same_abi_names':r['all_same_ABI_export_names'],'blocked':r['blocked_groups_without_strict_candidate']},sort_keys=True))
if __name__=='__main__':main()
