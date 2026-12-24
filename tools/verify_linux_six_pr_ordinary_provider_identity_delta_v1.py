#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Readonly source-declaration/lock recoveries at the same frozen heads."""
import argparse,hashlib as H,json,re,collections
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];LOCK=ROOT/'compatibility/native-linux-six-pr-ordinary-provider-identity-delta-v1-inputs.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def check(p,msg):
    if not p:raise ValueError(msg)
def declarations(raw):
    txt=raw.decode();exports=[x.strip() for x in re.search(r'^exports\(([^)]*)\)',txt,re.M).group(1).split(',')];defs={}
    def split(v):return [x.strip() for x in v.split(',') if x.strip()]
    for q in re.finditer(r'^(fn|import)\s+(\w+)\(([^)]*)\)\s*->\s*\(([^)]*)\)\s*effects\(([^)]*)\)',txt,re.M):
        kind,name,p,r,e=q.groups();defs[(kind,name)]={'parameters':[x.split(':')[-1].strip() for x in split(p)],'results':split(r),'effects':sorted(split(e))}
    check(all(('fn',v) in defs for v in exports),'export declaration roster')
    return {n:defs[('fn',n)] for n in exports},{n:v for (kind,n),v in defs.items() if kind=='import'}
def build(base,base_input_manifest,base_samples,gaps,overrides=None):
    overrides=overrides or {};m=json.loads(LOCK.read_text())
    raw=(base/'receipt.json').read_bytes();check(sha(raw)==m['base_scan_receipt_sha256'],'base scan receipt identity');r=json.loads(raw);base_scan_sha=r['scan_sha256']
    manifest=base_input_manifest.read_bytes();check(sha(manifest)==r['input_manifest_sha256'],'base input manifest identity');original_inputs=json.loads(manifest)
    check(m['heads']==original_inputs['heads']==r['heads'],'same frozen heads')
    pieces={}
    for name,pin in r['shards'].items():
        b=(base/name).read_bytes();check(sha(b)==pin['sha256'] and len(b)==pin['bytes'],'base scan shard identity');pieces[name]=json.loads(b)
    keys=('manifest_rows','cross_lane_symbols','cross_lane_object_aliases','actual_local_edges','static_recorded_edges','local_graph_receipts')
    prior={**pieces['index.json'],**{k:[x for n in sorted(pieces) if n.startswith(k+'-') for x in pieces[n]] for k in keys}};check(sha(canon(prior))==r['scan_sha256'],'base scan reconstruction')
    rows=prior['manifest_rows'];check(len(rows)==302,'base lane objects')
    data={}
    for q in m['inputs']:
        key=(q['pr'],q['path']);b=overrides.get(key,(gaps/str(key[0])/key[1]).read_bytes())
        check(ident(b)=={k:q[k] for k in ('bytes','sha256','git_blob')},'gap identity '+q['path']);data[key]=b
    check(len(data)==21,'gap sample roster')
    updates439=[]
    for q in m['inputs']:
        if q['pr']!=439:continue
        raw=data[(439,q['path'])];exports,imports=declarations(raw)
        x=next(z for z in rows if z['pr']==439 and z['object_sha256']==q['object_sha256'])
        check(not x['exports'] and x['source_sha256']==q['source_sha256']==q['sha256'],'old machine object/source receipt exact')
        x['exports']=sorted(exports);x['evidence_levels'].append('source_declaration_at_same_fixed_head_with_existing_machine_object_receipt')
        updates439.append({'object_sha256':x['object_sha256'],'source_sha256':x['source_sha256'],'source_path':q['path'],'source_git_blob':q['git_blob'],'typed_export_declarations':exports,'typed_import_declarations':imports,'existing_actual_object_receipts':x['evidence_paths']})
    # Follow only exact immutable recorded locks, not source filenames or guessed hashes.
    latest='compatibility/linux-abi-values-linked-v17-light-source-lock.json';orig=(base_samples/'441'/latest).read_bytes();pin=next(q for q in original_inputs['inputs'] if (q['pr'],q['path'])==(441,latest))
    check(ident(orig)=={k:pin[k] for k in ('bytes','sha256','git_blob')},'same v17 lock')
    oldlock=json.loads(orig);locks=[(latest,oldlock)];current=oldlock
    for i in range(3):
        p=current['previous_lock'];raw=data[(441,p)];pin=current['previous_lock_identity'];a=ident(raw);check(a=={'bytes':pin['bytes'],'sha256':pin['sha256'],'git_blob':pin['git_blob_sha1']},'predecessor exact identity')
        current=json.loads(raw);locks.append((p,current))
    check(len(locks)==4 and 'repository_source_identities' in locks[-1][1],'historical source dictionary')
    units={u['object_identity']['sha256']:u for u in oldlock['units']};updates441=[]
    for r in rows:
        if r['pr']!=441 or r['source_sha256'] is not None:continue
        u=units[r['object_sha256']];path=u['source'];bindings=[]
        for name,j in locks:
            same=[v for v in j['units'] if v['source']==path and v['object_identity']['sha256']==r['object_sha256']]
            if not same:continue
            source=j.get('new_input_identities',{}).get(path) or j.get('repository_source_identities',{}).get(path)
            if source is not None:bindings.append({'lock':name,'source_identity':source})
        if not bindings:continue
        h={x['source_identity']['sha256'] for x in bindings};check(len(h)==1,'historical source hash conflict')
        r['source_sha256']=h.pop();r['evidence_levels'].append('source_identity_from_exact_predecessor_lock_same_object')
        updates441.append({'object_sha256':r['object_sha256'],'source_path':path,'source_sha256':r['source_sha256'],'bindings':bindings})
    symbols=collections.defaultdict(list)
    for x in rows:
        for n in x['exports']:symbols[n].append(x)
    classifications=collections.Counter();variant=set(prior['known_mutually_exclusive_variant']['objects'])
    for sym,group in symbols.items():
        if len({x['pr'] for x in group})<2:continue
        objs={x['object_sha256'] for x in group};srcs={x['source_sha256'] for x in group}
        if len(objs)==1 and len(srcs)==1 and None not in srcs:kind='same_exact_source_and_object_alias'
        elif len(objs)==1:kind='same_object_source_incomplete_or_difference'
        elif objs==variant and sym in prior['known_mutually_exclusive_variant']['exports']:kind='explicit_same_abi_mutually_exclusive_variant'
        else:kind='different_object_symbol_conflict_hold'
        classifications[kind]+=1
    unknown_source=[{'pr':x['pr'],'object_sha256':x['object_sha256'],'modules':x['module_labels']} for x in rows if x['source_sha256'] is None]
    unknown_symbols=[{'pr':x['pr'],'object_sha256':x['object_sha256'],'modules':x['module_labels']} for x in rows if not x['exports']]
    return {'status':'PASS','scope':'metadata-only source identity/export declaration recovery at unchanged fixed sample heads','base_scan_receipt_sha256':m['base_scan_receipt_sha256'],'base_scan_sha256':base_scan_sha,'heads':m['heads'],'gap_inputs':len(data),'source_declaration_recoveries_439':updates439,'source_lock_recoveries_441':updates441,'remaining_unknown_source_rows':unknown_source,'remaining_unknown_export_roster_rows':unknown_symbols,'previous_cross_lane_classifications':prior['cross_lane_symbol_classifications'],'updated_cross_lane_classifications':dict(classifications),'sampled_object_occurrences_unchanged':len(rows),'actual_local_edge_witnesses_unchanged':prior['actual_local_edge_witnesses_count'],'static_edge_witnesses_unchanged':prior['static_recorded_edge_witnesses_count'],'new_global_link_or_native_execution':False,'production_integration':False,'full_linux':'HOLD'}
def main():
    p=argparse.ArgumentParser()
    for k in ('base','base-input-manifest','base-samples','gaps','output'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();out=build(a.base,a.base_input_manifest,a.base_samples,a.gaps)
    controls=[]
    m=json.loads(LOCK.read_text())
    for pr in (439,441):
        q=next(q for q in m['inputs'] if q['pr']==pr);key=(pr,q['path']);b=(a.gaps/str(pr)/q['path']).read_bytes()
        try:build(a.base,a.base_input_manifest,a.base_samples,a.gaps,{key:bytes([b[0]^1])+b[1:]})
        except ValueError:controls.append(q['path'])
        else:raise AssertionError(pr)
    out['identity_drift_refusals']=controls;out['input_manifest_sha256']=sha(LOCK.read_bytes());out['verifier_sha256']=sha(Path(__file__).read_bytes());a.output.mkdir(parents=True,exist_ok=True)
    (a.output/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({**{k:v for k,v in out.items() if k not in ('source_declaration_recoveries_439','source_lock_recoveries_441','heads')},'recovered_439':len(out['source_declaration_recoveries_439']),'recovered_441':len(out['source_lock_recoveries_441'])},sort_keys=True))
if __name__=='__main__':main()
