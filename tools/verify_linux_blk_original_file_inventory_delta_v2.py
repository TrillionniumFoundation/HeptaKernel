#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only incremental evidence, not coverage, eligibility or integration."""
import argparse,hashlib as H,json,subprocess as S
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];MAP='compatibility/native-linux-blk-original-file-inventory-delta-v2-map.json'
def sha(b):return H.sha256(b).hexdigest()
def ident(b):return {'bytes':len(b),'sha256':sha(b),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def canon(v):return (json.dumps(v,sort_keys=True,separators=(',',':'))+'\n').encode()
def check(p,msg):
    if not p:raise ValueError(msg)
def tree(git,rev,*paths):
    raw=S.run(['git','-C',str(git),'ls-tree','-r','-z',rev,'--',*paths],capture_output=True,check=True).stdout
    return {p.decode():m.decode().split()[2] for m,p in (l.split(b'\t',1) for l in raw.split(b'\0') if l) if m.decode().split()[1]=='blob'}
def verify(root,original,git,overrides=None):
    overrides=overrides or {}
    def read(p):return overrides.get(str(p),(root/p).read_bytes())
    def receipt(path,pin=None):
        raw=read(path);check(pin is None or sha(raw)==pin,'receipt pin '+path);j=json.loads(raw);shards={}
        for name,i in j['shards'].items():
            v=read(Path(path).parent/name);check(ident(v)==i,'shard pin '+name);shards[name]=json.loads(v)
        return j,shards
    m=json.loads(read(MAP));r,parts=receipt(m['base_inventory'],m['base_inventory_receipt_sha256'])
    idx=parts['index.json'];rows=[v for name in sorted(parts) if name.startswith('block-files-') for v in parts[name]];outside=parts['outside-block.json']
    check(sha(canon(dict(idx,block_original_rows=rows,outside_block_mapped_source_rows=outside)))==r['inventory_sha256'],'base reconstruction')
    check(r['candidate_source_files_indexed']==79 and len(rows)==98 and r['linux_commit']==m['linux_commit'],'base roster')
    # Reconstruct initial candidate roster (metadata only) from previous immutable evidence shards.
    a,ap=receipt('validation/native-linux-blk-source-evidence-v2-20261224/receipt.json')
    d,dp=receipt('validation/native-linux-blk-source-evidence-delta-v3-20261224/receipt.json')
    check(a['ledger_sha256']==r['base_v2_ledger_sha256'] and d['delta_sha256']==r['delta_v3_sha256'],'older ledger identity')
    existing={v['source'] for n in sorted(ap) if n.startswith('candidates-') for v in ap[n]}|{v['source'] for v in dp['new-candidates.json']}|{v['source'] for v in r['new_candidate_receipt_pins']}
    check(len(existing)==79,'older candidate roster')
    new=m['new_sources'];names={v['source'] for v in new};check(len(new)==len(names)==11 and not names&existing,'new candidate roster')
    for v in new:
        check(sha(read(v['source']))==v['source_sha256'],'candidate source '+v['source'])
        rr=read(v['receipt']);check(sha(rr)==v['receipt_sha256'],'candidate receipt '+v['source']);j=json.loads(rr)
        check(j['status']=='PASS' and not j['production_integration'] and j[v['source_key']]==v['source_sha256'] and j[v['object_key']]==v['object_sha256'],'candidate receipt identity '+v['source'])
        for q in v['source_locks']:check(sha(read(q['path']))==q['sha256'],'candidate lock '+q['path'])
    additions=[];mapped={}
    for q in m['new_locks']:
        lock=q['lock'];raw=read(lock['path']);check(sha(raw)==lock['sha256'],'new lock');j=json.loads(raw);check(j['linux_commit']==m['linux_commit'],'new lock revision')
        data={}
        for p,pin in j['upstream'].items():
            b=(original/j.get('source_basenames',{}).get(p,Path(p).name)).read_bytes();check(ident(b)==pin,'new source identity '+p)
            mapped[p]=pin['git_blob_sha1'];data[p]=b
        snippets=[];spans=[]
        for i,(p,start,end,inc) in enumerate(j['extraction_rules']):
            b=data[p];lo=b.index(start.encode());hi=b.index(end.encode(),lo)+(len(end.encode()) if inc else 0);part=b[lo:hi];snippets.append(part)
            role='partial_expression_only' if i in q.get('partial_indices',[]) else 'copied_scalar_unit' if i in q.get('copied_unit_indices',[]) else 'oracle_support'
            spans.append({'source':p,'start_byte':lo,'end_byte_exclusive':hi,'span_sha256':sha(part),'role':role})
        f=j['fixture'];actual=read(f['path']);check(actual==b'\n\n'.join(snippets)+b'\n' and ident(actual)=={k:v for k,v in f.items() if k!='path'},'fixture reconstruction')
        additions.append({'lock':lock,'spans':spans})
    check(tree(git,m['linux_commit'],*sorted(mapped))==mapped,'new source tree identity')
    bt=tree(git,m['linux_commit'],'block/');check(len(bt)==103 and {v['path']:v['git_blob_sha1'] for v in rows}=={p:h for p,h in bt.items() if p.endswith(('.c','.h'))},'exact block file roster')
    k='block/kyber-iosched.c';row=next(v for v in rows if v['path']==k)
    check(row['file_status']=='no_indexed_copied_observation_or_support' and not row['kernel_source_replaced'] and row['git_blob_sha1']==mapped[k],'kyber historical gap')
    ky=[v for q in additions for v in q['spans'] if v['source']==k];check(len(ky)==5 and sum(v['role']=='partial_expression_only' for v in ky)==4,'partial observation only')
    counts=dict(r['file_evidence_status_counts']);counts['no_indexed_copied_observation_or_support']-=1;counts['partial_expression_observation_only']+=1
    return {'status':'PASS','scope':'incremental ordinary copied-observation inventory; not coverage or eligibility','snapshot_commit':m['snapshot_commit'],'linux_commit':m['linux_commit'],'base_inventory_sha256':r['inventory_sha256'],'base_indexed_sources':79,'new_indexed_sources':new,'total_indexed_sources':90,'new_lock_evidence':additions,'new_lock_original_exact_tree_paths':mapped,'exact_block_c_h_files':98,'exact_block_all_blob_paths':103,'old_file_evidence_status_counts':r['file_evidence_status_counts'],'new_file_evidence_status_counts':counts,'only_block_file_status_change':{'path':k,'from':row['file_status'],'to':'partial_expression_observation_only','new_math_spans':4,'new_support_spans':1,'kernel_source_replaced':False},'unmapped_original_contents_opened':0,'kernel_source_replaced':0,'linux_coverage_denominator':None,'production_integration':False,'full_linux':'HOLD'}
def main():
    p=argparse.ArgumentParser()
    for arg in ('original','linux-git','output'):p.add_argument('--'+arg,type=Path,required=True)
    a=p.parse_args();out=verify(ROOT,a.original,a.linux_git);controls=[]
    base='validation/native-linux-blk-original-file-inventory-v1-20261224/block-files-01.json'
    paths=[base,out['new_indexed_sources'][0]['source'],out['new_indexed_sources'][0]['receipt'],out['new_lock_evidence'][0]['lock']['path']]
    for q in paths:
        b=(ROOT/q).read_bytes()
        try:verify(ROOT,a.original,a.linux_git,{q:bytes([b[0]^1])+b[1:]})
        except ValueError:controls.append(q)
        else:raise AssertionError(q)
    out['identity_drift_refusals']=controls;out['verifier_sha256']=sha(Path(__file__).read_bytes());out['mapping_sha256']=sha((ROOT/MAP).read_bytes())
    a.output.mkdir(parents=True,exist_ok=True);(a.output/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in out.items() if k not in ('new_indexed_sources','new_lock_evidence','new_lock_original_exact_tree_paths')},sort_keys=True))
if __name__=='__main__':main()
