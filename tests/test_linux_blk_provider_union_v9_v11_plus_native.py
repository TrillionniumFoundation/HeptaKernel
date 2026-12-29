#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary trial composition only, with explicit mutually exclusive variants."""
import argparse,ctypes as C,json,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_provider_union_v9_v11_native as base
import linux_blk_provider_union_v9_v11_smoke as smoke
import linux_blk_provider_union_v9_v11_plus_smoke as extra
ROOT=Path(__file__).resolve().parents[1];MAP='compatibility/native-linux-blk-provider-union-v9-v11-plus-inputs.json'
sha,blob,run,check,syms=base.sha,base.blob,base.run,base.check,base.syms
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','div','div64','wide','load','log','bit','unaligned','ctype','fast'):p.add_argument('--'+k,required=True,type=Path)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();check(sha(comp.read_bytes())==base.PIN,'compiler')
    m=json.loads((ROOT/MAP).read_text());br=(ROOT/m['historical_union_receipt']).read_bytes();check(sha(br)==m['historical_union_receipt_sha256'],'historical union exact receipt');bj=json.loads(br)
    dr=(ROOT/m['inventory_delta_receipt']).read_bytes();check(sha(dr)==m['inventory_delta_sha256'],'increment ledger exact receipt');dj=json.loads(dr)
    for name,pin in m['additional_model_sources'].items():check(sha((ROOT/name).read_bytes())==pin,'new model source pin')
    extern={v.name:v for v in (a.div,a.div64,a.wide,a.load,a.log,a.bit,a.unaligned,a.ctype)}
    _,occ,obj,old_exports,old_edges,_,groups=base.resolve(ROOT,extern)
    check(bj['source_object_occurrences']==occ and bj['typed_edges']==old_edges,'historical union graph')
    oldkey=old_exports['native_linux_get_unaligned_le64_v1'][0];old=obj.pop(oldkey);fast=m['fast_provider'];fraw=a.fast.read_bytes();fkey=fast['object_sha256']
    check(sha(fraw)==fast['source_sha256'] and blob(fraw)==fast['git_blob'],'fast source identity');abi=base.contracts(fraw)
    check(all(abi[('fn',n)]==old['abi'][('fn',n)] for n in old['exports']) and len(old['exports'])==20 and not any(x[0]=='import' for x in abi),'fast typed ABI')
    obj[fkey]={**old,'source':fast['source'],'source_sha256':fast['source_sha256'],'source_git_blob':fast['git_blob'],'object_sha256':fkey,'raw':fraw,'abi':abi,'tag':'trial_fast'}
    original_new={r['source']:r for r in dj['new_indexed_sources']}
    for r in m['new_selected_entries']:
        source=r['source'];check({k:v for k,v in r.items() if k not in ('exports','imports')}==original_new[source],'added candidate ledger pin')
        raw=(ROOT/source).read_bytes();key=r['object_sha256'];check(sha(raw)==r['source_sha256'] and key not in obj,'new source identity')
        rr=(ROOT/r['receipt']).read_bytes();check(sha(rr)==r['receipt_sha256'],'new candidate receipt');j=json.loads(rr);check(j['status']=='PASS' and j[r['object_key']]==key and j[r['source_key']]==r['source_sha256'],'new receipt object')
        ab=base.contracts(raw);check({n for typ,n in ab if typ=='import'}==set(r['imports']) and all(('fn',n) in ab for n in r['exports']),'added typed roster')
        obj[key]={'source':source,'source_sha256':sha(raw),'source_git_blob':blob(raw),'object_sha256':key,'exports':r['exports'],'imports':r['imports'],'external':False,'raw':raw,'abi':ab,'tag':'trial_extension'}
    exports={};edges=[]
    for k,o in obj.items():
        for n in o['exports']:
            check(n not in exports,'different-SHA selected duplicate '+n);exports[n]=(k,o['abi'][('fn',n)])
    for k,o in obj.items():
        for name,num in o['imports'].items():
            provider,ab=exports[name];check(ab==o['abi'][('import',name)],'selected typed mismatch '+name)
            edges.append({'caller_sha256':k,'provider_sha256':provider,'symbol':name,'relocations':num,'parameters':list(ab[0]),'results':list(ab[1]),'effects':list(ab[2])})
    check(len(obj)==57 and len(exports)==125 and sum(e['relocations'] for e in edges)==109,'trial graph roster')
    def validate(paths):
        check(set(paths)==set(obj),'object roster')
        for k,o in obj.items():
            q=paths[k];check(sha(q.read_bytes())==k,'object identity');check(syms(q,'-g','--defined-only')==set(o['exports']) and syms(q,'-u')==set(o['imports']),'symbol roster')
            rel=run(['readelf','-Wr',q]).decode();check(rel.count('R_X86_64_PLT32')==sum(o['imports'].values()) and all(rel.count(n)==c for n,c in o['imports'].items()),'relocation roster')
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[];libs=[];linked=[]
        def link(name,paths):
            so=b/(name+'.so');r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*paths],capture_output=True);return so,r
        for i in range(2):
            paths={}
            for k,o in obj.items():
                q=b/(f'{i}-'+k+'.o');q.write_bytes(run([comp],input=o['raw'],env={'PATH':''}));paths[k]=q
            validate(paths);sets.append(paths);seq=list(paths.values());so,r=link(str(i),seq if i==0 else seq[::-1]);check(r.returncode==0 and not r.stderr,'trial link')
            check(syms(so,'-D','--defined-only')==set(exports) and '(NEEDED)' not in run(['readelf','-Wd',so]).decode(),'linked ABI roster');libs.append(C.CDLL(str(so)));linked.append(sha(so.read_bytes()))
        check(all(sets[0][k].read_bytes()==sets[1][k].read_bytes() for k in obj),'cold object exact')
        regular=b/'excluded-regular.o';regular.write_bytes(run([comp],input=old['raw'],env={'PATH':''}));check(sha(regular.read_bytes())==oldkey,'historical regular object')
        raw=(ROOT/m['excluded_same_symbol_page_source']).read_bytes();check(sha(raw)==m['excluded_same_symbol_page_sha256'],'historical page source');page=b/'excluded-page.o';page.write_bytes(run([comp],input=raw,env={'PATH':''}));check(sha(page.read_bytes())==m['excluded_same_symbol_page_object_sha256'],'historical page object')
        controls=[]
        for role,q,sy in (('regular_plus_fast',regular,'native_linux_get_unaligned_le64_v1'),('old_plus_shift_page',page,'native_linux_blk_sector_page_count_value_v1')):
            _,r=link(role,[*sets[0].values(),q]);check(r.returncode!=0 and b'multiple definition' in r.stderr and sy.encode() in r.stderr,'actual mutually exclusive variant link');controls.append(role)
        for sym in ('native_linux_get_unaligned_le64_v1','native_linux_blk_stat_mean_scalar_v1'):
            key=exports[sym][0];paths=dict(sets[0]);del paths[key];_,r=link('missing-'+sym,paths.values());check(r.returncode!=0 and sym.encode() in r.stderr,'actual missing required provider');controls.append('missing:'+sym)
        wrong=dict(sets[0]);wrong[fkey]=regular
        try:validate(wrong)
        except ValueError:controls.append('same-ABI-unselected-object-identity')
        else:raise AssertionError('unselected object identity')
        history=[smoke.smoke9(libs,groups['v9']),smoke.smoke10(libs),smoke.smoke11(libs),smoke.smoke_scalar(libs)]
        for oldgroup,newgroup in zip(bj['smoke_groups'],history):check(sorted(newgroup[0])==oldgroup['entries'] and newgroup[1]==oldgroup['calls'] and newgroup[2]==oldgroup['transcript_sha256'],'old combined smoke transcript')
        new=extra.smoke_plus(libs);internal={n for n,(k,_) in exports.items() if not obj[k]['external']};oldnames={n for group in history for n in group[0]};check(set(new[0]).isdisjoint(oldnames) and oldnames|set(new[0])==internal,'new direct entry roster')
        out={'status':'PASS','scope':'ordinary copied-value alternate union trial only; no default change','historical_union_commit':m['historical_union_commit'],'historical_union_receipt_sha256':sha(br),'historical_model_smoke_identical':True,'selected_optional_provider':fast,'unselected_regular_object_sha256':oldkey,'selected_optional_page_object_sha256':exports['native_linux_blk_sector_page_count_value_v1'][0],'unselected_old_page_object_sha256':m['excluded_same_symbol_page_object_sha256'],'excluded_local_stat_sources':m['excluded_historical_local_stat_objects'],'compiler_sha256':base.PIN,'exact_selected_objects':len(obj),'exact_selected_exports':len(exports),'typed_edges':edges,'actual_relocations':sum(e['relocations'] for e in edges),'selected_object_roster':[{k:v for k,v in o.items() if k not in ('raw','abi')} for o in obj.values()],'differing_SHA_selected_export_conflicts':0,'actual_link_and_identity_controls':controls,'alternative_provider_typed_abi_export_count':20,'actual_both_cold_sets_identical':True,'linked_image_sha256':linked,'historical_smoke_calls':sum(r[1] for r in history),'new_entry_names':new[0],'new_smoke_calls':new[1],'new_smoke_transcript_sha256':new[2],'new_no_write_or_invalid_refusals':new[3],'total_internal_smoke_entries':len(internal),'total_smoke_entry_calls':sum(r[1] for r in history)+new[1],'historical_full_corpora_replayed':False,'default_changed':False,'production_integration':False,'live_block_devices_accessed':0,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v for k,v in out.items() if k not in ('typed_edges','selected_object_roster')},sort_keys=True))
if __name__=='__main__':main()
