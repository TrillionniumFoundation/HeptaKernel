#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact historical v9/v10/v11 copied-value union; no actual kernel operations."""
import argparse,ctypes as C,hashlib as H,json,re,subprocess as S,tempfile
from pathlib import Path
import linux_blk_provider_union_v9_v11_smoke as smoke
ROOT=Path(__file__).resolve().parents[1];MAP='compatibility/native-linux-blk-provider-union-v9-v11-inputs.json';PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(b):return H.sha256(b).hexdigest()
def blob(b):return H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def check(p,msg):
    if not p:raise ValueError(msg)
def run(cmd,**kw):return S.run(cmd,check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def syms(p,*args):return {l.split()[-1] for l in run(['nm',*args,p]).decode().splitlines() if l.strip()}
def contracts(raw):
    result={}
    for m in re.finditer(r'^(fn|import)\s+(\w+)\(([^)]*)\)\s*->\s*\(([^)]*)\)\s*effects\(([^)]*)\)',raw.decode(),re.M):
        mode,name,p,r,e=m.groups()
        def split(v):return tuple(x.strip() for x in v.split(',') if x.strip())
        result[(mode,name)]=(tuple(x.split(':')[-1].strip() for x in split(p)),split(r),tuple(sorted(split(e))))
    return result
def resolve(root,external,override=None):
    mp=json.loads((root/MAP).read_text());occurrences=[];groups={};objects={};exports={};edges=[];aliases={}
    for name,pin in mp['historical_model_and_test_files'].items():
        raw=(root/name).read_bytes();check(sha(raw)==pin['sha256'] and blob(raw)==pin['git_blob'],'historical model/test identity '+name)
    for lock in mp['inputs']:
        raw=(root/lock['manifest']).read_bytes();check(sha(raw)==lock['manifest_sha256'],'historical manifest')
        check(sha((root/lock['historical_test']).read_bytes())==lock['historical_test_sha256'],'historical test')
        j=json.loads(raw);check(j['compiler_sha256']==PIN,'historical compiler')
        groups[lock['tag']]=j['entries']
        for e in j['entries']:
            key=e['object_sha256'];src=(external[Path(e['source']).name] if 'external_provider' in e else root/e['source']).read_bytes()
            check(sha(src)==e['source_sha256'],'source identity '+e['source'])
            if 'git_blob' in e:check(blob(src)==e['git_blob'],'external blob')
            abi=contracts(src)
            row={'tag':lock['tag'],'object_id':e['object_id'],'source':e['source'],'source_sha256':sha(src),'source_git_blob':blob(src),'object_sha256':key,'exports':e['exports'],'imports':e['imports'],'external':'external_provider' in e}
            check(all(('fn',n) in abi for n in e['exports']) and {n for mode,n in abi if mode=='import'}==set(e['imports']),'manifest/typed symbol roster')
            occurrences.append(row);aliases.setdefault(key,[]).append({'tag':lock['tag'],'object_id':e['object_id']})
            if key in objects:
                o=objects[key];check(o['raw']==src and o['exports']==e['exports'] and o['imports']==e['imports'] and o['external']==row['external'],'same-object differing metadata')
            else:objects[key]={**row,'raw':src,'abi':abi}
    for key,o in objects.items():
        for n in o['exports']:
            check(n not in exports,'different-object export conflict '+n);exports[n]=(key,o['abi'][('fn',n)])
    if override:
        k,n=override;o=objects[k];o['abi'][('import',n)]=((),(),())
    for key,o in objects.items():
        for n,count in o['imports'].items():
            check(n in exports,'unresolved import '+n);provider,abi=exports[n]
            check(o['abi'][('import',n)]==abi,'typed import/export mismatch '+n)
            edges.append({'caller_sha256':key,'provider_sha256':provider,'symbol':n,'relocations':count,'parameters':list(abi[0]),'results':list(abi[1]),'effects':list(abi[2])})
    check(len(occurrences)==53 and len(objects)==48 and len(exports)==113,'union cardinality')
    return mp,occurrences,objects,exports,edges,aliases,groups
def main():
    p=argparse.ArgumentParser()
    for a in ('compiler','build','div','div64','wide','load','log','bit','unaligned','ctype'):p.add_argument('--'+a,type=Path,required=True)
    a=p.parse_args();a.build.mkdir(parents=True,exist_ok=True);comp=a.compiler.resolve();check(sha(comp.read_bytes())==PIN,'compiler identity')
    external={v.name:v for v in (a.div,a.div64,a.wide,a.load,a.log,a.bit,a.unaligned,a.ctype)}
    mp,occ,obj,exports,edges,alias,groups=resolve(ROOT,external)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as t:
        b=Path(t);sets=[]
        def validate(paths):
            check(set(paths)==set(obj),'object roster')
            for k,o in obj.items():
                q=paths[k];check(sha(q.read_bytes())==k,'object identity '+o['source'])
                check(syms(q,'-g','--defined-only')==set(o['exports']),'ELF export identity')
                check(syms(q,'-u')==set(o['imports']),'ELF import identity')
                rel=run(['readelf','-Wr',q]).decode()
                check(rel.count('R_X86_64_PLT32')==sum(o['imports'].values()) and all(rel.count(n)==c for n,c in o['imports'].items()),'ELF relocation identity')
        for i in range(2):
            paths={}
            for k,o in obj.items():
                q=b/(f'{i}-'+k+'.o');q.write_bytes(run([comp],input=o['raw'],env={'PATH':''}));paths[k]=q
            validate(paths);sets.append(paths)
        check(all(sets[0][k].read_bytes()==sets[1][k].read_bytes() for k in obj),'cold object identity')
        controls=[]
        def refuse(name,paths):
            try:validate(paths)
            except ValueError:controls.append(name)
            else:raise AssertionError(name)
        def link(name,paths):
            so=b/(name+'.so');r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*paths],capture_output=True);return so,r
        libs=[];linked=[]
        for i,paths in enumerate(sets):
            seq=list(paths.values());so,r=link(str(i),seq if i==0 else seq[::-1])
            check(r.returncode==0 and not r.stderr,'union link')
            check(syms(so,'-D','--defined-only')==set(exports) and '(NEEDED)' not in run(['readelf','-Wd',so]).decode(),'union dynamic roster')
            libs.append(C.CDLL(str(so)));linked.append(sha(so.read_bytes()))
        missing=[]
        for symbol in ('native_linux_div_u64_scalar_v1','native_linux_div64_u64_scalar_v1','native_linux_get_unaligned_be32_v1'):
            key=exports[symbol][0];paths=dict(sets[0]);del paths[key]
            _,r=link('missing-'+symbol,paths.values());check(r.returncode!=0 and symbol.encode() in r.stderr,'actual missing shared provider');missing.append(symbol);refuse('missing:'+symbol,paths)
        key=exports['native_linux_div_u64_scalar_v1'][0]
        _,r=link('duplicate-exact',[*sets[0].values(),sets[0][key]])
        check(r.returncode!=0 and b'multiple definition' in r.stderr and b'native_linux_div_u64_scalar_v1' in r.stderr,'actual duplicate identity')
        bad=b/'bad.o';raw=obj[key]['raw'];needle=b'q:u64 = int.div.checked(dividend,d)';check(raw.count(needle)>=1,'mutant anchor')
        bad.write_bytes(run([comp],input=raw.replace(needle,b'q:u64 = int.add.wrap(dividend,d)',1),env={'PATH':''}))
        check(syms(bad,'-g','--defined-only')==set(obj[key]['exports']),'same-symbol different object control')
        d=dict(sets[0]);d[key]=bad;refuse('same-symbol-wrong-object',d)
        e=next(e for e in edges if e['symbol']=='native_linux_div_u64_scalar_v1')
        try:resolve(ROOT,external,(e['caller_sha256'],e['symbol']))
        except ValueError as err:check('typed import/export mismatch' in str(err),'typed mismatch control');controls.append('typed-import-drift')
        else:raise AssertionError('typed mismatch')
        rows=[smoke.smoke9(libs,groups['v9']),smoke.smoke10(libs),smoke.smoke11(libs),smoke.smoke_scalar(libs)]
        exercised={n for names,_,_ in rows for n in names}
        internal={n for n,(k,_) in exports.items() if not obj[k]['external']}
        check(exercised==internal,'all internal exported entries smoke')
        result={'status':'PASS','scope':'exact ordinary historical copied-value union only; eight synthetic rows per internal entry','compiler_sha256':PIN,'input_manifests':mp['inputs'],'object_occurrences':len(occ),'unique_objects':len(obj),'exact_aliases':{k:v for k,v in alias.items() if len(v)>1},'different_sha_export_conflicts':0,'variant_substitution':False,'unique_exports':len(exports),'actual_relocations':sum(e['relocations'] for e in edges),'typed_import_edges':len(edges),'source_object_occurrences':occ,'typed_edges':edges,'both_cold_sets_identical':True,'linked_image_sha256':linked,'actual_missing_provider_link_refusals':missing,'actual_duplicate_object_link_refused':True,'prelink_identity_and_type_refusals':controls,'internal_export_smoke_count':len(exercised),'external_export_count':len(exports)-len(exercised),'external_export_all_direct_smoke_claim':False,'native_smoke_calls':sum(n for _,n,_ in rows),'smoke_groups':[{'group':g,'entries':sorted(names),'calls':n,'transcript_sha256':d} for g,(names,n,d) in zip(('v9','v10','v11','internal_scalar'),rows)],'historical_full_corpora_replayed':False,'live_block_devices_accessed':0,'production_integration':False,'full_linux':'HOLD'}
    (a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ('source_object_occurrences','typed_edges','smoke_groups')},sort_keys=True))
if __name__=='__main__':main()
