#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Small, separate post-v9 ordinary copied-value typed ELF extension."""
import argparse,ctypes as C,hashlib as H,json,random,struct,subprocess as S,tempfile
from pathlib import Path
import test_linux_blk_geometry_values_v1_native as geo
import test_linux_blk_efi_crc_v1_native as crc
import test_linux_blk_iolatency_average_v1_native as avg
import test_linux_blk_atomic_geometry_v1_native as atomic
import test_linux_blk_byte_allowance_v1_native as allowance
import test_linux_blk_zone_values_v1_native as zone
import test_linux_blk_amiga_checksum_v1_native as words
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-blk-provider-extension-v10.json'
U32,U64=(1<<32)-1,(1<<64)-1
sha=lambda b:H.sha256(b).hexdigest()
run=geo.run
def check(ok,reason):
    if not ok:raise ValueError(reason)
def sym(path,*args):
    return {x.split()[-1] for x in run(['nm',*args,path]).decode().splitlines()}
def validate(entries,paths):
    check(set(paths)=={x['object_id'] for x in entries},'roster')
    exports={}
    for e in entries:
        for name in e['exports']:
            check(name not in exports,'duplicate export');exports[name]=e['object_id']
    for e in entries:
        q=paths[e['object_id']]
        check(sha(q.read_bytes())==e['object_sha256'],'object identity')
        check(sym(q,'-g','--defined-only')==set(e['exports']),'export identity')
        check(sym(q,'-u')==set(e['imports']),'import identity')
        rel=run(['readelf','-Wr',q]).decode()
        check(rel.count('R_X86_64_PLT32')==sum(e['imports'].values()),'relocations')
        for k,n in e['imports'].items():check(k in exports and rel.count(k)==n,'provider symbol')
    return exports
def main():
    p=argparse.ArgumentParser()
    for k in ('compiler','build','div64','load','log','bit','wide','unaligned'):p.add_argument('--'+k,type=Path,required=True)
    a=p.parse_args();lock=json.loads(LOCK.read_text());entries=lock['entries'];comp=a.compiler.resolve()
    check(sha(comp.read_bytes())==geo.PIN==lock['compiler_sha256'],'compiler')
    sources={}
    for e in entries:
        path=getattr(a,e['external_provider']) if 'external_provider' in e else ROOT/e['source'];raw=path.read_bytes()
        check(sha(raw)==e['source_sha256'],'source SHA')
        if 'external_provider' in e:check(H.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==e['git_blob'],'provider blob')
        sources[e['object_id']]=raw
    a.build.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.build.resolve()) as tmp:
        b=Path(tmp);sets=[]
        for round in range(2):
            paths={}
            for key,raw in sources.items():
                obj=b/(str(round)+'-'+key+'.o');obj.write_bytes(run([comp],input=raw,env={'PATH':''}));paths[key]=obj
            exports=validate(entries,paths);sets.append(paths)
        assert all(sets[0][k].read_bytes()==sets[1][k].read_bytes() for k in sources)
        controls=[];missing=[]
        for name,key in exports.items():
            consumers=[e['object_id'] for e in entries if name in e['imports']]
            if not consumers:continue
            paths={k:v for k,v in sets[0].items() if k!=key}
            if key not in {x['provider'] for x in missing}:
                r=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',b/'missing.so',*paths.values()],capture_output=True)
                assert r.returncode!=0 and name.encode() in r.stderr
                missing.append({'provider':key,'symbol':name,'consumers_of_witness_symbol':consumers,'all_provider_consumers':sorted({e['object_id'] for e in entries for imported in e['imports'] if exports[imported]==key})})
                try:validate(entries,paths)
                except ValueError:controls.append('missing:'+key)
                else:raise AssertionError(key)
                d=dict(sets[0]);d[key]=next(v for k,v in d.items() if k!=key)
                try:validate(entries,d)
                except ValueError:controls.append('wrong-object:'+key)
                else:raise AssertionError(key)
        # Independently qualified object identity refuses a compiled same-symbol semantic mutation.
        key='linux_blk_zone_no_math_scalar_v1';raw=sources[key];needle=b'narrow:u64 = bit.and(wide,mask)';assert raw.count(needle)==1
        mutant=b/'bad.o';mutant.write_bytes(run([comp],input=raw.replace(needle,b'narrow:u64 = bit.or(wide,mask)'),env={'PATH':''}))
        assert sym(mutant,'-g','--defined-only')==set(next(e['exports'] for e in entries if e['object_id']==key))
        d=dict(sets[0]);d[key]=mutant
        try:validate(entries,d)
        except ValueError:controls.append('same-symbol-wrong-zone')
        else:raise AssertionError(key)
        funcs=[];paths=[]
        pairs=[(crc,'native_linux_blk_efi_crc_v1'),(avg,'native_linux_blk_iolatency_average_v1'),(atomic,'native_linux_blk_atomic_geometry_direct_v1'),(allowance,'native_linux_blk_byte_allowance_direct_v1'),(zone,'native_linux_blk_zone_math_direct_values_v1'),(words,'native_linux_blk_amiga_checksum_direct_v1')]
        for i,objects in enumerate(sets):
            seq=list(objects.values());so=b/('set'+str(i)+'.so')
            run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*(seq if i==0 else seq[::-1])])
            assert sym(so,'-D','--defined-only')==set(exports) and '(NEEDED)' not in run(['readelf','-Wd',so]).decode()
            dll=C.CDLL(str(so));fset=[]
            for _,name in pairs:
                f=getattr(dll,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fset.append(f)
            funcs.append(fset);paths.append(so)
        rng=random.Random(0xC10E10);digest=H.sha256();calls=0;rows=1000
        for i in range(rows):
            cr=(rng.randrange(1<<32),rng.randbytes(i%67))
            ar=(i%2,(i%8)*avg.BUCKET,rng.randrange(1<<64),rng.randrange(1<<64))
            at=(rng.randrange(257,1<<32),*(rng.randrange(1<<32) for _ in range(4)))
            ba=(rng.randrange(1,1<<rng.randrange(1,65)),rng.randrange(1,1<<rng.randrange(1,65)),rng.choice(allowance.HZ))
            zr=(rng.randrange(1<<64),rng.randrange(1,1<<32),rng.randrange(1<<64),rng.randrange(1<<32),rng.randrange(1<<32),rng.randrange(1<<32),i%2)
            wr=rng.randbytes((i%128)*4)
            for ix,((m,name),row) in enumerate(zip(pairs,(cr,ar,at,ba,zr,wr))):
                expected=m.model(row) if m is words else m.model(*row)
                assert expected is not None
                for fs in funcs:
                    assert m.call(fs[ix],row,skew=i%8)==(0,expected),(name,row)
                    calls+=1
                for value in (row if isinstance(row,tuple) else (row,)) + (expected if isinstance(expected,tuple) else (expected,)):
                    digest.update(struct.pack('<Q',len(value))+value if isinstance(value,bytes) else struct.pack('<Q',value))
        # Arbitrary non-profile HZ from initial smoke is intentionally refused,
        # not silently sent into a model that assumes physical config.
        invalid_hz=(10295575701565071817,17479345013083993632,11387107431162477938)
        assert all(allowance.call(fs[3],invalid_hz)==(allowance.ERR,None) for fs in funcs)
        receipt={'invalid_hz_no_write_refusals':2,'status':'PASS','scope':'post-v9 ordinary copied-value extension only, no combined v9 replay','compiler_sha256':geo.PIN,'lock_sha256':sha(LOCK.read_bytes()),'exact_objects':len(entries),'exact_exports':len(exports),'actual_direct_relocations':sum(sum(e['imports'].values()) for e in entries),'cold_object_sets_identical':True,'missing_provider_link_controls':missing,'prelink_controls':controls,'smoke_rows_per_caller':rows,'actual_linked_buffer_calls':calls,'forward_link_sha256':sha(paths[0].read_bytes()),'reverse_link_sha256':sha(paths[1].read_bytes()),'transcript_sha256':digest.hexdigest(),'production_integration':False,'live_block_devices_accessed':0}
    (a.build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
