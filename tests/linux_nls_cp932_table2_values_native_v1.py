#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fixed bound-two CP932 anonymous supplied table projection, not static data ABI or NLS registry."""
from linux_string_native_v1 import C,P,U,MASK,INVALID,ROOT,COMPILER_SHA,sha,run,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
import linux_nls_cp932_finite_native_v1 as prior
import linux_nls_cp932_finite_generate_v1 as gen
import linux_priority_arrays_stack_v1 as stack
import argparse,hashlib,json,struct,tempfile,os,shutil,subprocess,collections,re
from pathlib import Path
SRC=ROOT/'src/linux_nls_cp932_table2_values_v1.hepta';FIX=ROOT/'tests/fixtures/linux_nls_cp932_table2_v1'
S='0d44da7d042bd12fa2f4deed4ea09900cbd631dc5c49ddd3943d87d43fd82c0a';O='1991b7b0af329d1ac19374924e43b56f760bddc079400f47efbc2362a7ed6229'
SIZE=262144
POISONS=(b'\xa5\x5a',b'\x5a\xa5')
def original_records(ref,kind):
    table=bytearray();classes=collections.Counter()
    z=C.create_string_buffer(10);p=C.addressof(z)+4
    inp=C.create_string_buffer(2)
    for v in range(65536):
        values=[]
        if kind=='decode':C.memmove(inp,v.to_bytes(2,'big'),2)
        for po in POISONS:
            C.memmove(z,b'X'*4+po+b'Y'*4,10)
            rc=ref['uni2char'](v,p,2) if kind=='encode' else ref['char2uni'](inp,2,p)
            got=z.raw;assert got[:4]==b'X'*4 and got[6:]==b'Y'*4
            values.append((rc,got[4:6]))
        assert values[0][0]==values[1][0] and values[0][0] in (1,2,-22)
        mask=0;out=[0,0]
        for i in range(2):
            if values[0][1][i]==values[1][1][i]:mask|=1<<i;out[i]=values[0][1][i]
            else:assert [x[1][i] for x in values]==[a[i] for a in POISONS]
        rc=values[0][0];assert (rc,mask) in ({(1,1),(2,3),(-22,0),(-22,3)} if kind=='encode' else {(1,3),(2,3),(-22,0),(-22,3)})
        table+=bytes((rc&255,mask,*out));classes[str(rc)+':'+str(mask)]+=1
    assert len(table)==SIZE
    return bytes(table),dict(classes)
def fixture_paths(kind):
    return [FIX/f'{kind}-{i:02d}.bin' for i in range(4)]
def shards(kind,table,write):
    data=[]
    for i,p in enumerate(fixture_paths(kind)):
        q=table[i*65536:(i+1)*65536]
        if write:p.write_bytes(q)
        assert p.read_bytes()==q;data.append(dict(path=str(p.relative_to(ROOT)),bytes=len(q),sha256=sha(q),git_blob=hashlib.sha1(b'blob '+str(len(q)).encode()+b'\0'+q).hexdigest()))
    return data
def replay_rec(rec,poison):
    rc=rec[0] if rec[0]<128 else (rec[0]-256)&MASK
    return rc,bytes(rec[i+2] if rec[1]&(1<<i) else poison[i] for i in range(2))
def reset(z,po):
    C.memmove(z.pointer,po,2);i=z.pointer-z.start;z.before=z.before[:i]+po+z.before[i+2:]
def main():
    p=argparse.ArgumentParser()
    for x in ('linux','compiler','report'):p.add_argument('--'+x,type=Path,required=True)
    p.add_argument('--write-tables',action='store_true');a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+12*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    raw=gen.original(a.linux);src=SRC.read_bytes();assert sha(src)==S
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);(d/'c').mkdir();_,_,tu=prior.cbuild(d/'c',raw);tables={};classes={};manifest={};orig_profiles=[]
        # Prior already-qualified C harness generated the same original TU. Compile
        # that exact TU from its relative cwd to avoid sanitizer absolute temp paths.
        assert sha((d/'c'/'original.c').read_bytes())==tu
        refs=[];profiles=[]
        for opt,ub in (('-O0',False),('-O2',False),('-O2',True)):
            name='canonical'+str(len(refs))+'.so';flags=['-fsanitize=undefined','-fno-sanitize-recover=undefined'] if ub else []
            run('cc','-shared','-fPIC',opt,*flags,'original.c','-o',name,cwd=d/'c')
            so=d/'c'/name;lib=C.CDLL(str(so));e=lib.wrapped_uni2char;de=lib.wrapped_char2uni
            e.argtypes=[C.c_uint16,P,C.c_int];e.restype=C.c_int;de.argtypes=[P,C.c_int,P];de.restype=C.c_int
            refs.append({'uni2char':e,'char2uni':de});profiles.append(dict(opt=opt,ubsan=ub,sha256=sha(so.read_bytes())))
        for i,ref in enumerate(refs):
            for kind in ('encode','decode'):
                t,cl=original_records(ref,kind)
                if i==0:
                    tables[kind]=t;classes[kind]=cl;manifest[kind]=shards(kind,t,a.write_tables)
                else:assert tables[kind]==t and classes[kind]==cl
                orig_profiles.append(dict(profile=profiles[i],kind=kind,table_sha256=sha(t),result_write_classes=cl,actual_original_calls=2*65536))
        assert sum(classes['encode'][k] for k in ('1:1','2:3','-22:0','-22:3'))==65536
        roster=[dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O)];(d/'h').mkdir();fs,g=build_graph(comp,roster,d/'h',2,0)
        enc=fs['native_linux_nls_cp932_table2_encode_v1'];dec=fs['native_linux_nls_cp932_table2_decode_v1'];digest=hashlib.sha256();calls=0
        for kind,table in tables.items():
            q=Guard(table,True);outguards=[WriteGuard(POISONS[0],False),WriteGuard(POISONS[0],True)]
            try:
                for v in range(65536):
                    rec=table[4*v:4*v+4]
                    ip=Guard(v.to_bytes(2,'big'),bool(v&1)) if kind=='decode' else None
                    try:
                        for po in POISONS:
                            z=outguards[v&1];reset(z,po);want,expect=replay_rec(rec,po)
                            got=enc(z.pointer,2,q.pointer,SIZE,v) if kind=='encode' else dec(ip.pointer,2,z.pointer,2,q.pointer,SIZE)
                            assert got==want,(kind,v,got,want);z.check(expect);calls+=1
                            digest.update(struct.pack('<QH',got,v)+expect)
                    finally:
                        if ip:ip.close()
            finally:
                q.close()
                for z in outguards:z.close()
        invalid=0;mutated_row_no_write=0
        for kind,table in tables.items():
            q=Guard(table,True);z=WriteGuard(b'XY',True);inp=Guard(b'\x82\xa0',True)
            try:
                for length,outlen,ilen,v in [(SIZE-1,2,2,0x3042),(SIZE+1,2,2,0x3042),(SIZE,1,2,0x3042),(SIZE,3,2,0x3042),(SIZE,2,1,0x3042),(SIZE,2,3,0x3042),(SIZE,2,2,65536)]:
                    if kind=='encode' and ilen!=2:continue
                    if kind=='decode' and v==65536:continue
                    got=enc(z.pointer,outlen,q.pointer,length,v) if kind=='encode' else dec(inp.pointer,ilen,z.pointer,outlen,q.pointer,length)
                    assert got==INVALID;z.check(z.data);invalid+=1
                # Structurally malformed records are refused before any writes.
                key=0x3042 if kind=='encode' else 0x82a0
                for badrec in (bytes([0,3,1,1]),bytes([2,2,1,1]),bytes([234,0,1,0])):
                    bad=bytearray(table);bad[4*key:4*key+4]=badrec;t=Guard(bytes(bad),True)
                    try:
                        got=enc(z.pointer,2,t.pointer,SIZE,key) if kind=='encode' else dec(inp.pointer,2,z.pointer,2,t.pointer,SIZE)
                        assert got==INVALID;z.check(z.data);mutated_row_no_write+=1
                    finally:t.close()
            finally:inp.close();z.close();q.close()
        # Real wrong key shift with exact immutable anonymous table.
        needle=b'k_eight:u64 = const() {"value":8}';assert src.count(needle)==1
        (d/'wrong').mkdir();wf,wg=build_graph(comp,roster,d/'wrong',2,0,{SRC.stem:src.replace(needle,b'k_eight:u64 = const() {"value":0}')})
        q=Guard(tables['decode'],True);ip=Guard(b'\x82\xa0',True);z=WriteGuard(b'XY',True)
        try:
            wrong=wf['native_linux_nls_cp932_table2_decode_v1'](ip.pointer,2,z.pointer,2,q.pointer,SIZE);want,expected=replay_rec(tables['decode'][4*0x82a0:4*0x82a0+4],b'XY')
            actual=C.string_at(z.pointer,2);assert (wrong,actual)!=(want,expected);z.check(actual)
        finally:q.close();ip.close();z.close()
        so=d/'h'/'ordinary-lib.so';stack.NAMES={'native_linux_nls_cp932_table2_encode_v1','native_linux_nls_cp932_table2_decode_v1'}
        try:st=stack.analyze(so,3)
        except AssertionError as e:st={'status':'HOLD_STRICT_DECODER_REFUSAL','reason':str(e)}
        (d/'encode.bin').write_bytes(tables['encode']);(d/'decode.bin').write_bytes(tables['decode'])
        guard=d/'guard';run('cc','-O2','-pthread',str(FIX/'guard.c'),'-ldl','-o',str(guard),cwd=d)
        proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(guard),str(so)],capture_output=True,timeout=10)
        guarded=json.loads(proc.stdout) if proc.returncode==0 else dict(status='HOLD_ACTUAL_GUARD_FAILURE',exit=proc.returncode,stderr=proc.stderr.decode(errors='replace')[-500:])
        if proc.returncode==0:assert guarded=={'status':'PASS','actual_calls':9,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':6}
        report=dict(status='PASS_VALUE_SCOPE',source_sha256=S,object_sha256=O,compiler_sha256=COMPILER_SHA,original_linux_revision=gen.REV,original_whole_git_blob=gen.BLOB,original_whole_sha256=gen.SHA,original_C_TU_sha256=tu,original_C_profiles=orig_profiles,table_identity={kind:sha(t) for kind,t in tables.items()},table_shards=manifest,original_write_return_classes=classes,original_C_actual_calls=sum(x['actual_original_calls'] for x in orig_profiles),native_actual_calls=calls,all_encode_u16_values=65536,all_decode_two_byte_pairs=65536,invalid_adapter_rows=invalid,invalid_record_no_write=mutated_row_no_write,compiled_wrong_key_graph=wg,graph=g,static_stack=st,actual_guard=guarded,guard_source_sha256=sha((FIX/'guard.c').read_bytes()),initial_build_identity_history='Initial two cold exact semantic reports differed solely in prior harness absolute-source UBSan ELF SHA d12f9aaa066f092f7a002d3f8dddc5559b99b241c6b343cc60628169d4d178b8 versus b52c9248005d597633f7d3b81d7a24b7c4d2cd6dbef66554c94537641973f6a4. Same original TU, relative-cwd compile for all three profiles, no source semantics change.',initial_harness_history='First full semantic run reached actual wrong-key witness then guard-close refused changed output because expected wrong bytes had not been accepted into guard bookkeeping. Fixed only negative observation bookkeeping and replayed full original and native corpus.',result_stream_sha256=digest.hexdigest(),scope='Only strict bound-two anonymous CP932 codepoint or two byte value with explicit caller-supplied read-only table exact length, two output bytes. Table identity host verifies each exact public original-C generated shard and combined image; HIA does not authenticate arbitrary structurally valid rows. Exact original C outcomes and two distinct poison patterns prove write masks even errors. No actual path, filesystem, registry, permissions, state, static OBJECT replacement or production; old finite other-bound profile retained independently.',full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print('original',report['original_C_actual_calls'],'native',calls,'classes',classes)
if __name__=='__main__':main()
