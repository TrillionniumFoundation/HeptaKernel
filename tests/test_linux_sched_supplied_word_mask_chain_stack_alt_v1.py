#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One fixed scratch-read alternative for the already qualified numerical graph."""
import argparse,json,subprocess,re,struct,importlib.util
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,blob,run,PIN,MAX,ERR
from test_linux_sched_loadavg_decimal_values_v1_native import compile_hia
from test_linux_sched_pelt_update_clock_values_lp64_v1_native import linked
from test_linux_sched_supplied_word_mask_chain_v1_native import ROOT,N,WORD,ZERO,COUNT,SCAN,UA,LOCK,HOST,IMP,WORD_IMP,ZERO_IMP,COUNT_IMP,model,cases,native,call,guard_rows
from test_linux_sched_supplied_crc64_stack_v1 import names_count
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-mask-chain-v1-20261224/receipt.json'
ALTS=ROOT/'validation/native-linux-sched-supplied-word-stack-alt-v1-20261224/receipt.json'
def static(so,sources):
    names,count=names_count(sources)
    try:return analyze(so,count,names)
    except AssertionError as e:return {'status':'HOLD','reason':str(e)}
def main():
    p=argparse.ArgumentParser()
    for n in ('compiler','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());co=a.compiler.resolve();assert sha(co.read_bytes())==PIN
    lock=json.loads(LOCK.read_text());pr=json.loads(PRIOR.read_text());ar=json.loads(ALTS.read_text());assert pr['status']=='HOLD' and ar['status']=='PASS'
    amap={r['group']:r for r in ar['results']};slug={WORD:'word-zero-masks',ZERO:'zero-bytemask',COUNT:'word-byte-count-mask'}
    old=(ROOT/'src'/(N+'.hepta')).read_bytes();alt=(ROOT/'src'/(N.replace('_v1','_stack_alt_v1')+'.hepta')).read_bytes();assert sha(old)==pr['source_sha256']
    spec=importlib.util.spec_from_file_location('author',ROOT/'tools/author_linux_sched_supplied_word_mask_chain_alt_v1.py');author=importlib.util.module_from_spec(spec);spec.loader.exec_module(author);assert alt==author.generate(old)
    raw={};oldobj={};altobj={};altsrc={}
    altimp={k:v for k,v in IMP.items() if k!='native_linux_get_unaligned_le64_v1'}
    for n,x,imp,digest,store in [('old-chain',old,IMP,pr['native_object_sha256'],oldobj),('alt-chain',alt,altimp,None,altobj)]:
        pp=[compile_hia(co,x,b,n+'-'+k,imp) for k in ('a','b')];assert pp[0].read_bytes()==pp[1].read_bytes()
        if digest:assert sha(pp[0].read_bytes())==digest
        store['chain']=pp
    for path,imp in [(WORD,WORD_IMP),(ZERO,ZERO_IMP),(COUNT,COUNT_IMP),(SCAN,{}),(UA,{})]:
        raw[path]=x=((ROOT if path in slug else root)/path).read_bytes();d=lock['paths'][path]
        assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
        pp=[compile_hia(co,x,b,'old-'+Path(path).stem+'-'+k,imp) for k in ('a','b')];assert pp[0].read_bytes()==pp[1].read_bytes() and sha(pp[0].read_bytes())==pr['provider_objects'][path]
        oldobj[path]=pp
        if path in slug:
            asrc=altsrc[path]=(ROOT/path.replace('_v1.hepta','_stack_alt_v1.hepta')).read_bytes();history=amap[slug[path]];assert sha(asrc)==history['alt_source_sha256']
            aimp={k:v for k,v in imp.items() if k!='native_linux_put_unaligned_le64_v1'}
            oo=[compile_hia(co,asrc,b,'alt-'+Path(path).stem+'-'+k,aimp) for k in ('a','b')];assert oo[0].read_bytes()==oo[1].read_bytes() and sha(oo[0].read_bytes())==history['alt_object_sha256']
            altobj[path]=oo
        if path==SCAN:altobj[path]=pp;altsrc[path]=x
    oldpaths=['chain',WORD,ZERO,COUNT,SCAN,UA];altpaths=['chain',WORD,ZERO,COUNT,SCAN]
    oldlibs=[linked([oldobj[k][0] for k in oldpaths],b,'old-a'),linked([oldobj[k][1] for k in oldpaths[::-1]],b,'old-b')]
    newlibs=[linked([altobj[k][0] for k in altpaths],b,'alt-a'),linked([altobj[k][1] for k in altpaths[::-1]],b,'alt-b')]
    oldfs=[native(s) for s in oldlibs];altfs=[native(s) for s in newlibs];ct=absent=0;digests={}
    for width in (32,64):
        rr=cases(width)
        for be in (False,True):
            mode=int(width==64)+2*be;want=[model(x,mode) for x in rr];ct+=len(rr);absent+=sum(v[0]==1 for v in want)
            expected=struct.pack('<'+'Q'*7*len(rr),*(z for rc,w,v in want for z in (*w,0 if v is None else v,0 if v is None else v)))
            key=f'{"BE" if be else "LE"}-{width}';assert sha(expected)==pr['groups'][key]['transcript_sha256'];digests[key]=sha(expected)
            for j,(x,v) in enumerate(zip(rr,want)):
                for f in oldfs+altfs:
                    for route in (0,4):assert call(f,x,mode|route,j%8)==v
    refusal=0
    for f in altfs:
        for m in (0,2,4,6):
            for x in (1<<32,MAX):assert call(f,x,m)==(ERR,None,None);refusal+=1
        for m in (8,9,MAX):assert call(f,0,m)==(ERR,None,None);refusal+=1
        for sl,ol in ((0,8),(39,8),(41,8),(MAX,8),(40,0),(40,7),(40,9),(40,MAX)):
            assert f(0,0,None,sl,None,ol)==ERR;refusal+=1;assert call(f,0,0,sl=sl,ol=ol)==(ERR,None,None);refusal+=1
    for miss,sym in [(WORD,'native_linux_sched_supplied_word_zero_masks_v1'),(ZERO,'native_linux_sched_supplied_zero_bytemask_v1'),(COUNT,'native_linux_sched_supplied_word_byte_count_mask_v1'),(SCAN,'native_linux_fls64_nonzero_v1')]:
        p0=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/('missing-'+Path(miss).stem+'.so')),*[str(altobj[x][0]) for x in altpaths if x!=miss]],capture_output=True);assert p0.returncode and sym.encode() in p0.stderr
    dup=subprocess.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'duplicate.so'),str(oldobj['chain'][0]),*[str(altobj[x][0]) for x in altpaths],str(oldobj[UA][0])],capture_output=True);assert dup.returncode and b'multiple definition' in dup.stderr
    muts=[]
    for tag,oldpart,newpart,x,m in [('wrong-offset',b'o24:usize = const() {"value":24}',b'o24:usize = const() {"value":32}',0x11220033,0),('read-byte-shift',b'eight_b:u64 = const() {"value":8}',b'eight_b:u64 = const() {"value":7}',0x11003344,0)]:
        ms=alt.replace(oldpart,newpart);assert ms!=alt;mo=compile_hia(co,ms,b,tag,altimp);f=native(linked([mo,*[altobj[x][0] for x in altpaths[1:]]],b,tag))
        try:observed=call(f,x,m)
        except AssertionError:observed=None
        assert observed!=model(x,m&3);muts.append(tag)
    # Unchanged old caller + new standalone object choices remains opcode HOLD.
    rebound=b/'rebound.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',rebound,oldobj['chain'][0],*[altobj[x][0] for x in altpaths[1:]],oldobj[UA][0]])
    rbstatic=static(rebound,[old,*[altsrc[x] for x in altpaths[1:]],raw[UA]]);assert rbstatic['status']=='HOLD' and 'jae' in rbstatic['reason'] and 'jbe' in rbstatic['reason']
    rows,gheader=guard_rows(b);guards=[]
    for k in ('a','b'):
        so=b/f'alt-{k}.so';st=static(so,[alt,*[altsrc[x] for x in altpaths[1:]]])
        exe=b/f'guard-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),HOST,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
        pp=subprocess.run([str(exe)],capture_output=True,timeout=30)
        if pp.returncode:actual={'status':'ACTUAL_HOST_GUARD_HOLD','exit':pp.returncode,'stderr':pp.stderr.decode(errors='replace')}
        else:actual=json.loads(pp.stdout);assert actual=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':len(rows),'stack_guard_faults':2}
        gate=st.get('entries',{}).get('native_'+N,{}).get('old_16KiB_engineering_bound_pass',False)
        guards.append(dict(link=k,static=st,old_engineering_gate_pass=gate,actual_guard=actual,library_sha256=sha(so.read_bytes()),consumer_sha256=sha(exe.read_bytes())))
    rec=dict(status='PASS' if all(x['old_engineering_gate_pass'] and x['actual_guard']['status']=='PASS' for x in guards) else 'HOLD',scope='single same-ABI anonymous mathematical composition scratch result projection, no actual scan/address/system/hardware/security; no existing graph switch',comparison_rows=ct,old_native_route_calls=4*ct,alt_native_route_calls=4*ct,old_and_alt_absent_no_result_write_calls=8*absent,new_original_C_rows=0,original_C_transcript_digests=digests,old_receipt_sha256=sha(PRIOR.read_bytes()),standalone_alt_receipt_sha256=sha(ALTS.read_bytes()),old_source_sha256=sha(old),alt_source_sha256=sha(alt),old_object_sha256=sha(oldobj['chain'][0].read_bytes()),alt_object_sha256=sha(altobj['chain'][0].read_bytes()),alt_provider_objects={x:sha(altobj[x][0].read_bytes()) for x in altpaths[1:]},direct_alt_relocations=sum(altimp.values()),transitive_alt_relocations=1,old_caller_rebound_static=rbstatic,old_graph_HOLD_retained=True,duplicate_same_ABI_link_refused=True,missing_alt_provider_refusals=4,invalid_alt_no_write_calls=refusal,compiled_mutants=muts,guard_rows_sha256=sha(gheader.read_bytes()),guards=guards,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps({'status':rec['status'],'comparison_rows':ct,'native_old':4*ct,'native_alt':4*ct,'guards':[(g['actual_guard'],g['static'].get('entries',{}).get('native_'+N),g['static'].get('reason')) for g in guards]},sort_keys=True))
if __name__=='__main__':main()
