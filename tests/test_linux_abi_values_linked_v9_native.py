#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Version-nine native ABI provider: previous 77 plus two distinct cross-architecture statfs layouts and Alpha reuse."""
import argparse,contextlib,io,json,pathlib as P,sys,ctypes as C
import test_linux_abi_values_linked_v1_native as core
ROOT=core.ROOT
LOCK=ROOT/'compatibility/linux-abi-values-linked-v9-source-lock.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--libgcc32',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);
    for name in ('alpha-root','s390-root','alpha-lib','s390-lib','qemu-alpha','qemu-s390x','mips-root','mips-lib','qemu-mips64el'):p.add_argument('--'+name,type=P.Path,required=True)
    a=p.parse_args()
    lock=json.loads(LOCK.read_text());libgcc=a.libgcc32.resolve();core.tool(libgcc,lock['libgcc32_sha256'])
    for version in (1,2,3,4,5,6,7,8):core.need(core.ident((ROOT/f'compatibility/linux-abi-values-linked-v{version}-source-lock.json').read_bytes())==lock[f'historical_v{version}_source_lock'],'wrong historical source lock')
    previous=core.replay_unit;old_provider=core.provider;old_verify=core.original_verify
    def verify(root,lock):
        tmp=dict(lock);tmp['repository_source_identities']={p:v for p,v in lock['repository_source_identities'].items() if p!='compatibility/linux-ustat-values-v1-source-lock.json'}
        union=old_verify(root,tmp)
        for name,expected in lock['ustat_original_identities'].items():
            core.need(name not in union or union[name]==expected,'conflicting original identity: '+name)
            core.need(core.ident((root/name).read_bytes())==expected,'wrong original source: '+name);union[name]=expected
        return union
    def provider(build,compiler,lock):
        p=old_provider(build,compiler,lock)
        # One explicit read-only status predicate has exactly two flattened
        # arguments. Every other exported signature retains ptr/len pairs.
        for n in lock['two_argument_readonly_exports']:
            p['functions'][n].argtypes=[C.c_void_p,C.c_size_t]
        return p
    def replay(u,providers,compiler,qemu,linux,build):
        if u['name'] in ('linux_cross_statfs_values_v1','linux_mips_statfs_values_v1'):
            module=core.importlib.import_module(P.Path(u['test']).stem);original=module.native;last=sys.argv;used=[];prior=json.loads((ROOT/u['receipt']).read_text());receipts=[];cross=u['name']=='linux_cross_statfs_values_v1'
            for idx,p in enumerate(providers):
                def provider_native(b,c,s,label,*extra):
                    if cross and label in ('alpha_reused','s390_new'):
                        n='native_linux_statfs_compat32_v1' if label=='alpha_reused' else u['exports'][0];obj='linux_statfs_values_v1' if label=='alpha_reused' else u['name'];core.need(s==(ROOT/'src'/(obj+'.hepta')).read_bytes() and P.Path(c)==compiler and extra==(n,),'cross original source/tool/export mismatch');used.append((idx,label));return p['functions'][n],p['objects'][obj]
                    if not cross and label=='native':
                        core.need(s==(ROOT/u['source']).read_bytes() and P.Path(c)==compiler,'MIPS source/tool mismatch');used.append((idx,label));return p['functions'][u['exports'][0]],p['objects'][u['name']]
                    return original(b,c,s,label,*extra)
                module.native=provider_native;out=build/u['name']/('cold_'+str(idx));out.mkdir(parents=True,exist_ok=True)
                sys.argv=[u['test'],'--linux-root',str(linux),'--compiler',str(compiler),'--build',str(out)]
                keys=('alpha-root','s390-root','alpha-lib','s390-lib','qemu-alpha','qemu-s390x') if cross else ('mips-root','mips-lib','qemu-mips64el')
                for name in keys:sys.argv+=['--'+name,str(getattr(a,name.replace('-','_')))]
                try:
                    with contextlib.redirect_stdout(io.StringIO()):module.main()
                finally:sys.argv=last;module.native=original
                observed=json.loads((out/'receipt.json').read_text());core.need(observed==prior,'cross statfs exact original replay mismatch');receipts.append(core.ident((out/'receipt.json').read_bytes()))
            expected=[(i,l) for i in (0,1) for l in (('alpha_reused','s390_new') if cross else ('native',))];core.need(used==expected,'both linked providers and existing Alpha same-contract object not consumed')
            return {'receipt':receipts[0],'used_linked_provider_labels':[list(x) for x in used],'other_receipt_fields_exact':True}
        if u['name'] in ('linux_ustat_values_v1','linux_timex32_values_v1','linux_compat_flock_values_v1'):
            module=core.importlib.import_module(P.Path(u['test']).stem);original=module.native;last=sys.argv;used=[];prior=json.loads((ROOT/u['receipt']).read_text());receipts=[]
            for idx,p in enumerate(providers):
                def provider_native(b,c,s,label):
                    if label!='native':return original(b,c,s,label)
                    core.need(s==(ROOT/u['source']).read_bytes() and P.Path(c)==compiler,'wrong replay source/tool')
                    used.append('cold_'+('a' if idx==0 else 'b'));return [p['functions'][n] for n in u['exports']],p['objects'][u['name']]
                module.native=provider_native;out=build/u['name']/('cold_'+str(idx));out.mkdir(parents=True,exist_ok=True)
                sys.argv=[u['test'],'--linux-root',str(linux),'--compiler',str(compiler),'--build',str(out),'--qemu-i386',str(qemu)]
                if u['name']=='linux_ustat_values_v1':
                    for name in ('alpha-root','s390-root','alpha-lib','s390-lib','qemu-alpha','qemu-s390x'):sys.argv+=['--'+name,str(getattr(a,name.replace('-','_')))]
                try:
                    with contextlib.redirect_stdout(io.StringIO()):module.main()
                finally:sys.argv=last;module.native=original
                observed=json.loads((out/'receipt.json').read_text());core.need(observed==prior,'copied ABI exact original replay mismatch');receipts.append(core.ident((out/'receipt.json').read_bytes()))
            core.need(used==['cold_a','cold_b'],'copied ABI not replayed through both joint providers')
            return {'receipt':receipts[0],'used_linked_provider_labels':used,'other_receipt_fields_exact':True,'profiles':list(prior.get('profiles',{})),'transcript_sha256':prior.get('transcript_sha256')}
        if u['name'] not in ('linux_times_values_v1','linux_itimerval_values_v1','linux_rusage_compat_values_v1','linux_statx_values_v1','linux_compat_stat_values_v1','linux_stat64_values_v1','linux_legacy_stat_values_v1'):return previous(u,providers,compiler,qemu,linux,build)
        module=core.importlib.import_module(P.Path(u['test']).stem)
        original=module.native;used=[];src=(ROOT/u['source']).read_bytes();do_build=build/u['name'];do_build.mkdir(parents=True,exist_ok=True)
        def native(b,c,s,label):
            if label not in ('native_a','native_b'):return original(b,c,s,label)
            core.need(s==src and P.Path(c)==compiler,'wrong replay source/tool')
            idx=0 if label.endswith('_a') else 1;p=providers[idx];used.append(label)
            functions=[p['functions'][n] for n in u['exports']]
            return (functions[0] if len(functions)==1 else functions),p['objects'][u['name']]
        module.native=native;last=sys.argv
        sys.argv=[u['test'],'--linux-root',str(linux),'--compiler',str(compiler),'--build',str(do_build)]
        if u['qemu']:sys.argv+=['--qemu-i386',str(qemu)]
        if u['libgcc32']:sys.argv+=['--libgcc32',str(libgcc)]
        try:
            with contextlib.redirect_stdout(io.StringIO()):module.main()
        finally:sys.argv=last;module.native=original
        core.need(used==['native_a','native_b'],'new scope did not consume both linked providers')
        observed=json.loads((do_build/'receipt.json').read_text());prior=json.loads((ROOT/u['receipt']).read_text())
        core.need(observed==prior and observed[u['transcript_key']]==u['transcript_sha256'],'new original receipt mismatch')
        return {'transcript':observed[u['transcript_key']],'receipt':core.ident((do_build/'receipt.json').read_bytes()),'used_linked_provider_labels':used,'other_receipt_fields_exact':True}
    old_lock=core.LOCK;last=sys.argv;core.LOCK=LOCK;core.replay_unit=replay;core.provider=provider;core.original_verify=verify
    sys.argv=[str(P.Path(core.__file__)),'--linux-root',str(a.linux_root),'--compiler',str(a.compiler),'--qemu-i386',str(a.qemu_i386),'--build',str(a.build)]
    try:
        with contextlib.redirect_stdout(io.StringIO()):core.main()
    finally:sys.argv=last;core.LOCK=old_lock;core.replay_unit=previous;core.provider=old_provider;core.original_verify=old_verify
    out=a.build.resolve()/'receipt.json';receipt=json.loads(out.read_text())
    for version in (1,2,3,4,5,6,7,8):receipt[f'historical_v{version}_source_lock']=lock[f'historical_v{version}_source_lock']
    receipt['libgcc32_sha256']=lock['libgcc32_sha256'];receipt['two_argument_readonly_exports']=lock['two_argument_readonly_exports']
    receipt['negative_controls']['wrong_libgcc32']=core.expect_refusal(lambda:core.tool(a.compiler.resolve(),lock['libgcc32_sha256']),'wrong tool identity')
    out.write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
