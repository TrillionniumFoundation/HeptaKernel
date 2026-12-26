#!/usr/bin/env python3
"""Replay actual target layout ELF constants and original target C evidence boundaries."""
import hashlib,io,json,re,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'tools'))
import linux_internal_time_layout_target_profiles as live
import linux_kconfig_evaluated as fixed
def replay(root):
    report=json.loads((root/'report.json').read_bytes());m=json.loads((root/'manifest.json').read_bytes())
    raw=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
    if len(raw)!=m['archive_bytes'] or fixed.digest(raw)!=m['archive_sha256']:raise ValueError('archive digest mismatch')
    with tarfile.open(fileobj=io.BytesIO(raw),mode='r:xz') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(m['members']) or any(not x.isfile() for x in t.getmembers()):raise ValueError('archive member roster differs')
        members={n:t.extractfile(n).read() for n in names}
    if any(len(v)!=m['members'][k]['bytes'] or fixed.digest(v)!=m['members'][k]['sha256'] for k,v in members.items()):raise ValueError('archive member differs')
    with tempfile.TemporaryDirectory() as td:
        p=Path(td)/'time64.h';p.write_bytes(members['source/include/linux/time64.h'])
        if live.program(p)!=members['source/layout.c']:raise ValueError('pinned internal source extraction differs')
        obj=Path(td)/'layout.o'
        groups={}
        for name,pf in report['profiles'].items():
            rep=members[name+'/report.json'];r=json.loads(rep)
            if fixed.digest(rep)!=pf['report_sha256'] or r['passes'][0]!=r['passes'][1] or not r['cold_equal']:raise ValueError('prior actual independent layout result differs')
            prior,dep,prior_receipt=live.prior_profile(root.parent,name)
            if prior_receipt!=r['prior_public_layout_receipt_sha256'] or prior['compiler_sha256']!=r['compiler_sha256']:raise ValueError('prior compiler/exported layout identity mismatch')
            for f in ('layout.o','values.json','dependencies.mk'):
                if members[f'{name}/initial/{f}']!=members[f'{name}/cold/{f}']:raise ValueError('actual cold raw artifact differs')
            depfile=members[f'{name}/initial/dependencies.mk']
            if fixed.digest(depfile)!=r['passes'][0]['dependency_sha256']:raise ValueError('actual dependency roster digest mismatch')
            # Each compiler-emitted dependency must be an actual prior installed dependency.
            import shlex
            paths=[x.removeprefix('<HEADERS>/') for x in shlex.split(depfile.decode().replace('\\\n',' ').split(':',1)[1])]
            if not set(paths)<={x['installed_path'] for x in dep}:raise ValueError('dependency outside prior actual export closure')
            raw_obj=members[f'{name}/initial/layout.o'];obj.write_bytes(raw_obj)
            v=live.decode(raw_obj,obj,tuple(r['actual_target_elf_identity']))
            if v!=pf['layout'] or v!=r['passes'][0]['values'] or v!=json.loads(members[f'{name}/initial/values.json']) or fixed.digest(raw_obj)!=r['passes'][0]['elf_sha256']:raise ValueError('physical ELF values differ')
            order='be' if v['target_BE'] else 'le'
            shape='64_'+order if v['long_width']==8 else '32_'+('compact' if v['timespec64_width']==12 else 'padded')+'_'+order
            if shape!=pf['byte_contract']:raise ValueError('byte contract classification mismatch')
            groups.setdefault(shape,[]).append(name)
        if groups!=report['byte_contract_groups'] or len(groups)!=6 or len(report['profiles'])!=39:raise ValueError('byte contract roster differs')
        s390=members['s390/initial/layout.o']
        if s390!=members['first-s390-section-padding-rejected.o']:raise ValueError('first actual s390 object changed')
        obj.write_bytes(s390)
        import subprocess
        sec=subprocess.check_output(['readelf','-SW',str(obj)]).decode()
        match=re.search(r'\]\s+\.hepta_time\s+PROGBITS\s+[0-9a-f]+\s+([0-9a-f]+)\s+([0-9a-f]+)',sec)
        off,n=(int(x,16) for x in match.groups())
        if n!=12 or s390[off+11]!=0:raise ValueError('actual s390 alignment padding absent')
        bad=bytearray(s390);bad[off+11]=1;obj.write_bytes(bad)
        try:live.decode(bytes(bad),obj,(22,2,2,1))
        except ValueError:pass
        else:raise ValueError('nonzero trailing padding accepted')
    refs={}
    for name,ref in report['original_target_C_receipts'].items():
        b=members['prior-receipts/'+name+'.json']
        if fixed.digest(b)!=ref['sha256'] or hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()!=ref['git_blob']:raise ValueError('prior remote C receipt identity differs')
        refs[name]=json.loads(b)
    witnesses={n:p['actual_original_target_C_receipt'] for n,p in report['profiles'].items() if p['actual_original_target_C_receipt']}
    if len(witnesses)!=9 or report['actual_original_target_C_HOLD_count']!=30:raise ValueError('target C witness denominator differs')
    for name,ref in witnesses.items():
        q=refs[ref]
        if q['status']!='PASS':raise ValueError('prior target witness not passed')
        if name in ('x86_64','i386'):
            if not q['actual_ilp32_cases_per_compiler'] or not q['lp64_cases_per_compiler'] or q['ilp32_changed_expected_actual_exit']!=2:raise ValueError('original LP64/ILP32 receipt missing')
        else:
            original=q.get('originals') or q.get('actual_arm_originals') or q.get('actual_riscv32_originals') or q.get('actual_ppc32_be_originals')
            if any(original[k]['rc']!=x for k,x in (('O0',0),('O2',0),('O2_negative',2))):raise ValueError('prior target original actual return mismatch')
    joint=refs['linux-abi-values-linked-v23-light']
    if len(joint['active_symbols'])!=160 or any(not any(x.startswith(v['existing_provider_prefix_candidate']) for x in joint['active_symbols']) for v in report['profiles'].values()):raise ValueError('existing provider candidate reference absent')
    print('PASS 39 actual target compiler layouts / 6 byte contracts / 9 direct original target C witnesses / 30 behavior HOLD; actual mutated s390 section padding rejected')
if __name__=='__main__':replay(ROOT)
