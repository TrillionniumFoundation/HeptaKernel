#!/usr/bin/env python3
"""Replay actual target ELF statfs layout fields, active types and original negative evidence."""
import hashlib,io,json,sys,tarfile,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parents[1]/'tools'))
import linux_uapi_statfs_layout_target_profiles as live
import linux_uapi_public_layout_profiles as public
import linux_internal_time_layout_target_profiles as previous
import linux_uapi_syscall_inventory as numeric
import linux_kconfig_evaluated as fixed
def replay(root):
    r=json.loads((root/'report.json').read_bytes());m=json.loads((root/'manifest.json').read_bytes())
    data=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
    if len(data)!=m['archive_bytes'] or fixed.digest(data)!=m['archive_sha256']:raise ValueError('archive differs')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(m['members']) or any(not x.isfile() for x in t.getmembers()):raise ValueError('archive roster differs')
        members={n:t.extractfile(n).read() for n in names}
    if any(len(v)!=m['members'][k]['bytes'] or fixed.digest(v)!=m['members'][k]['sha256'] for k,v in members.items()):raise ValueError('archive member differs')
    counts={};fields=0;groups={};endian_groups={}
    for name,p in r['profiles'].items():
        repraw=members[name+'/report.json'];rep=json.loads(repraw)
        if fixed.digest(repraw)!=p['report_sha256'] or rep['passes'][0]!=rep['passes'][1] or not rep['cold_equal']:raise ValueError('actual target receipt differs')
        exp,_,machine,cls,endian,_=public.physical_profile(name)
        summary,_,prior=previous.prior_profile(root.parent,name)
        if summary['compiler_sha256']!=rep['compiler_sha256'] or prior!=rep['prior_public_target_layout_receipt_sha256']:raise ValueError('prior exact compiler witness differs')
        suffix='' if exp in ('x86_64','i386','arm64','arm','riscv') else '-cross2' if exp in ('powerpc','mips','s390','loongarch') else '-cross3' if exp in ('alpha','sparc64','m68k','parisc','sh','arc') else '-hexagon-v60' if exp=='hexagon' else '-cross4'
        _,old,rows,headers=numeric.load_export(root.parent/f'linux-uapi-export-evaluated{suffix}-20261224','hexagon_v60' if exp=='hexagon' else exp)
        if old['initial']['installed_tree_sha256']!=rep['prior_export_installed_tree_sha256']:raise ValueError('original export tree identity differs')
        index={x['installed_path']:x for x in rows}
        for f in ('layout.o','layout.c','values.json','dependencies.mk','dependencies.json','preprocessed.c'):
            if members[f'{name}/initial/{f}']!=members[f'{name}/cold/{f}']:raise ValueError('physical cold bytes differ')
        pre=members[f'{name}/initial/preprocessed.c'];types=live.present(pre)
        if types!=p['active_types'] or [t for t in live.TYPES if t not in types]!=p['not_defined_types']:raise ValueError('actual active public type roster differs')
        roster,code=live.source(types)
        if code!=members[f'{name}/initial/layout.c'] or fixed.digest(code)!=rep['passes'][0]['source_sha256']:raise ValueError('generated layout source differs')
        dep=members[f'{name}/initial/dependencies.json']
        if fixed.digest(dep)!=rep['passes'][0]['dependencies_sha256'] or any(x!=index[x['installed_path']] for x in json.loads(dep)):raise ValueError('actual dependency identity differs')
        raw=members[f'{name}/initial/layout.o']
        if fixed.digest(raw)!=rep['passes'][0]['object_sha256']:raise ValueError('actual target object differs')
        with tempfile.TemporaryDirectory() as td:
            obj=Path(td)/'layout.o';obj.write_bytes(raw)
            v=live.decode(raw,obj,(machine,cls,endian,1),roster)
        if v!=p['values'] or v!=rep['passes'][0]['values'] or v!=json.loads(members[f'{name}/initial/values.json']):raise ValueError('actual target layout fields differ')
        for t in types:counts[t]=counts.get(t,0)+1
        fields+=len(v);key=hashlib.sha256(json.dumps(v,sort_keys=True,separators=(',',':')).encode()).hexdigest();groups.setdefault(key,[]).append(name);endian_groups.setdefault(key+':'+str(endian),[]).append(name)
        if p['not_defined_types']:
            q=json.loads(members[f'absent-controls/{name}/report.json']);stderr=members[f'absent-controls/{name}/stderr.txt'];inp=members[f'absent-controls/{name}/absent.c']
            if q['actual_exit']==0 or not q['no_object'] or b'compat_statfs64' not in stderr or fixed.digest(stderr)!=q['stderr_sha256'] or fixed.digest(inp)!=q['source_sha256']:raise ValueError('actual absent type refusal evidence differs')
    if len(r['profiles'])!=39 or len(r['actual_absent_public_type_controls'])!=6 or counts!=r['active_types_counts'] or sum(counts.values())!=111 or fields!=4218 or groups!=r['structural_groups'] or endian_groups!=r['groups_including_endian']:raise ValueError('actual inventory count differs')
    for name,ref in r['prior_target_C_receipts'].items():
        b=members['prior-receipts/'+name+'.json']
        if fixed.digest(b)!=ref['sha256'] or hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()!=ref['git_blob']:raise ValueError('prior remote target C receipt identity differs')
    if len(r['prior_direct_original_target_C_subset_witnesses'])!=8 or r['remaining_target_C_behavior_HOLD']!=30 or len(r['prior_only_n32_user_wire_witness'])!=1:raise ValueError('prior target C scope denominator differs')
    if r['profiles']['mips_o32']['values']['statfs_size']==r['profiles']['i386']['values']['statfs_size']:raise ValueError('wrong generic MIPS layout control absent')
    print('PASS 39 actual target profiles, 111 active public structs, 4218 field observations, 12 structural/17 endian groups, 6 actual absent-type compiler refusals')
if __name__=='__main__':replay(ROOT)
