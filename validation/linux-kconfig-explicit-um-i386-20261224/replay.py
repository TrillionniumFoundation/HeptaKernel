#!/usr/bin/env python3
"""Offline raw/normalized artifact verification, not another live Kbuild."""
import hashlib, io, json, lzma, struct, tarfile
from pathlib import Path
def digest(b): return hashlib.sha256(b).hexdigest()
def main(root):
    r=json.loads((root/'report.json').read_bytes())
    m=json.loads((root/'manifest.json').read_bytes())
    data=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
    if len(data)!=m['archive_bytes'] or digest(data)!=m['archive_sha256']: raise ValueError('archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(data)),mode='r:') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(m['members']): raise ValueError('member roster mismatch')
        rows={n:t.extractfile(n).read() for n in names}
    if any(len(v)!=m['members'][k]['bytes'] or digest(v)!=m['members'][k]['sha256'] for k,v in rows.items()): raise ValueError('member mismatch')
    for k in ('initial','cold'):
        i=0 if k=='initial' else 1
        p=r['passes'][i]
        for f,key in (('.config','config_sha256'),('include/config/auto.conf','auto_conf_sha256'),('dependencies.json','dependencies_sha256')):
            if digest(rows[k+'/'+f])!=p[key]: raise ValueError('report binding mismatch')
        if digest(rows[k+'/include/config/auto.conf.cmd.normalized'])!=r['archive_normalization']['normalized_dependency_cmd_sha256']: raise ValueError('normalized dependency mismatch')
        config=rows[k+'/.config'].splitlines()
        for key in (b'CONFIG_UML=y',b'CONFIG_UML_X86=y',b'CONFIG_X86_32=y'):
            if key not in config:raise ValueError('profile mismatch')
        for f,key in (('probe.o','compiled_sha256'),('linked.o','linked_sha256')):
            e=rows[k+'/elf-32-le/'+f]
            if e[:7]!=b'\x7fELF\x01\x01\x01' or struct.unpack_from('<HH',e,16)!=(1,3) or digest(e)!=p['target_probe'][key]: raise ValueError('ELF identity mismatch')
        if b'collected 21 items' not in rows[k+'/testconfig.verdict'] or b'21 passed in' not in rows[k+'/testconfig.verdict']:raise ValueError('upstream roster mismatch')
    for f in ('.config','include/config/auto.conf','include/config/auto.conf.cmd.normalized','dependencies.json','elf-32-le/probe.o','elf-32-le/linked.o'):
        if rows['initial/'+f]!=rows['cold/'+f]:raise ValueError('cold replay difference')
    wrong=rows['rejected-default-subarch/.config']
    if digest(wrong)!=r['observed_rejected_default_subarch']['config_sha256'] or b'CONFIG_64BIT=y' not in wrong.splitlines() or b'CONFIG_X86_64=y' not in wrong.splitlines() or b'ifneq "$(SUBARCH)" "x86"' not in rows['rejected-default-subarch/auto.conf.cmd.normalized'].splitlines():raise ValueError('wrong-subarch evidence mismatch')
    print('PASS 18 exact archive members, 2 genuine prior Kbuild runs, 2 x 21 upstream tests, explicit UML SUBARCH=i386 profile')
if __name__=='__main__':main(Path(__file__).resolve().parent)
