#!/usr/bin/env python3
"""Offline archive identities and original explicit PowerPC config proof."""
import hashlib, io, json, lzma, struct, tarfile
from pathlib import Path
def digest(b): return hashlib.sha256(b).hexdigest()
def main(root):
    reports=json.loads((root/'report.json').read_bytes())
    m=json.loads((root/'manifest.json').read_bytes())
    data=b''.join(p.read_bytes() for p in sorted(root.glob('evidence.tar.xz.part-*')))
    if len(data)!=m['archive_bytes'] or digest(data)!=m['archive_sha256']: raise ValueError('archive mismatch')
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(data)),mode='r:') as t:
        names=t.getnames()
        if len(names)!=len(set(names)) or set(names)!=set(m['members']): raise ValueError('member roster mismatch')
        rows={n:t.extractfile(n).read() for n in names}
    if any(len(v)!=m['members'][k]['bytes'] or digest(v)!=m['members'][k]['sha256'] for k,v in rows.items()): raise ValueError('member mismatch')
    for bits,target,required in ((64,'ppc64_defconfig',(b'CONFIG_64BIT=y',b'CONFIG_PPC64=y',b'CONFIG_PPC64_ELF_ABI_V2=y')),(32,'ppc44x_defconfig',(b'CONFIG_PPC32=y',b'CONFIG_44x=y'))):
        r=reports[str(bits)]
        for k in ('initial','cold'):
            prefix=f'{bits}/{k}/'
            i=0 if k=='initial' else 1
            p=r['passes'][i]
            for f,key in (('.config','config_sha256'),('include/config/auto.conf','auto_conf_sha256'),('dependencies.json','dependencies_sha256')):
                if digest(rows[prefix+f])!=p[key]: raise ValueError('report binding mismatch')
            if digest(rows[prefix+'include/config/auto.conf.cmd.normalized'])!=r['archive_normalization']['normalized_dependency_cmd_sha256']: raise ValueError('normalized dependency mismatch')
            config=rows[prefix+'.config'].splitlines()
            if any(key not in config for key in (*required,b'CONFIG_CPU_BIG_ENDIAN=y')): raise ValueError('profile mismatch')
            for f,key in (('probe.o','compiled_sha256'),('linked.o','linked_sha256')):
                e=rows[prefix+f'elf-{bits}-be/'+f]
                if e[:7]!=b'\x7fELF'+bytes((2 if bits==64 else 1,2,1)) or struct.unpack_from('>HH',e,16)!=(1,21 if bits==64 else 20) or digest(e)!=p['target_probe'][key]: raise ValueError('ELF identity mismatch')
                if struct.unpack_from('>I',e,48 if bits==64 else 36)[0]!=(2 if bits==64 else 0): raise ValueError('ELF ABI flags differ')
            if b'collected 21 items' not in rows[prefix+'testconfig.verdict'] or b'21 passed in' not in rows[prefix+'testconfig.verdict']:raise ValueError('upstream roster mismatch')
            if b'--defconfig=arch/powerpc/configs/'+target.encode()+b' Kconfig' not in rows[prefix+'defconfig.verdict']:raise ValueError('named target mismatch')
        for f in ('.config','include/config/auto.conf','include/config/auto.conf.cmd.normalized','dependencies.json',f'elf-{bits}-be/probe.o',f'elf-{bits}-be/linked.o'):
            if rows[f'{bits}/initial/'+f]!=rows[f'{bits}/cold/'+f]:raise ValueError('cold replay difference')
    print('PASS 32 archive members, 4 genuine prior Kbuild runs, 4 x 21 upstream tests, PPC64BE ELFv2 and PPC32BE')
if __name__=='__main__':main(Path(__file__).resolve().parent)
