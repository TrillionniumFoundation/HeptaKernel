#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Capture the installed qualified Debian QEMU without downloads or system writes."""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Qualified emulator capture requires Python assertions')

QEMU_SHA256='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
PACKAGES=('qemu-system-x86','qemu-system-common','qemu-system-data','seabios','ipxe-qemu')
FIRMWARE=('/usr/share/qemu/','/usr/share/seabios/','/usr/share/ipxe/','/usr/lib/ipxe/')
LIBRARIES=('/usr/lib/','/lib/','/lib64/')
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def command(*args):
    result=subprocess.run(list(args),capture_output=True,text=True,
                          env={**os.environ,'LC_ALL':'C'},timeout=60)
    assert result.returncode==0,(args,result.returncode,result.stderr)
    return result.stdout

def allowed(path):
    text=str(path)
    return (text=='/usr/bin/qemu-system-x86_64' or text.startswith(LIBRARIES+FIRMWARE)) and '..' not in path.parts

def package_owner(path):
    # Debian's merged-/usr database can retain either spelling. Capture only
    # a real package-owned file and record the resolved source separately.
    for query in dict.fromkeys((str(path),str(path.resolve()))):
        result=subprocess.run(['dpkg-query','-S',query],capture_output=True,text=True,
                              env={**os.environ,'LC_ALL':'C'},timeout=30)
        if result.returncode:continue
        owners=[]
        for line in result.stdout.splitlines():
            # Merged-/usr diversion annotations are not package ownership rows.
            if line.startswith(('diversion by ','local diversion ')):continue
            owner,separator,filename=line.rpartition(': ')
            if separator and filename==query:
                owners.extend(value.strip() for value in owner.split(','))
        if owners:
            assert all(re.fullmatch(r'[a-z0-9][a-z0-9+.:~-]*',value) for value in owners)
            return sorted(set(owners))
    raise AssertionError(('file is not owned by an installed package',str(path)))

def dependencies(path):
    output=command('ldd',str(path))
    assert 'not found' not in output,(str(path),output)
    paths=[]
    for line in output.splitlines():
        for word in line.split():
            if word.startswith('/'):
                value=Path(word)
                assert allowed(value),('dependency outside capture roots',word)
                paths.append(value)
    assert paths or 'statically linked' in output,('unrecognized dependency output',str(path),output)
    return sorted(set(paths)),output

WRAPPER=r'''#!/usr/bin/env python3
"""Verify and run the captured emulator with its captured loader and libraries."""
import hashlib,json,os,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Qualified emulator execution requires Python assertions')
PINNED='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
root=Path(__file__).resolve().parent
manifest=json.loads((root/'manifest.json').read_bytes())
assert manifest['schema']=='heptakernel.qualified-qemu-runtime.v1'
assert manifest['qemu_sha256']==PINNED
for row in manifest['files']:
    path=root/row['path']
    assert path.resolve().is_relative_to(root) and not path.is_symlink()
    raw=path.read_bytes()
    assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],row['path']
binary=root/manifest['binary']
assert hashlib.sha256(binary.read_bytes()).hexdigest()==PINNED
assert hashlib.sha256(Path(__file__).read_bytes()).hexdigest()==manifest['wrapper_sha256']
loader=root/manifest['loader']
libraries=':'.join(str(root/name) for name in manifest['library_directories'])
environment={key:value for key,value in os.environ.items() if not key.startswith('LD_')}
environment['QEMU_MODULE_DIR']=str(root/manifest['module_directory'])
arguments=[str(loader),'--inhibit-cache','--library-path',libraries,str(binary)]
for name in manifest['firmware_directories']:
    arguments.extend(('-L',str(root/name)))
arguments.extend(sys.argv[1:])
os.execve(loader,arguments,environment)
'''

def archive(output,binary):
    assert binary==Path('/usr/bin/qemu-system-x86_64') and binary.is_file()
    assert sha(binary.read_bytes())==QEMU_SHA256,'installed QEMU does not match the pinned binary'
    output.mkdir(parents=True,exist_ok=False)
    root=output/'runtime';root.mkdir()
    files={};owners=set();originals={}
    def capture(path):
        assert path.is_absolute() and allowed(path) and allowed(path.resolve()),str(path)
        assert path.is_file(),str(path)
        relative=path.relative_to('/').as_posix()
        if relative in files:return
        packages=package_owner(path);raw=path.read_bytes();mode=path.stat().st_mode&0o777
        target=root/relative;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes(raw);target.chmod(mode)
        assert target.read_bytes()==raw
        owners.update(packages)
        files[relative]=dict(path=relative,bytes=len(raw),sha256=sha(raw),mode=mode,
                             packages=packages,resolved_source=str(path.resolve()))
        originals[str(path)]=dict(bytes=len(raw),sha256=sha(raw))
    listed={package:command('dpkg-query','-L',package).splitlines() for package in PACKAGES}
    modules=[]
    for paths in listed.values():
        for name in paths:
            path=Path(name)
            if not path.is_file():continue
            if name.startswith(FIRMWARE):capture(path)
            elif name.startswith(LIBRARIES) and '/qemu/' in name and name.endswith('.so'):
                capture(path);modules.append(path)
    modules=sorted(set(modules));module_dirs={path.parent for path in modules}
    assert len(module_dirs)==1,('expected one installed QEMU module directory',module_dirs)
    capture(binary);dependency_logs={};library_dirs=set()
    for path in [binary,*modules]:
        paths,log=dependencies(path);dependency_logs[str(path)]=log
        for dependency in paths:
            capture(dependency);library_dirs.add(dependency.parent.relative_to('/').as_posix())
    header=command('readelf','-l',str(binary))
    interpreters=re.findall(r'\[Requesting program interpreter: ([^\]]+)\]',header)
    assert len(interpreters)==1
    loader=Path(interpreters[0]);capture(loader)
    for required in ('usr/share/seabios/bios-256k.bin','usr/share/seabios/vgabios-stdvga.bin',
                     'usr/share/qemu/efi-e1000.rom','usr/share/qemu/efi-e1000e.rom'):
        assert required in files,('required firmware missing',required)
    firmware_dirs=[name for name in ('usr/share/qemu','usr/share/seabios','usr/share/ipxe',
                    'usr/lib/ipxe/qemu','usr/lib/ipxe') if (root/name).is_dir()]
    version=command(str(binary),'--version');assert '10.0.13' in version
    package_versions={name:command('dpkg-query','-W','-f=${binary:Package}\t${Version}\n',name).strip()
                      for name in sorted(owners)}
    wrapper=root/'run-qemu';wrapper.write_text(WRAPPER);wrapper.chmod(0o755)
    manifest=dict(schema='heptakernel.qualified-qemu-runtime.v1',status='CAPTURED',
        qemu_sha256=QEMU_SHA256,binary=binary.relative_to('/').as_posix(),
        loader=loader.relative_to('/').as_posix(),library_directories=sorted(library_dirs),
        module_directory=module_dirs.pop().relative_to('/').as_posix(),firmware_directories=firmware_dirs,
        version=version,packages=package_versions,files=[files[name] for name in sorted(files)],
        dependency_observations=dependency_logs,elf_program_headers=header,
        wrapper_sha256=sha(wrapper.read_bytes()),builder_sha256=sha(Path(__file__).read_bytes()),
        package_owned_sources_only=True,original_symlinks_captured_as_regular_file_bytes=True,
        downloads=False,system_files_modified=False,guest_executions=0)
    (root/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True)+'\n')
    # Version and paused machine initialization exercise the captured loader,
    # libraries, modules, BIOS, VGA BIOS and iPXE ROMs; no guest code runs.
    portable=command(str(wrapper),'--version');assert portable==version
    initializations=[]
    for machine,nic in (('pc','e1000'),('q35','e1000e')):
        arguments=[str(wrapper),'-machine',machine+',accel=tcg','-m','64M','-display','none',
                   '-serial','none','-monitor','stdio','-S','-nic','none',
                   '-device',nic+',romfile=efi-'+nic+'.rom']
        observed=subprocess.run(arguments,input='quit\n',capture_output=True,text=True,
                                env={**os.environ,'LC_ALL':'C'},timeout=30)
        assert observed.returncode==0,(machine,observed.stdout,observed.stderr)
        initializations.append(dict(machine=machine,arguments=arguments,returncode=observed.returncode,
            stdout=observed.stdout,stderr=observed.stderr,cpu_paused=True,guest_executions=0))
    for path,item in originals.items():
        raw=Path(path).read_bytes();assert len(raw)==item['bytes'] and sha(raw)==item['sha256']
    destination=output/'qualified-qemu-runtime.tar.gz'
    with tarfile.open(destination,'w:gz',compresslevel=6) as archive:
        archive.add(root,arcname='runtime',recursive=True)
    receipt=dict(status='PASS',archive=destination.name,bytes=destination.stat().st_size,
        sha256=sha(destination.read_bytes()),manifest_sha256=sha((root/'manifest.json').read_bytes()),
        files=len(files),module_files=len(modules),portable_version_matches=True,
        portable_machine_initializations=initializations,
        original_sources_reread=True,qemu_sha256=QEMU_SHA256,guest_executions=0)
    (output/'receipt.json').write_text(json.dumps(receipt,indent=2,sort_keys=True)+'\n')
    print(json.dumps(receipt,sort_keys=True))

if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();archive(args.output.resolve(),Path('/usr/bin/qemu-system-x86_64'))
