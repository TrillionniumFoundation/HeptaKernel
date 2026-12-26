#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify an isolated Debian QEMU runtime against signed package contents."""
from __future__ import annotations
import hashlib,json,lzma,os,re,shlex,subprocess,tarfile
from pathlib import Path


def require(value,message):
    if not value:raise ValueError(message)


def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(identity(row['path'])==row,'Changed artifact: '+row['path'])
    return Path(row['path']).read_bytes()


def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')


def archive_files(package):
    process=subprocess.Popen(['dpkg-deb','--fsys-tarfile',str(package)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    result={}
    try:
        with tarfile.open(fileobj=process.stdout,mode='r|') as stream:
            for member in stream:
                name=member.name.removeprefix('./')
                require(not name.startswith('/') and '..' not in Path(name).parts,'Package path escapes runtime')
                if member.isdir():continue
                if member.isfile():
                    raw=stream.extractfile(member).read()
                    row=dict(kind='file',bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),mode=member.mode)
                elif member.issym():
                    row=dict(kind='symlink',target=member.linkname)
                elif member.islnk():
                    target=member.linkname.removeprefix('./')
                    require(target in result,'Unbound package hardlink')
                    row=dict(result[target])
                else:raise ValueError('Unsupported package member')
                require(name not in result,'Duplicate package pathname')
                result[name]=row
        _,stderr=process.communicate(timeout=30)
        require(process.returncode==0 and not stderr,'Package archive read failed')
    finally:
        if process.poll() is None:process.kill();process.wait()
    return result


def runtime_files(runtime):
    result={}
    for path in sorted(runtime.rglob('*')):
        if path.is_symlink():
            result[str(path.relative_to(runtime))]=dict(kind='symlink',target=os.readlink(path))
        elif path.is_file():
            require(path.resolve().is_relative_to(runtime.resolve()),'Runtime file resolves outside its capsule')
            row=identity(path)
            result[str(path.relative_to(runtime))]=dict(kind='file',bytes=row['bytes'],sha256=row['sha256'],
                                                      mode=path.stat().st_mode&0o7777)
    return result


def wrapper_source(runtime):
    library=runtime/'usr/lib/x86_64-linux-gnu'
    parts=[library/'ld-linux-x86-64.so.2','--inhibit-cache','--library-path',library,
           runtime/'usr/bin/qemu-system-x86_64']
    for path in ('usr/share/qemu','usr/share/seabios','usr/lib/ipxe/qemu'):
        parts+=['-L',runtime/path]
    return ('#!/bin/sh\nunset LD_PRELOAD LD_AUDIT LD_DEBUG QEMU_PLUGIN\n'
            'export QEMU_MODULE_DIR='+shlex.quote(str(library/'qemu'))+'\nexec '+
            ' '.join(shlex.quote(str(part)) for part in parts)+' "$@"\n')


def signed_index(release,index):
    section=Path(release).read_text().split('SHA256:\n',1)[1]
    match=re.search(r'^ ([0-9a-f]{64})\s+([0-9]+) main/binary-amd64/Packages.xz$',section,re.M)
    row=identity(index)
    require(match and (row['sha256'],row['bytes'])==(match[1],int(match[2])),
            'Signed package index digest differs')
    result={}
    for block in lzma.decompress(Path(index).read_bytes()).decode().split('\n\n'):
        record={}
        for line in block.splitlines():
            if line and not line.startswith(' ') and ': ' in line:
                name,value=line.split(': ',1)
                require(name not in record,'Repeated signed package field')
                record[name]=value
        if 'Package' in record:
            key=(record['Package'],record['Version'],record['Architecture'])
            require(key not in result,'Repeated signed package/version/architecture')
            result[key]=record
    return result


def qualify(root,report_name='report-r2.json'):
    root=Path(root).resolve();runtime=root/'runtime'
    release=root/'downloads/InRelease';index=root/'downloads/Packages.xz'
    key=Path('/usr/share/keyrings/debian-archive-keyring.pgp')
    gpg=Path('/usr/bin/gpg')
    command=[str(gpg),'--homedir',str(root/'gnupg'),'--batch','--no-auto-key-retrieve',
             '--no-default-keyring','--keyring',str(key),'--status-fd','1','--verify',str(release)]
    process=subprocess.run(command,capture_output=True,timeout=30)
    (root/'signature.stdout').write_bytes(process.stdout);(root/'signature.stderr').write_bytes(process.stderr)
    valid=re.findall(rb'^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ',process.stdout,re.M)
    require(process.returncode==0 and valid,'Debian InRelease signature did not verify')
    section=release.read_text().split('SHA256:\n',1)[1]
    match=re.search(r'^ ([0-9a-f]{64})\s+([0-9]+) main/binary-amd64/Packages.xz$',section,re.M)
    receipt=identity(index)
    require(match and receipt['sha256']==match[1] and receipt['bytes']==int(match[2]),
            'Signed package index digest differs')
    plan=json.loads((root/'package-plan.json').read_bytes())
    require(plan['host_packages']=={},'Runtime was not packaged with complete declared dependencies')
    signed=signed_index(release,index)
    require(all(row==signed.get((name,row['Version'],row['Architecture']))
                for name,row in plan['selected'].items()),
            'Package plan does not match signed index')
    packages={};expected={}
    for name,row in sorted(plan['selected'].items()):
        path=root/'downloads'/Path(row['Filename']).name;item=identity(path)
        require(item['sha256']==row['SHA256'] and item['bytes']==int(row['Size']),
                'Package identity differs: '+name)
        packages[name]=dict(file=item,metadata=row)
        expected.update(archive_files(path))
    actual=runtime_files(runtime)
    require(actual==expected,'Extracted runtime differs from complete signed package contents')
    wrapper=root/'run-qemu'
    if wrapper.exists():require(wrapper.read_text()==wrapper_source(runtime),'Existing QEMU wrapper differs')
    else:wrapper.write_text(wrapper_source(runtime));wrapper.chmod(0o755)
    version=subprocess.run([str(wrapper),'--version'],capture_output=True,timeout=30)
    require(version.returncode==0 and not version.stderr,'Isolated QEMU version probe failed')
    require(version.stdout.decode().splitlines()[0]=='QEMU emulator version 10.0.13 (Debian 1:10.0.13+ds-0+deb13u1)',
            'Unexpected QEMU version')
    binary=identity(runtime/'usr/bin/qemu-system-x86_64')
    require(binary['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067',
            'Binary differs from earlier qualified QEMU10.0.13')
    result=dict(schema='heptakernel.owner-qemu-runtime.v1',status='VERIFIED_RUNTIME',root=str(root),
        runtime=str(runtime),source=identity(__file__),release=identity(release),index=receipt,
        keyring=identity(key),gpg=identity(gpg),signature_command=command,
        signature_returncode=process.returncode,signature_stdout=identity(root/'signature.stdout'),
        signature_stderr=identity(root/'signature.stderr'),valid_signature_fingerprints=[x.decode() for x in valid],
        package_plan=identity(root/'package-plan.json'),packages=packages,runtime_files=actual,
        wrapper=identity(wrapper),binary=binary,version=version.stdout.decode(),
        shell=identity('/bin/sh'),python=identity('/usr/bin/python3'),
        system_configuration_changed=False,system_package_installation=False,
        new_guest_executions=0,package_plan_matches_signed_index=True,
        source_url='https://deb.debian.org/debian/dists/trixie/InRelease')
    require(not (root/report_name).exists(),'Qualification report destination exists')
    write_json(root/report_name,result)
    return result


def verify(value):
    report=json.loads(Path(value).read_bytes()) if isinstance(value,(str,Path)) else value
    require(report['schema']=='heptakernel.owner-qemu-runtime.v1' and report['status']=='VERIFIED_RUNTIME',
            'Expected verified QEMU runtime')
    require(report['source']==identity(__file__) and report['system_configuration_changed'] is False and
        report['system_package_installation'] is False and report['new_guest_executions']==0,
        'Runtime qualifier identity or scope differs')
    require(report['package_plan_matches_signed_index'] is True and
        report['keyring']==identity('/usr/share/keyrings/debian-archive-keyring.pgp') and
        report['gpg']==identity('/usr/bin/gpg'),'Trusted archive verifier or index binding differs')
    for field in ('release','index','keyring','gpg','signature_stdout','signature_stderr',
                  'package_plan','wrapper','binary','shell','python'):read(report[field])
    require(Path(report['wrapper']['path']).read_text()==wrapper_source(Path(report['runtime'])),
            'Runtime wrapper differs')
    root=Path(report['root'])
    command=[report['gpg']['path'],'--homedir',str(root/'gnupg'),'--batch','--no-auto-key-retrieve',
        '--no-default-keyring','--keyring',report['keyring']['path'],'--status-fd','1','--verify',report['release']['path']]
    require(report['signature_command']==command,'Signature command differs')
    process=subprocess.run(command,capture_output=True,timeout=30)
    valid=[value.decode() for value in re.findall(rb'^\[GNUPG:\] VALIDSIG ([0-9A-F]+) ',process.stdout,re.M)]
    require(process.returncode==0 and valid==report['valid_signature_fingerprints'],'Saved signature no longer verifies')
    signed=signed_index(report['release']['path'],report['index']['path'])
    plan=json.loads(read(report['package_plan']))
    require(plan['host_packages']=={} and set(plan['selected'])==set(report['packages']),
            'Package plan inventory differs')
    expected={}
    for name,package in sorted(report['packages'].items()):
        row=package['metadata'];read(package['file'])
        require(row==plan['selected'][name]==signed.get((name,row['Version'],row['Architecture'])) and
            package['file']['sha256']==row['SHA256'] and package['file']['bytes']==int(row['Size']),
            'Runtime package is not the signed package')
        expected.update(archive_files(package['file']['path']))
    require(expected==report['runtime_files']==runtime_files(Path(report['runtime'])),
            'Runtime differs from complete signed package contents')
    require(report['signature_returncode']==0 and len(report['valid_signature_fingerprints'])>=1,
            'Missing original signature verification')
    return report
