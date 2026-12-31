#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Freeze the exact source and pinned upstream inputs before CAS32 CI execution."""
from __future__ import annotations
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 core CI preparation requires assertions')
sys.dont_write_bytecode = True
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import types

def require(condition, message):
    if not condition:
        raise ValueError(message)

def module(path):
    loaded=types.ModuleType('_atomic32_ci_source_reader')
    loaded.__file__=str(path)
    exec(compile(path.read_bytes(),str(path),'exec',dont_inherit=True),loaded.__dict__)
    return loaded

def safe_relative(name):
    path=PurePosixPath(name)
    require(isinstance(name,str) and name and str(path)==name and not path.is_absolute() and
            '\\' not in name and '\0' not in name and all(x not in ('','.','..') for x in path.parts),
            'Unsafe source path')
    return path

def write(path,raw,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw);stream.flush();os.fsync(stream.fileno())
    path.chmod(mode)
    require(path.read_bytes()==raw,'Write/readback differs: '+str(path))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--upstream-root',type=Path,required=True)
    args=parser.parse_args()
    root=args.root.resolve(strict=True);checkout=Path.cwd().resolve()
    upstream=args.upstream_root.resolve(strict=True)
    require(root.is_dir() and stat.S_IMODE(root.stat().st_mode)==0o700 and not root.is_relative_to(checkout),
            'Fresh private evidence root outside checkout')
    require(not (root/'context.json').exists() and not (root/'sources').exists() and
            not (root/'upstream').exists(), 'Source evidence already exists')
    reader=module(checkout/'tools/read_linux_atomic32_core_ci_v1.py')
    context=dict(schema='heptakernel.atomic32-core-native-ci-source.v1',status='FAIL',
        source_commit=None,expected_commit=os.environ['GITHUB_SHA'],checkout=str(checkout),
        upstream_checkout=str(upstream),upstream_commit=None,source_inputs={},upstream_inputs={},
        upstream_modes={},commands=[],github={key:os.environ.get(key) for key in (
            'GITHUB_RUN_ID','GITHUB_RUN_ATTEMPT','GITHUB_EVENT_NAME')},
        compiler_calls_at_source_freeze=0,native_subject_calls_at_source_freeze=0,
        guest_executions_at_source_freeze=0,runtime_qualified=False,default_runtime_adopted=False,
        full_linux_acceptance='HOLD')
    def save():
        context['source_files']=len(context['source_inputs'])
        context['source_bytes']=sum(row['bytes'] for row in context['source_inputs'].values())
        context['upstream_files']=len(context['upstream_inputs'])
        (root/'context.json').write_text(json.dumps(context,sort_keys=True,indent=2)+'\n')
    save()
    def git(label,directory,arguments):
        executable=Path(shutil.which('git')).resolve(strict=True)
        argv=[str(executable),'-c','safe.directory='+str(directory),'-C',str(directory),*arguments]
        row=dict(label=label,argv=argv,started=False,exit_code=None)
        context['commands'].append(row)
        argv_path=root/('source-git-'+label+'.argv.json')
        write(argv_path,(json.dumps(argv)+'\n').encode());row['argv_file']=reader.identity(argv_path);save()
        process=None
        try:
            process=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            row['started']=True;save()
            try:
                stdout,stderr=process.communicate(timeout=120)
            except subprocess.TimeoutExpired:
                process.kill();stdout,stderr=process.communicate();row['timed_out']=True
            row['exit_code']=process.returncode
            for field,raw in (('stdout',stdout),('stderr',stderr)):
                path=root/('source-git-'+label+'.'+field);write(path,raw);row[field]=reader.identity(path)
            path=root/('source-git-'+label+'.exitcode')
            write(path,(str(process.returncode)+'\n').encode());row['exitcode_file']=reader.identity(path)
            save()
            require(not row.get('timed_out') and row['exit_code']==0,'Git observation failed: '+label)
            return stdout
        except OSError as error:
            row['launch_error']=repr(error);save();raise
    def index(raw):
        rows={}
        for record in raw.split(b'\0'):
            if not record:continue
            metadata,name=record.split(b'\t',1)
            mode,blob,stage=metadata.decode('ascii').split();name=name.decode('utf-8')
            safe_relative(name)
            require(name not in rows and stage=='0', 'Conflicted or repeated index entry')
            rows[name]=dict(mode=mode,blob=blob)
        return rows
    try:
        context.update(python=reader.identity(sys.executable),python_version=sys.version,
            tools={name:reader.identity(shutil.which(name)) for name in
                   ('git','as','ld','nm','objcopy','objdump','cc','make')},
            os_release=Path('/etc/os-release').read_text(),kernel_release=os.uname().release)
        lines=(checkout/'.github/workflows/hia-production-kernel-entry-v3.yml').read_text().splitlines(keepends=True)
        starts=[i for i,line in enumerate(lines) if 'cat > "$root/archive-evidence.py"' in line]
        require(len(starts)==1,'Original archiver marker')
        start=starts[0]+1;end=next(i for i in range(start,len(lines)) if lines[i].strip()=='PYCODE')
        require(all(line.startswith('          ') for line in lines[start:end]),'Original archiver indentation')
        archive=''.join(line[10:] for line in lines[start:end]).encode()
        require(len(archive)==2842 and hashlib.sha256(archive).hexdigest()==reader.ARCHIVER_SHA256,
                'Original archiver bytes')
        if (root/'archive-evidence.py').exists():
            require(reader.raw_file(root/'archive-evidence.py')==archive,'Existing archiver bytes differ')
        else:
            write(root/'archive-evidence.py',archive)
        context['archiver']=reader.identity(root/'archive-evidence.py');save()
        head=git('checkout-head',checkout,['rev-parse','HEAD']).decode().strip()
        require(head==context['expected_commit'], 'Checkout does not match the event commit')
        context['source_commit']=head
        checkout_index=index(git('checkout-index',checkout,['ls-files','--stage','-z']))
        for name in reader.input_names(checkout):
            safe_relative(name)
            require(name in checkout_index,'Missing tracked input: '+name)
            expected=checkout_index[name]
            require(expected['mode'] in ('100644','100755'),'Unsupported input Git mode')
            path=checkout/name;raw=reader.raw_file(path)
            require(reader.git_blob(raw)==expected['blob'],'Checkout differs from its exact Git input: '+name)
            row=reader.identity(path)
            row.update(mode=stat.S_IMODE(path.stat().st_mode),
                git_blob_sha1=expected['blob'],git_mode=expected['mode'])
            write(root/'sources'/name,raw,row['mode']);context['source_inputs'][name]=row
        upstream_head=git('upstream-head',upstream,['rev-parse','HEAD']).decode().strip()
        require(upstream_head==reader.UPSTREAM_COMMIT,'Pinned upstream source commit differs')
        context['upstream_commit']=upstream_head
        upstream_index=index(git('upstream-index',upstream,['ls-files','--stage','-z']))
        manifest=json.loads(reader.raw_file(checkout/reader.UPSTREAM_MANIFEST))
        require(manifest['repository']=='TrillionniumFoundation/Hepta' and
                manifest['commit']==reader.UPSTREAM_COMMIT and len(manifest['files'])==559,'Pinned upstream manifest')
        for entry in manifest['files']:
            name=entry['path'];safe_relative(name)
            require(name not in context['upstream_inputs'] and name in upstream_index,
                    'Repeated or missing upstream source')
            expected=upstream_index[name]
            require(expected['mode'] in ('100644','100755') and expected['blob']==entry['git_blob_sha1'],
                    'Upstream tracked identity')
            original=upstream/name;raw=reader.raw_file(original);mode=stat.S_IMODE(original.stat().st_mode)
            require(len(raw)==entry['bytes'] and reader.git_blob(raw)==entry['git_blob_sha1'],
                    'Upstream Python bytes differ: '+name)
            retained=root/'upstream'/name;write(retained,raw,mode)
            context['upstream_inputs'][name]=dict(original=reader.identity(original),retained=reader.identity(retained))
            context['upstream_modes'][name]=mode
        context['status']='SOURCE_FREEZE_PASS';save()
        reader.source_readback(root,checkout)
    except BaseException as error:
        context['status']='FAIL';context['error']=repr(error);save();raise
    save()
    print(json.dumps(dict(status=context['status'],source_commit=head,source_files=context['source_files'],
        upstream_commit=context['upstream_commit'],upstream_files=context['upstream_files'],
        new_compiler_invocations=0,new_native_calls=0,new_guest_executions=0),sort_keys=True))

if __name__=='__main__':
    main()
