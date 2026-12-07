#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute identical ELF file bytes under raw Linux and the real CPL3 caller."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
sys.path.insert(0,str(Path(__file__).resolve().parent))
from guest_file_exec_scenario import prefix,advance,Model,PATH,BETA,MISSING
from build_guest_file_exec import PREFIX,CASES,REFUSALS,CONTROLS,verify_linked,program


def sha(data):return hashlib.sha256(data).hexdigest()


def linux_reference(image,output,*,vectors=False):
    assert sys.platform=='linux' and os.uname().machine=='x86_64'
    syscall=C.CDLL(None,use_errno=True).syscall;syscall.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);value=syscall(C.c_long(nr),*(C.c_ulonglong(v&((1<<64)-1)) for v in args))
        return -C.get_errno() if value==-1 else value
    with tempfile.TemporaryDirectory(prefix='heptakernel-exec-') as directory:
        root=Path(directory);(root/'alpha').write_bytes(image);(root/'alpha').chmod(0o700);(root/'beta').write_bytes(b'UVWXYZ')
        read,write=os.pipe();report_fd=raw(72,write,1030,64);assert report_fd>=64;os.close(write)
        names={PATH:C.create_string_buffer(b'alpha'),BETA:C.create_string_buffer(b'beta'),MISSING:C.create_string_buffer(b'alphb')}
        argument=C.create_string_buffer(b'alpha');argv=(C.c_void_p*2)(C.addressof(argument),0)
        exec_argv,exec_envp=C.addressof(argv),0
        if vectors:
            from guest_file_exec_vectors_scenario import ARGS,ENV
            arguments=[C.create_string_buffer(value) for value in ARGS]
            environment=[C.create_string_buffer(value) for value in ENV]
            vector_argv=(C.c_void_p*(len(arguments)+1))(*(C.addressof(value) for value in arguments),0)
            vector_envp=(C.c_void_p*(len(environment)+1))(*(C.addressof(value) for value in environment),0)
            exec_argv,exec_envp=C.addressof(vector_argv),C.addressof(vector_envp)
        pid=os.fork()
        if pid==0:
            try:
                os.chdir(directory)
                for fd in range(64):raw(3,fd)
                model=Model();history=[]
                for phase,row in enumerate(prefix(image)):
                    kind,nr,a,b,c,d,wanted,payload=row
                    if kind=='open':value=raw(nr,a,C.addressof(names[b]),c,d)
                    elif kind=='pwrite':
                        data=C.create_string_buffer(payload);value=raw(nr,a,C.addressof(data),c,d)
                    elif kind=='exec':
                        argptr=-1 if b==-1 else C.addressof(argv)
                        value=raw(nr,C.addressof(names[a]),argptr,c)
                    elif kind=='dup':value=raw(nr,a)
                    elif kind=='close':value=raw(nr,a)
                    elif kind=='truncate':value=raw(nr,a,b)
                    elif kind=='seek':value=raw(nr,a,b,c)
                    else:raise AssertionError(kind)
                    assert value==wanted,(phase,row,value,wanted)
                    advance(model,row);descriptors={}
                    for fd,(_,obj,clo) in enumerate(model.fds):
                        flag=raw(72,fd,1)
                        if obj is None:assert flag==-9;continue
                        cursor=raw(8,fd,0,1);assert cursor==model.ofds[obj][2] and flag==int(clo),(phase,fd,cursor,flag)
                        descriptors[str(fd)]={'cursor':cursor,'cloexec':flag}
                    history.append({'phase':phase,'syscall':nr,'result':value,'descriptors':descriptors})
                assert os.pread(6,4096,0)==image and os.pread(2,4096,0)==b'UVWXYZ'
                os.write(report_fd,json.dumps({'prefix':history,'status':'READY_FOR_EXEC'}).encode())
                result=raw(59,C.addressof(names[PATH]),exec_argv,exec_envp)
                raise AssertionError(('successful execve unexpectedly returned',result))
            except BaseException as error:
                os.write(report_fd,('\nERROR '+repr(error)).encode());os._exit(111)
        os.close(report_fd);chunks=[]
        while True:
            chunk=os.read(read,65536)
            if not chunk:break
            chunks.append(chunk)
        os.close(read);_,status=os.waitpid(pid,0);text=b''.join(chunks)
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status)==0,(status,text)
        observed=json.loads(text);assert observed['status']=='READY_FOR_EXEC'
        assert (root/'alpha').read_bytes()==image and (root/'beta').read_bytes()==b'UVGOEXEC'
        report={'status':'PASS','linux_release':os.uname().release,'file_sha256':sha(image),'file_bytes':len(image),
            'matching_raw_prefix_calls':len(observed['prefix']),'prefix':observed['prefix'],
            'actual_execve_entered_identical_elf':True,'program_exit_status':0,
            'new_program_observations':'argc/argv/auxv, BSS zeroes, CLOEXEC EBADF, preserved independent/shared cursors, file reads and textbusy opens, writes, freed FD/OFD reuse',
            'final_beta_hex':b'UVGOEXEC'.hex(),'full_linux_acceptance':'HOLD'}
        if vectors:
            from guest_file_exec_vectors_scenario import metadata
            report['vector_workload']=metadata()
        Path(output).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1]);build=Path('build')
    manifest=json.loads((build/(PREFIX+'-build-report.json')).read_text())
    for path,digest in manifest['inputs'].items():assert sha(Path(path).read_bytes())==digest,path
    normal=Path('build',PREFIX+'-ok-program.bin').read_bytes()
    linux=linux_reference(normal,build/(PREFIX+'-linux-oracle.json'),vectors='vector_workload' in manifest);observations=[]
    for case in CASES:
        record=manifest['cases'][case];elf=Path(record['elf']);image=Path(record['image'])
        assert sha(elf.read_bytes())==record['elf_sha256'] and sha(image.read_bytes())==record['image_sha256']
        for path,digest in record['fixtures'].items():assert sha(Path(path).read_bytes())==digest,path
        for meta in record['objects'].values():
            assert sha(Path(meta['object']).read_bytes())==meta['object_sha256'] and sha(Path(meta['source']).read_bytes())==meta['source_sha256']
        payload=Path('build',f'{PREFIX}-{case}-program.bin').read_bytes()
        verify_linked(elf,image,record['objects'],payload,record['program_sites'],record['old_program_syscalls'])
        for machine in ('pc','q35'):
            trace=build/f'{PREFIX}-{machine}-{case}.trace';log=build/f'{PREFIX}-{machine}-{case}.log'
            command=[qemu,'-accel','tcg','-machine',machine,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace)]
            result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20);log.write_bytes(result.stdout)
            lines=result.stdout.splitlines();positive=case not in CONTROLS
            if positive:
                assert result.returncode==45 and lines.count(b'HIA CPL3 CANONICAL FILE EXECVE PASS')==1,(case,machine,result.returncode,result.stdout)
                assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==record['calls']
                assert lines.count(b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED')==1
                assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==5+int(case in REFUSALS)
                assert lines.count(b'HIA FILE EXEC OLD CODE HARDWARE FAULT PASS')==int(case=='old-code-fault')
                if case=='old-code-fault':
                    raw=trace.read_text();rip=f'{record["old_code_probe_rip"]:016x}'
                    assert f'v=0e e=0004 i=0 cpl=3 IP=0043:{rip}' in raw and 'CR2=0000000000500000' in raw
            else:
                assert result.returncode==35 and b'HIA CPL3 CANONICAL FILE EXECVE PASS' not in lines,(case,machine,result.returncode,result.stdout)
                assert any(x in lines for x in (b'HIA GUEST OPEN USER MISMATCH',b'HIA GUEST OPEN STATE MISMATCH'))
                expected_frames={'omit-cloexec-publication':25,'omit-page-validation':24,'omit-open-textbusy':36,'omit-writer-textbusy':12}
                assert lines.count(b'HIA GUEST OPEN FRAME ADMITTED')==expected_frames[case],(case,result.stdout)
                assert lines.count(b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED')==1
                assert lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')==(0 if case=='omit-writer-textbusy' else 5)
                if case in ('omit-cloexec-publication','omit-open-textbusy','omit-page-validation'):
                    raw=trace.read_text();rip=f'{record["new_user_bad_rip"]:016x}'
                    assert f'v=06 e=0000 i=0 cpl=3 IP=0043:{rip}' in raw,(case,raw[-2000:])
            assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
            observations.append({'case':case,'machine':machine,'exit':result.returncode,'image_sha256':record['image_sha256'],
                'log_sha256':sha(result.stdout),'trace_sha256':sha(trace.read_bytes()),'frames':lines.count(b'HIA GUEST OPEN FRAME ADMITTED'),
                'old_state_unchanged':lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED'),
                'native_publications':lines.count(b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED')})
            print(machine,case,'PASS' if positive else 'CONTROL REJECTED',observations[-1]['frames'])
    report={'status':'PASS','runs':len(observations),'observations':observations,'linux_oracle_sha256':sha((build/(PREFIX+'-linux-oracle.json')).read_bytes()),
            'full_linux_acceptance':'HOLD','all_target_code_hia':False,'remaining_assembly':'bootstrap, syscall capture/return and independent observers'}
    (build/(PREFIX+'-validation.json')).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--linux-only':
        image,_,_=program(False);print(json.dumps(linux_reference(image,Path('build',PREFIX+'-linux-oracle.json'))))
    else:main(sys.argv[1])
