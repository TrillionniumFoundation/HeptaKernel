#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute identical alpha/beta ELF bytes under Linux and three CPL3 execs."""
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
from build_guest_file_reexec import PREFIX,CASES,REFUSALS,CONTROLS,verify_linked,programs
from guest_file_reexec_scenario import expected_state


def sha(data):return hashlib.sha256(data).hexdigest()


def linux_reference(images,output):
    assert sys.platform=='linux' and os.uname().machine=='x86_64'
    parent,child=images['parent'],images['child']
    syscall=C.CDLL(None,use_errno=True).syscall;syscall.restype=C.c_long
    def raw(nr,*args):
        C.set_errno(0);value=syscall(C.c_long(nr),*(C.c_ulonglong(v&((1<<64)-1)) for v in args))
        return -C.get_errno() if value==-1 else value
    with tempfile.TemporaryDirectory(prefix='heptakernel-reexec-') as directory:
        root=Path(directory);(root/'alpha').write_bytes(parent);(root/'beta').write_bytes(b'UVWXYZ')
        for name in ('alpha','beta'):(root/name).chmod(0o700)
        read,write=os.pipe();report_fd=raw(72,write,1030,64);assert report_fd>=64;os.close(write)
        names={PATH:C.create_string_buffer(b'alpha'),BETA:C.create_string_buffer(b'beta'),MISSING:C.create_string_buffer(b'alphb')}
        argument=C.create_string_buffer(b'alpha');argv=(C.c_void_p*2)(C.addressof(argument),0)
        pid=os.fork()
        if pid==0:
            try:
                os.chdir(directory)
                for fd in range(64):raw(3,fd)
                model=Model();history=[]
                for phase,case in enumerate(prefix(parent)):
                    kind,nr,a,b,c,d,wanted,payload=case
                    if kind=='open':value=raw(nr,a,C.addressof(names[b]),c,d)
                    elif kind=='pwrite':
                        data=C.create_string_buffer(payload);value=raw(nr,a,C.addressof(data),c,d)
                    elif kind=='exec':value=raw(nr,C.addressof(names[a]),-1 if b==-1 else C.addressof(argv),c)
                    elif kind in ('dup','close'):value=raw(nr,a)
                    elif kind=='truncate':value=raw(nr,a,b)
                    elif kind=='seek':value=raw(nr,a,b,c)
                    else:raise AssertionError(kind)
                    assert value==wanted,(phase,case,value,wanted);advance(model,case);descriptors={}
                    for fd,(_,obj,clo) in enumerate(model.fds):
                        flag=raw(72,fd,1)
                        if obj is None:assert flag==-9;continue
                        cursor=raw(8,fd,0,1);assert cursor==model.ofds[obj][2] and flag==int(clo)
                        descriptors[str(fd)]={'cursor':cursor,'cloexec':flag}
                    history.append({'phase':phase,'syscall':nr,'result':value,'descriptors':descriptors})
                assert os.pread(6,4096,0)==parent and os.pread(2,4096,0)==b'UVWXYZ'
                os.write(report_fd,json.dumps({'prefix':history,'status':'READY_FOR_EXEC'}).encode())
                result=raw(59,C.addressof(names[PATH]),C.addressof(argv),0)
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
        assert (root/'alpha').read_bytes()==parent and (root/'beta').read_bytes()==b'TAIL'+child[4:]
        _,trace=expected_state(parent,child)
        report={'status':'PASS','linux_release':os.uname().release,'matching_raw_prefix_calls':len(observed['prefix']),
                'prefix':observed['prefix'],'actual_identical_elf_sequence':['alpha','beta','alpha'],
                'payloads':{name:{'bytes':len(data),'sha256':sha(data)} for name,data in images.items()},
                'program_exit_status':0,'total_program_syscalls':len(trace),'user_checked_payload_calls':len(trace)-24,
                'new_program_observations':'fresh BSS/argv, CLOEXEC release, shared and independent cursors, writable-executable and bad-ELF failure, old inode write exclusion released twice, alpha image restored, final beta write',
                'final_alpha_sha256':sha(parent),'final_beta_sha256':sha(b'TAIL'+child[4:]),'full_linux_acceptance':'HOLD'}
        Path(output).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');return report


def main(qemu):
    os.chdir(Path(__file__).resolve().parents[1]);build=Path('build')
    manifest=json.loads((build/(PREFIX+'-build-report.json')).read_bytes())
    for path,digest in manifest['inputs'].items():assert sha(Path(path).read_bytes())==digest,path
    images={stage:Path('build',f'{PREFIX}-ok-{stage}.bin').read_bytes() for stage in ('parent','child')}
    linux=linux_reference(images,build/(PREFIX+'-linux-oracle.json'));observations=[]
    for case in CASES:
        record=manifest['cases'][case];elf=Path(record['elf']);image=Path(record['image'])
        assert sha(elf.read_bytes())==record['elf_sha256'] and sha(image.read_bytes())==record['image_sha256']
        for path,digest in record['fixtures'].items():assert sha(Path(path).read_bytes())==digest,path
        for meta in record['objects'].values():
            assert sha(Path(meta['object']).read_bytes())==meta['object_sha256'] and sha(Path(meta['source']).read_bytes())==meta['source_sha256']
        payloads={stage:Path('build',f'{PREFIX}-{case}-{stage}.bin').read_bytes() for stage in ('parent','child')}
        verify_linked(elf,image,record['objects'],payloads,record['tables'],record['old_program_syscalls'])
        for machine in ('pc','q35'):
            trace=build/f'{PREFIX}-{machine}-{case}.trace';log=build/f'{PREFIX}-{machine}-{case}.log'
            command=[qemu,'-accel','tcg','-machine',machine,'-cpu','max','-m','128M','-display','none','-monitor','none','-serial','stdio','-no-reboot',
                '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-kernel',str(image),'-d','int','-D',str(trace)]
            result=subprocess.run(command,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=20);log.write_bytes(result.stdout)
            lines=result.stdout.splitlines();frames=lines.count(b'HIA GUEST OPEN FRAME ADMITTED')
            publications=lines.count(b'HIA FILE EXEC NATIVE PDPT CLOEXEC PUBLISHED')
            unchanged=lines.count(b'HIA FILE EXEC OLD IMAGE MAP FD OFD UNCHANGED')
            bank_prefix=b'HIA FILE REEXEC OBSERVED BANK '
            banks=[tuple(int(value,16) for value in line[len(bank_prefix):].split()) for line in lines if line.startswith(bank_prefix)]
            if case not in CONTROLS:
                assert result.returncode==45 and lines.count(b'HIA CPL3 CANONICAL FILE EXECVE PASS')==1,(case,machine,result.returncode,result.stdout)
                assert frames==record['calls'] and publications==3 and unchanged==8+int(case in REFUSALS),(case,frames,publications,unchanged)
                assert banks==[(2,0x800000,1,1003),(3,0x803000,2,2001),(4,0x800000,1,1005)],(case,banks)
            else:
                assert result.returncode==35 and b'HIA CPL3 CANONICAL FILE EXECVE PASS' not in lines,(case,machine,result.returncode,result.stdout)
                wanted={'stale-executable-pin':(42,2,6),'stale-exec-generation':(37,1,6)}[case]
                assert (frames,publications,unchanged)==wanted,(case,frames,publications,unchanged,result.stdout)
                assert any(x in lines for x in (b'HIA GUEST OPEN USER MISMATCH',b'HIA GUEST OPEN STATE MISMATCH'))
                if case=='stale-executable-pin':
                    assert banks==[(2,0x800000,1,1003),(3,0x803000,1,1003)]
                    rip=f'{record["tables"]["child"]["rex_bad"]:016x}'
                    assert f'v=06 e=0000 i=0 cpl=3 IP=0043:{rip}' in trace.read_text()
                else:assert banks==[(2,0x800000,1,1003)]
            assert lines.count(b'HEPTAKERNEL NATIVE HIA INITIAL USER IRET ENTRY')==1
            observations.append({'case':case,'machine':machine,'exit':result.returncode,'frames':frames,'native_publications':publications,
                'old_state_unchanged':unchanged,'bank_observations':banks,'log_sha256':sha(result.stdout),'trace_sha256':sha(trace.read_bytes()),'image_sha256':record['image_sha256']})
            print(machine,case,'PASS' if case not in CONTROLS else 'CONTROL REJECTED',frames,publications,unchanged)
    report={'status':'PASS','runs':len(observations),'observations':observations,'linux_oracle_sha256':sha((build/(PREFIX+'-linux-oracle.json')).read_bytes()),
            'qualified_successful_execs_per_process':3,'full_linux_acceptance':'HOLD','all_target_code_hia':False}
    (build/(PREFIX+'-validation.json')).write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='--linux-only':
        images,_=programs();print(json.dumps(linux_reference(images,Path('build',PREFIX+'-linux-oracle.json'))))
    else:main(sys.argv[1])
