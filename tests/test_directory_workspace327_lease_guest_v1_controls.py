#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compiled privileged counterexamples and independent physical-capture controls."""
from __future__ import annotations
import argparse,copy,json,struct,sys,traceback
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_directory_workspace327_lease_guest_v1 as driver
from directory_workspace327_lease_guest_v1_observer import observe
adoption,support=driver.adoption,driver.support
save,identity,sha,elf=driver.save,driver.identity,driver.sha,driver.elf
MUTANTS=(
 ('collapse-domain-owner',b'  selected:u64 = int.mul.wrap(domain,twice)',b'  selected:u64 = const() {"value":0}',38),
 ('skip-free-generation',b'  step:u64 = const() {"value":4}',b'  step:u64 = const() {"value":8}',43))

def native_control(production,base,out,name,old,new,failed_call):
    out.mkdir();r=dict(schema='heptakernel.directory327-lease-native-control.v1',status='RUNNING',
      output=str(out),control=name,commands=[],guests=[],control_only=True,expected_failure=failed_call)
    try:
        original=(ROOT/'src/directory_workspace327_lease.hepta').read_bytes()
        assert original.count(old)==1 and new not in original
        changed=original.replace(old,new);assert changed.replace(new,old)==original
        r['mutation']=dict(original_sha256=sha(original),changed_sha256=sha(changed),old=old.decode(),new=new.decode(),exact_single_inverse=True)
        row=adoption.compile_pair(r,out,'lease',changed,base['compilers']['kernel']['path'],privileged=True)
        control=copy.deepcopy(base);control['privileged_objects']['lease']=row
        tools={k:v['path'] for k,v in production['tools'].items()};prior=Path(production['output'])
        command=lambda label,argv:adoption.command(r,out,label,argv)
        renamed=out/'lease-renamed.o';command('rename',[tools['objcopy'],'--redefine-sym','f0=directory327_lease',row['path'],str(renamed)])
        objects=[prior/'boot-0.o',prior/'caller-0.o',*[Path(base['objects'][k]['path']) for k in adoption.LINK_ORDER],
                 prior/'activation.o',prior/'alias_retire.o',renamed]
        guest=out/'guest.elf';command('link',[tools['ld'],'--build-id=none','-m','elf_x86_64','-T',str(ROOT/driver.OWN[2]),'-o',str(guest),*map(str,objects)])
        image=out/'guest32.elf';command('elf32',[tools['objcopy'],'-O','elf32-i386',str(guest),str(image)])
        parsed=elf(guest.read_bytes());r['symbols']={n:v['value'] for n,v in parsed['symbols'].items() if n}
        r['symbols']['images1']=r['symbols']['images']+28672;r['symbols']['candidate_tables1']=r['symbols']['candidate_tables']+24576
        r['binding']=support.bind_objects(control,guest);r['stack']=support.prove_stack(guest,r['binding'],tools['objdump'])
        r['image']=identity(image);r['executable']=identity(guest)
        for machine in ('pc','q35'):
            driver.run_guest(r,out,image,production['qemu']['path'],machine,expected_failure=failed_call)
        r['status']='DETECTED';r['actual_hia_compiles']=2;r['actual_guest_executions']=2
    except BaseException as error:
        r.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:
        r['output_files']={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*')) if p.is_file() and p!=out/'report.json'}
        save(out/'report.json',r)
    return r

def capture_controls(production,out):
    out.mkdir();g=production['guests'][0];original=Path(g['physical_memory']['path']).read_bytes();s=production['symbols']
    event=s['observations']+128+32*32
    changes=(('payload-tail',0x767000-1,1),('last-leaf',s['images']+1894*8,4),
      ('loader-alias',s['images']+1552*8,1),('claim-phase',s['claim'],1),
      ('wrong-event-root',event+21*608+24,1),('fault-address',s['observations']+128,1),
      ('event-result',event+21*608+8,1),('final-token',s['lease_state']+64,1),
      ('actual-user-frame',s['images']+2560*8,0x10),('canonical-root-reference',s['candidate_tables']+1894*8,4))
    results=[]
    for name,at,mask in changes:
        candidate=bytearray(original);candidate[at]^=mask
        p=out/(name+'.bin');p.write_bytes(candidate)
        try:
            observe(p,s,executable=production['executable']['path'],frames={k:v['path'] for k,v in g['task_frames'].items()},registers=g['registers'])
        except (AssertionError,ValueError,IndexError,struct.error) as error:
            results.append(dict(name=name,status='DETECTED',offset=at,mask=mask,error=type(error).__name__,physical_capture=identity(p)))
        else:raise AssertionError(('capture control accepted',name))
    save(out/'report.json',dict(status='PASS',controls=results,subject_executions=0))
    return results

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',required=True);p.add_argument('--output',required=True)
    args=p.parse_args();out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    r=dict(schema='heptakernel.directory327-lease-guest-controls.v1',status='RUNNING',output=str(out),native=[],capture=[])
    try:
        production=driver.verify(args.report);base=json.loads(Path(production['adoption_report']['path']).read_bytes())
        r['production_report']=identity(args.report);r['source_inputs']={}
        for path in [*driver.paths(),Path(__file__).resolve()]:
            dest=out/'inputs'/path.relative_to(ROOT);dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(path.read_bytes())
            r['source_inputs'][str(path.relative_to(ROOT))]=identity(path)
        for name,old,new,call in MUTANTS:
            result=native_control(production,base,out/name,name,old,new,call)
            r['native'].append(dict(name=name,report=identity(out/name/'report.json'),status=result['status']))
            save(out/'report.json',r)
        r['capture']=capture_controls(production,out/'capture-controls')
        r.update(status='PASS',actual_hia_compiles=4,actual_guest_executions=4,native_mutants_detected=2,capture_controls_detected=len(r['capture']))
    except BaseException as error:
        r.update(status='FAIL',error=repr(error),traceback=traceback.format_exc());raise
    finally:save(out/'report.json',r)
    print(json.dumps({k:r[k] for k in ('status','actual_hia_compiles','actual_guest_executions','native_mutants_detected','capture_controls_detected')}))
if __name__=='__main__':main()
