#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run all independently linked broader cases through physical PC/Q35 trace gates."""
from pathlib import Path
import argparse,concurrent.futures,json,subprocess,sys,time
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_route_physical_cpl3_profiles as profiles
def run_job(buildroot,out,name,board,qemu):
    build=buildroot/name;deadline=time.monotonic()+300
    while not (build/'report.json').is_file():
        if time.monotonic()>deadline:raise TimeoutError(('linked profile unavailable',name))
        time.sleep(.5)
    assert json.loads((build/'report.json').read_bytes())['status']=='LINKED'
    guest=out/(name+'-'+board);log=out/(name+'-'+board+'.log')
    with log.open('wb') as f:
        subprocess.run([sys.executable,'-I','-S','-B',ROOT/'tests/test_directory_route_physical_cpl3_profiles.py',
          '--build',build,'--output',guest,'--qemu',qemu,'--board',board,'--trace'],stdout=f,stderr=f,check=True,timeout=1200)
        saved=out/(name+'-'+board+'-saved.json')
        subprocess.run([sys.executable,'-I','-S','-B',ROOT/'tests/directory_route_physical_cpl3_profiles_observer.py',
          '--guest',guest,'--linked',build/'image.elf64','--output',saved],stdout=f,stderr=f,check=True,timeout=300)
    r=json.loads(saved.read_bytes());assert r['status']=='PASS'
    return dict(profile=name,board=board,selected=r['actual_selected_syscalls'],captures=r['actual_capture_boundaries'],
                records=r['complete_directory_records'],returns=r['actual_user_returns'])
def main():
    p=argparse.ArgumentParser()
    for k in ('build-root','output'):p.add_argument('--'+k,required=True)
    p.add_argument('--qemu')
    p.add_argument('--profile',choices=profiles.PROFILES,action='append');p.add_argument('--verify-existing');a=p.parse_args()
    root=Path(a.output).resolve();root.mkdir(parents=True,exist_ok=False)
    build=Path(a.build_root).resolve();qemu=Path(a.qemu).resolve() if a.qemu else None
    assert bool(qemu)!=bool(a.verify_existing)
    def replay(name,board):
        guest=Path(a.verify_existing).resolve()/(name+'-'+board)
        saved=root/(name+'-'+board+'-saved.json')
        with (root/(name+'-'+board+'.log')).open('wb') as f:
            subprocess.run([sys.executable,'-I','-S','-B',ROOT/'tests/directory_route_physical_cpl3_profiles_observer.py',
                '--guest',guest,'--linked',build/name/'image.elf64','--output',saved],stdout=f,stderr=f,check=True,timeout=300)
        r=json.loads(saved.read_bytes());assert r['status']=='PASS'
        return dict(profile=name,board=board,selected=r['actual_selected_syscalls'],captures=r['actual_capture_boundaries'],
                    records=r['complete_directory_records'],returns=r['actual_user_returns'],new_guest=False)
    rows=[];failures=[]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        pending={(pool.submit(replay,name,board) if a.verify_existing else pool.submit(run_job,build,root,name,board,qemu)):(name,board)
                 for name in a.profile or profiles.PROFILES for board in ('pc','q35')}
        for job in concurrent.futures.as_completed(pending):
            name,board=pending[job]
            try:r=job.result();rows.append(r);print(r,flush=True)
            except Exception as e:failures.append(dict(name=name,board=board,error=repr(e)));print('FAIL',name,board,repr(e),flush=True)
            (root/'report.json').write_text(json.dumps(dict(status='PASS' if not failures and len(rows)==len(pending) else 'INCOMPLETE',rows=rows,failures=failures),indent=2,sort_keys=True)+'\n')
    assert not failures
if __name__=='__main__':main()
