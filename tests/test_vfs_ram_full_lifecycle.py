#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two persistent native slots, all single-slot operations and cross-file copies."""
import ctypes, errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_cross_copy.py')))
Q,R,CAP,STRIDE,MAX,build,bind,sha,req,state=[P[k] for k in ('Q','R','CAP','STRIDE','MAX','build','bind','sha','req','state')]
def zero_range(fd, offset, count, keep):
    fn=ctypes.CDLL(None,use_errno=True).fallocate64
    fn.argtypes=(ctypes.c_int,ctypes.c_int,ctypes.c_int64,ctypes.c_int64)
    fn.restype=ctypes.c_int
    ctypes.set_errno(0)
    got=fn(fd,0x11 if keep else 0x10,offset,count)
    assert (got,ctypes.get_errno())==((0,0) if count else (-1,errno.EINVAL)),('linux fallocate',offset,count,keep)
def exercise(single,cross,seed,steps):
    rng=random.Random(seed)
    live=ctypes.create_string_buffer(b'X'*7+state(1,0,0,b'Z'*CAP)*2+b'X'*5,2*STRIDE+12)
    base=ctypes.addressof(live)+7
    g=[1,1]; calls=0; counts={}
    def count(k):counts[k]=counts.get(k,0)+1
    def invoke(fn,q,slot,c,rc,rep,after):
        nonlocal calls
        raw=b'X'*3+q+b'X'*8
        src=ctypes.create_string_buffer(raw,len(raw))
        dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
        ptr=base if slot is None else base+slot*STRIDE
        got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,ptr,2*STRIDE if slot is None else STRIDE)
        calls+=1
        assert (got,dst.raw,src.raw,live.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),raw,b'X'*7+after+b'X'*5),('native',seed,calls,q.hex()[:96],got,rc)
    with tempfile.TemporaryDirectory(dir=Path.cwd()) as td:
      fds=[os.open(Path(td)/str(j),os.O_CREAT|os.O_EXCL|os.O_RDWR,0o600) for j in range(2)]
      try:
       for i in range(steps):
        old=ctypes.string_at(base,2*STRIDE); after=bytearray(old)
        sizes=[os.fstat(fd).st_size for fd in fds]; pos=[os.lseek(fd,0,os.SEEK_CUR) for fd in fds]
        for j in range(2):assert Q.unpack_from(old,j*STRIDE)==(g[j],sizes[j],pos[j])
        j=rng.randrange(2); k=1-j; op=rng.choice((0,1,2,3,4,5,6,7,8,9,10,11,12,12,13))
        n=rng.choice((0,1,32,128,4096,rng.randrange(CAP+1)))
        x=rng.choice((0,sizes[j],max(0,sizes[j]-1),rng.randrange(CAP+1)))
        y=rng.choice((0,sizes[k],CAP-1,CAP,rng.randrange(CAP+1)))
        if i<10:
          op,j,n,x,y=((8,0,64,0,0),(8,1,32,0,0),(2,0,0,17,0),(2,1,0,11,0),(12,0,8,0,100),(12,1,8,100,20),(12,0,8,64,0),(12,0,8,0,CAP),(12,0,8,0,CAP-1),(5,1,0,16,0))[i];k=1-j
        if i in (10,11,12,13,14,15,16,17,18,19):
          op,j,n,x,y={10:(11,0,32,128,0),11:(10,0,4,0,0),12:(13,0,8,0,32),13:(13,0,8,0,2),14:(12,0,8,32,200),15:(6,1,4,0,0),16:(0,1,4,0,0),17:(1,1,3,0,0),18:(11,1,0,0,0),19:(8,0,1,1,0)}[i];k=1-j
        a=j*STRIDE; b=k*STRIDE; change=False; rc=0; amount=0; extra=b''
        if op==12:
          q=req(j,g[j],g[k],n,x,y); m=min(n,max(0,sizes[j]-x))
          # Refuse either stale generation independently even for zero/EOF requests.
          invoke(cross,req(j,g[j]-1,g[k],n,x,y),None,48,5,R.pack(5,0,0,0),old)
          invoke(cross,req(j,g[j],g[k]-1,n,x,y),None,48,5,R.pack(5,0,0,0),old)
          count('source_stale');count('dest_stale')
          if m and y>=CAP:rc=7;count('no_space')
          else:
            amount=os.copy_file_range(fds[j],fds[k],min(n,CAP-y),x,y)
            assert amount==min(m,CAP-y)
            count('forward' if j==0 else 'reverse')
            count('positive' if amount else 'eof_or_zero')
            if amount:
              if y>sizes[k]:after[b+24+sizes[k]:b+24+y]=bytes(y-sizes[k]);count('gap')
              after[b+24+y:b+24+y+amount]=old[a+24+x:a+24+x+amount]
              change=True;g[k]+=1
          Q.pack_into(after,b,g[k],os.fstat(fds[k]).st_size,pos[k])
          rep=R.pack(rc,0,0,0) if rc else R.pack(0,amount,pos[k],g[k])
          invoke(cross,q,None,48,rc,rep,bytes(after))
          if change:invoke(cross,q,None,48,5,R.pack(5,0,0,0),bytes(after));count('stale_replay')
        else:
          q=Q.pack(op,g[j],n)
          if op==5:
            q=Q.pack(op,g[j],x);os.ftruncate(fds[j],x)
            lo,hi=sorted((sizes[j],x));after[a+24+lo:a+24+hi]=bytes(hi-lo)
            change=x!=sizes[j]
          elif op in (2,3,4):
            origin=(0,pos[j],sizes[j])[op-2]
            q=Q.pack(op,g[j],(x-origin)&MAX)
            assert os.lseek(fds[j],x-origin,(os.SEEK_SET,os.SEEK_CUR,os.SEEK_END)[op-2])==x
            change=x!=pos[j]
          elif op==0:
            extra=os.read(fds[j],n);amount=len(extra);change=bool(amount)
          elif op in (1,6):
            data=rng.randbytes(n);q+=data
            start=pos[j] if op==1 else sizes[j]
            if n and start>=CAP:rc=7
            elif n:
              chunk=data[:CAP-start]
              if op==1:amount=os.write(fds[j],chunk)
              else:
                afd=os.open(Path(td)/str(j),os.O_WRONLY|os.O_APPEND)
                try:
                  amount=os.write(afd,chunk)
                  os.lseek(fds[j],os.lseek(afd,0,os.SEEK_CUR),os.SEEK_SET)
                finally:os.close(afd)
              assert amount==len(chunk)
              if start>sizes[j]:after[a+24+sizes[j]:a+24+start]=bytes(start-sizes[j])
              after[a+24+start:a+24+start+amount]=chunk;change=True
          elif op==8:
            data=rng.randbytes(n);q+=struct.pack('<Q',x)+data
            if n and x>=CAP:rc=7
            elif n:
              chunk=data[:CAP-x];amount=os.pwrite(fds[j],chunk,x);assert amount==len(chunk)
              if x>sizes[j]:after[a+24+sizes[j]:a+24+x]=bytes(x-sizes[j])
              after[a+24+x:a+24+x+amount]=chunk;change=True
          elif op==7:
            q+=struct.pack('<Q',x);extra=os.pread(fds[j],n,x);amount=len(extra)
          elif op==9:
            q=Q.pack(op,g[j],0);amount=sizes[j];extra=struct.pack('<Q',CAP)
          elif op in (10,11):
            q+=struct.pack('<Q',x)
            if op==10:
              zero_range(fds[j],x,n,True)
              amount=min(n,max(0,sizes[j]-x));change=bool(amount)
              after[a+24+x:a+24+x+amount]=bytes(amount)
              count('keep_zero')
            elif not n:
              zero_range(fds[j],x,n,False);rc=2;count('grow_empty')
            elif n>CAP-x:rc=7;count('grow_no_space')
            else:
              zero_range(fds[j],x,n,False);amount=n;change=True
              lo=min(sizes[j],x);hi=x+n
              after[a+24+lo:a+24+hi]=bytes(hi-lo);count('grow_success')
          elif op==13:
            q=Q.pack(12,g[j],n)+struct.pack('<QQ',x,y)
            m=min(n,max(0,sizes[j]-x));effective=min(m,CAP-y)
            if m and y>=CAP:rc=7;count('same_no_space')
            else:
              overlap=effective>0 and max(x,y)<min(x+effective,y+effective)
              try:amount=os.copy_file_range(fds[j],fds[j],min(n,CAP-y),x,y)
              except OSError as exc:
                assert overlap and exc.errno==errno.EINVAL
                rc=2;count('same_overlap')
              else:
                assert not overlap and amount==effective
                if amount:
                  if y>sizes[j]:after[a+24+sizes[j]:a+24+y]=bytes(y-sizes[j])
                  after[a+24+y:a+24+y+amount]=old[a+24+x:a+24+x+amount]
                  change=True;count('same_positive')
                else:count('same_zero')
          g[j]+=int(change)
          Q.pack_into(after,a,g[j],os.fstat(fds[j]).st_size,os.lseek(fds[j],0,os.SEEK_CUR))
          rep=R.pack(rc,0,0,0) if rc else R.pack(0,amount,os.lseek(fds[j],0,os.SEEK_CUR),g[j])+extra
          invoke(single,q,j,4128,rc,rep,bytes(after));count('ordinary_'+str(op))
          if change:invoke(single,q,j,4128,5,R.pack(5,0,0,0),bytes(after))
        # Independently read both files after every operation without changing cursor.
        for h,fd in enumerate(fds):
          z=os.fstat(fd).st_size; p=os.lseek(fd,0,os.SEEK_CUR); off=h*STRIDE
          payload=os.pread(fd,CAP,0)
          assert bytes(after[off+24:off+24+z])==payload
          invoke(single,Q.pack(9,g[h],0),h,40,0,R.pack(0,z,p,g[h])+struct.pack('<Q',CAP),bytes(after))
          invoke(single,Q.pack(7,g[h],CAP)+struct.pack('<Q',0),h,4128,0,R.pack(0,z,p,g[h])+payload,bytes(after))
      finally:
       for fd in fds:os.close(fd)
    return calls,counts
def main():
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(compiler)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    src=Path(__file__).resolve().parents[1]/'src'
    objects={k:build(compiler,src/v,out/(k+'.so')) for k,v in [('single','vfs_ram_file_copy.hepta'),('cross','vfs_ram_cross_copy.hepta')]}
    single=bind(out/'single.so');cross=bind(out/'cross.so')
    results=[exercise(single,cross,0xAC00+i,512) for i in range(8)]
    cases={k:sum(c.get(k,0) for _,c in results) for k in sorted(set().union(*(c for _,c in results)))}
    assert all(cases.values()) and {'forward','reverse','positive','eof_or_zero','gap','no_space','stale_replay','ordinary_2','ordinary_5','ordinary_7','ordinary_8','same_positive','same_overlap','grow_success','grow_empty','grow_no_space','keep_zero'}<=cases.keys()
    assert all(cases.get('ordinary_'+str(op),0)>0 for op in (*range(12),13))
    controls=[
      ('source-stale','cross','vfs_ram_cross_copy.hepta','compare.eq(v_ee,v_eg)','compare.eq(v_eg,v_eg)'),
      ('dest-stale','cross','vfs_ram_cross_copy.hepta','compare.eq(v_ef,v_eh)','compare.eq(v_eh,v_eh)'),
      ('cross-gap','cross','vfs_ram_cross_copy.hepta','compare.lt(v_ji,v_jy)','compare.lt(v_ji,v_ji)'),
      ('cross-source','cross','vfs_ram_cross_copy.hepta','int.add.wrap(v_na,v_nx)','int.add.wrap(v_nc,v_nx)'),
      ('pwrite-offset','single','vfs_ram_file_copy.hepta','int.add.wrap(pk_off,pk_i)','int.add.wrap(pk_pos,pk_i)'),
      ('truncate-zero','single','vfs_ram_file_copy.hepta','compare.lt(tl_i,tl_end)','compare.lt(tl_i,tl_i)'),
      ('grow-gap','single','vfs_ram_file_copy.hepta','select(gp_gap,gp_sz,gp_off)','select(gp_gap,gp_off,gp_off)'),
      ('same-copy-byte','single','vfs_ram_file_copy.hepta','int.add.wrap(cx_src,cx_base)','int.add.wrap(cx_dst,cx_base)'),
      ('keep-zero-byte','single','vfs_ram_file_copy.hepta','zb_zero:u8 = const() {"value":0}','zb_zero:u8 = const() {"value":1}')]
    for name,unit,file,old,new in controls:
      data=(src/file).read_bytes();old,new=old.encode(),new.encode();assert data.count(old)==1,name
      mutant=out/(name+'.hepta');mutant.write_bytes(data.replace(old,new));so=out/(name+'.so')
      objects[name]=build(compiler,mutant,so)
      try:exercise(bind(so) if unit=='single' else single,bind(so) if unit=='cross' else cross,0xAC00,512)
      except AssertionError as exc:
        assert exc.args and isinstance(exc.args[0],tuple) and exc.args[0][0]=='native',(name,exc)
      else:raise AssertionError('missed mutation '+name)
      print('detected',name,flush=True)
    report=dict(negative_controls=len(controls),compiler=sha(compiler),objects=objects,native_calls=sum(n for n,_ in results),steps=4096,cases=cases,persistent_two_slot_state=True,linux_fallocate64=True,all_single_slot_operations=True,guest_vfs_checked=False,full_linux_acceptance='HOLD')
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
