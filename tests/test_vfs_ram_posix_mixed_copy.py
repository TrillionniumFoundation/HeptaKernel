#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Persistent mixed Linux file lifetimes including same-file copy."""
import ctypes, errno, json, os, random, runpy, struct, sys, tempfile
from pathlib import Path
P=runpy.run_path(str(Path(__file__).with_name('test_vfs_ram_file.py')))
Q,R,MAX,build,bind,sha=[P[k] for k in ('Q','R','MAX','build','bind','sha')]
CAP=4096
def kernel_zero_range(fd, offset, count, keep=True):
    """No emulation or unsupported-filesystem fallback in this mode."""
    call=ctypes.CDLL(None,use_errno=True).fallocate64
    call.argtypes=(ctypes.c_int,ctypes.c_int,ctypes.c_int64,ctypes.c_int64)
    call.restype=ctypes.c_int
    ctypes.set_errno(0)
    rc=call(fd,0x11 if keep else 0x10,offset,count)  # FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE
    observed=(rc,ctypes.get_errno())
    expected=(-1,errno.EINVAL) if not count else (0,0)
    if observed!=expected:
      raise OSError(observed[1],f'Linux ZERO_RANGE at ({offset}, {count}): {observed} != {expected}')

def exercise(fn, seed, steps, linux_zero=False):
    rng=random.Random(seed)
    g=1
    # Actual file starts empty; native storage outside logical EOF has sentinel bytes.
    live=ctypes.create_string_buffer(b'X'*7+Q.pack(g,0,0)+b'Z'*CAP+b'X'*5, CAP+36)
    addr=ctypes.addressof(live)+7
    calls=0; counts=[0]*13
    zero_cases={'within_eof':0,'crosses_eof':0,'at_or_beyond_eof':0,'empty_einval':0,'grow_inside':0,'grow_cross':0,'grow_beyond':0,'grow_at_eof':0,'grow_invalid_empty':0,'grow_no_space':0}
    # In real mode, use the repository volume rather than a possibly tmpfs /tmp.
    with tempfile.TemporaryDirectory(dir=Path.cwd() if linux_zero else None) as td:
      path=Path(td)/'oracle'
      fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_EXCL,0o600)
      afd=os.open(path,os.O_WRONLY|os.O_APPEND)
      try:
        def native(q,c,expected,after):
          nonlocal calls
          raw=b'X'*3+q+b'X'*8
          src=ctypes.create_string_buffer(raw,len(raw))
          dst=ctypes.create_string_buffer(b'X'*(c+14),c+14)
          rc,rep=expected
          got=fn(ctypes.addressof(src)+3,len(q),ctypes.addressof(dst)+5,c,addr,CAP+24)
          calls+=1
          assert (got,dst.raw,src.raw,live.raw)==(rc,b'X'*5+rep+b'X'*(c+9-len(rep)),raw,b'X'*7+after+b'X'*5),(seed,calls,q[:32].hex(),got,rc)
        for i in range(steps):
          old=ctypes.string_at(addr,CAP+24)
          size=os.fstat(fd).st_size; pos=os.lseek(fd,0,os.SEEK_CUR)
          assert old[:24]==Q.pack(g,size,pos)
          op=i%13 if i<26 else rng.randrange(13)
          directed={0:(8,1,32),1:(11,1,4),2:(11,8,31),3:(11,9,100),4:(11,1,109),5:(11,0,0),6:(11,2,CAP-1),7:(7,128,0),8:(5,0,10),9:(11,3,30)}
          if i in directed:op=directed[i][0]
          copy_directed={11:(4,0,32),12:(8,0,64),13:(4,0,100),14:(8,102,150),15:(4,0,2),16:(8,200,2),17:(0,0,0),18:(2,0,CAP),19:(8,0,CAP-2),20:(4,4,0),21:(8,CAP-2,0),22:(8,CAP-2,CAP-4),23:(4,3,0)}
          if i==10:op=5
          if i in copy_directed:op=12
          counts[op]+=1
          n=rng.choice([0,1,7,64,4096,rng.randrange(4097)])
          off=rng.choice([0,size,pos,CAP-1,CAP,CAP+1,rng.randrange(CAP+2)])
          if i in directed:_,n,off=directed[i]
          if i==10:off=64
          payload=rng.randbytes(n)
          q=Q.pack(op,g,n); code=0; amount=0; extra=b''; data=bytearray(old[24:]); change=False
          if op==0:
            extra=os.read(fd,n); amount=len(extra); change=bool(amount)
          elif op in (1,6,8):
            start=pos if op==1 else size if op==6 else off
            q+= (struct.pack('<Q',off) if op==8 else b'')+payload
            if n and start>=CAP: code=7
            elif n:
              chunk=payload[:CAP-start]
              if op==1: amount=os.write(fd,chunk)
              elif op==6:
                amount=os.write(afd,chunk)
                os.lseek(fd,os.lseek(afd,0,os.SEEK_CUR),os.SEEK_SET)
              else: amount=os.pwrite(fd,chunk,off)
              assert amount==len(chunk)
              if start>size:data[size:start]=bytes(start-size)
              data[start:start+amount]=chunk;change=True
          elif op in (2,3,4):
            base=(0,pos,size)[op-2]; target=off
            delta=target-base
            q=Q.pack(op,g,delta&MAX)
            if target>CAP:code=8
            else:
              actual=os.lseek(fd,delta,(os.SEEK_SET,os.SEEK_CUR,os.SEEK_END)[op-2])
              assert actual==target
              change=actual!=pos
          elif op==5:
            target=off
            q=Q.pack(op,g,target)
            if target>CAP:code=8
            else:
              os.ftruncate(fd,target); lo,hi=sorted((size,target));data[lo:hi]=bytes(hi-lo)
              change=target!=size
          elif op==7:
            q+=struct.pack('<Q',off);extra=os.pread(fd,n,off);amount=len(extra)
          elif op==9:
            q=Q.pack(op,g,0)
          elif op==10:
            q+=struct.pack('<Q',off);amount=min(n,max(0,size-off))
            if linux_zero:
              kernel_zero_range(fd,off,n)
              case=('empty_einval' if not n else 'at_or_beyond_eof' if off>=size else
                    'crosses_eof' if off+n>size else 'within_eof')
              zero_cases[case]+=1
            if amount:
              if not linux_zero:
                assert os.pwrite(fd,bytes(amount),off)==amount
              data[off:off+amount]=bytes(amount);change=True
          elif op==11:
            q+=struct.pack('<Q',off)
            if not n:
              kernel_zero_range(fd,off,n,False)
              code=2;zero_cases['grow_invalid_empty']+=1
            elif off>CAP or n>CAP-off:
              code=7;zero_cases['grow_no_space']+=1
            else:
              kernel_zero_range(fd,off,n,False)
              k='grow_beyond' if off>size else 'grow_at_eof' if off==size else 'grow_cross' if off+n>size else 'grow_inside'
              zero_cases[k]+=1
              lo=min(size,off);hi=off+n
              data[lo:hi]=bytes(hi-lo);amount=n;change=True
          elif op==12:
            src=rng.choice([0,size//2,size,max(0,size-1),pos,rng.randrange(CAP+2)])
            dst=rng.choice([0,size//2,size,max(0,size-1),pos,CAP-1,CAP,CAP+1,rng.randrange(CAP+2)])
            if i in copy_directed:n,src,dst=copy_directed[i]
            q=Q.pack(op,g,n)+struct.pack('<QQ',src,dst)
            m=min(n,max(0,size-src))
            if m and dst>=CAP:
              code=7; k='copy_no_space'
            else:
              host_n=min(n,max(0,CAP-dst))
              effective=min(m,max(0,CAP-dst))
              overlap=effective>0 and max(src,dst)<min(src+effective,dst+effective)
              try:
                amount=os.copy_file_range(fd,fd,host_n,src,dst)
              except OSError as exc:
                assert overlap and exc.errno==errno.EINVAL,(src,dst,n,size,exc)
                code=2;amount=0;k='copy_overlap'
              else:
                assert not overlap and amount==effective,(src,dst,n,size,amount,effective)
                if amount:
                  if dst>size:data[size:dst]=bytes(dst-size)
                  data[dst:dst+amount]=old[24+src:24+src+amount]
                  change=True
                k=('copy_zero' if not n else 'copy_eof' if not amount else
                   'copy_capacity_short' if amount<m else 'copy_eof_short' if amount<n else
                   'copy_gap' if dst>size else 'copy_extend' if dst+amount>size else 'copy_inside')
            zero_cases[k]=zero_cases.get(k,0)+1
          newsize=os.fstat(fd).st_size;newpos=os.lseek(fd,0,os.SEEK_CUR)
          # Independent kernel data/position/size observation, including sparse gaps.
          assert bytes(data[:newsize])==os.pread(fd,CAP,0)
          ng=g+int(change)
          after=Q.pack(ng,newsize,newpos)+bytes(data)
          rep=R.pack(code,0,0,0) if code else (R.pack(0,newsize,newpos,ng)+struct.pack('<Q',CAP) if op==9 else R.pack(0,amount,newpos,ng)+extra)
          native(q,4128,(code,rep),after)
          if change:
            native(q,4128,(5,R.pack(5,0,0,0)),after)
          g=ng
          # Read-only actual metadata and payload from same live native state.
          native(Q.pack(9,g,0),40,(0,R.pack(0,newsize,newpos,g)+struct.pack('<Q',CAP)),after)
          native(Q.pack(7,g,CAP)+struct.pack('<Q',0),4128,(0,R.pack(0,newsize,newpos,g)+os.pread(fd,CAP,0)),after)
      finally:os.close(afd);os.close(fd)
    return calls,counts,zero_cases
def main():
    if len(sys.argv)!=3:
      raise SystemExit('usage: test_vfs_ram_posix_mixed_copy.py COMPILER OUTPUT')
    linux_zero=True
    compiler=Path(sys.argv[1]).resolve();out=Path(sys.argv[2]).resolve();out.mkdir()
    assert sha(compiler)=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
    source=Path(__file__).resolve().parents[1]/'src/vfs_ram_file_copy.hepta'
    record=build(compiler,source,out/'mixed.so')
    fn=bind(out/'mixed.so')
    results=[exercise(fn,0xD000+s,1000,linux_zero) for s in range(16)]
    data=source.read_bytes()
    mutants=[
      ('seek-cur','select(sb_iscur,sb_pos,sb_zero)','select(sb_iscur,sb_zero,sb_zero)'),
      ('seek-end','select(sb_isend,sb_sz,sb_partial)','select(sb_isend,sb_pos,sb_partial)'),
      ('truncate-zero','compare.lt(tl_i,tl_end)','compare.lt(tl_i,tl_i)'),
      ('append-cursor','choose(ax_q,ax_r,ax_s,ax_rd,ax_n,ax_g,ax_sz,ax_sz,ax_cap)','choose(ax_q,ax_r,ax_s,ax_rd,ax_n,ax_g,ax_sz,ax_pos,ax_cap)'),
      ('pread-offset','select(pm_below,pm_off,pm_sz)','select(pm_below,pm_pos,pm_sz)'),
      ('pwrite-offset','int.add.wrap(pk_off,pk_i)','int.add.wrap(pk_pos,pk_i)'),
      ('pwrite-gap','compare.lt(pg_i,pg_off)','compare.lt(pg_off,pg_off)'),
      ('metadata-size','call(me_r,me_code,me_sz,me_pos,me_g)','call(me_r,me_code,me_cap,me_pos,me_g)'),
      ('zero-byte','zb_zero:u8 = const() {"value":0}','zb_zero:u8 = const() {"value":1}'),
      ('zero-stale','compare.eq(zv_ex,zv_g)','compare.eq(zv_g,zv_g)'),
      ('grow-gap','select(gp_gap,gp_sz,gp_off)','select(gp_gap,gp_off,gp_off)'),
      ('grow-size','select(gp_ext,gp_end,gp_sz)','select(gp_ext,gp_sz,gp_sz)'),
      ('grow-byte','gx_zero:u8 = const() {"value":0}','gx_zero:u8 = const() {"value":1}'),
      ('grow-generation','int.add.wrap(gp_g,gp_one)','int.sub.wrap(gp_g,gp_one)'),
      ('grow-cursor','commit(gl_r,gl_s,gl_g,gl_sz,gl_pos,gl_n)','commit(gl_r,gl_s,gl_g,gl_sz,gl_end,gl_n)'),
      ('grow-stale','compare.eq(gv_ex,gv_g)','compare.eq(gv_g,gv_g)'),
      ('grow-empty','compare.gt(gw_n,gw_zero)','compare.ge(gw_n,gw_zero)'),
      ('copy-stale','compare.eq(cv_ex,cv_g)','compare.eq(cv_g,cv_g)'),
      ('copy-overlap','bool.or(cr_a,cr_b)','bool.or(cr_a,cr_a)'),
      ('copy-gap','compare.lt(ca_i,ca_dst)','compare.lt(ca_i,ca_i)'),
      ('copy-size','select(cb_ext,cb_end,cb_sz)','select(cb_ext,cb_sz,cb_sz)'),
      ('copy-byte','int.add.wrap(cx_src,cx_base)','int.add.wrap(cx_dst,cx_base)'),
      ('copy-generation','int.add.wrap(cb_g,cb_one)','int.sub.wrap(cb_g,cb_one)'),
      ('copy-cursor','commit(cl_r,cl_s,cl_g,cl_sz,cl_pos,cl_n)','commit(cl_r,cl_s,cl_g,cl_sz,cl_dst,cl_n)'),
    ]
    mutation_objects={}
    for name,old,new in mutants:
      old,new=old.encode(),new.encode()
      assert data.count(old)==1,name
      src=out/(name+'.hepta');src.write_bytes(data.replace(old,new))
      so=out/(name+'.so');mutation_objects[name]=build(compiler,src,so)
      try:exercise(bind(so),0xD000,1000,linux_zero)
      except AssertionError as exc:
        # Only a native response/state mismatch qualifies, not an OS-oracle failure.
        assert exc.args and isinstance(exc.args[0],tuple) and len(exc.args[0])==5,(name,exc)
      else:raise AssertionError(name+' escaped')
    report=dict(negative_controls=len(mutants),mutation_objects=mutation_objects,source=record,compiler=sha(compiler),mixed_requests=sum(sum(c) for _,c,_ in results),native_calls=sum(n for n,_,_ in results),operations=[sum(c[i] for _,c,_ in results) for i in range(13)],independent_posix_oracle=True,persistent_native_state=True,full_linux_acceptance='HOLD')
    if linux_zero:
      cases={k:sum(z.get(k,0) for _,_,z in results) for k in sorted(set().union(*(z for _,_,z in results)))}
      assert all(cases.values()) and sum(v for k,v in cases.items() if not k.startswith(('grow_','copy_')))==report['operations'][10] and sum(v for k,v in cases.items() if k.startswith('grow_'))==report['operations'][11] and sum(v for k,v in cases.items() if k.startswith('copy_'))==report['operations'][12],cases
      report.update(keep_size_zero_oracle='linux_fallocate64',extend_zero_oracle='linux_fallocate64',zero_range_cases=cases,
                    native_extent_allocation_checked=False,guest_vfs_checked=False,
                    copy_oracle='linux_copy_file_range',copy_capacity_clipped=True)
      required={'copy_inside','copy_extend','copy_gap','copy_eof_short','copy_capacity_short','copy_overlap','copy_eof','copy_zero','copy_no_space'}
      assert required<=cases.keys(),cases
    (out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n'); print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
