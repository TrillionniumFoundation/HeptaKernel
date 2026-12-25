#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Nine pinned ordinary seq_buf operation-shape cases, two varargs cases held."""
from linux_string_native_v1 import ROOT,COMPILER_SHA,sha,run,C,P,U,MASK,Guard
from linux_string_write_native_v1 import WriteGuard
from linux_ordinary_graph_builder_v3 import build_graph
from linux_strnlen_early_nul_native_v1 import REV
import linux_seq_buf_state_native_v1 as state
import linux_seq_buf_append_native_v1 as append
import linux_seq_buf_memhex_native_v1 as memhex
import argparse,json,hashlib,struct,tempfile,shutil,os,re
from pathlib import Path
assert __debug__
KUNIT_SHA='720cc211c1275011459087d13d0a0cca79380c577aa5c4b999d2ba1da06458e8';KUNIT_BLOB='eb466386bbefb1c81773cdae65a8ac3df91cd8ea'
NAMES=('linux_seq_buf_state_v1','linux_seq_buf_append_v1','linux_seq_buf_memhex_v1','linux_string_cstr_v1','linux_string_write_v1','linux_hex_nibble_pack_v1')
def original(linux):
    raw=run('git','-C',str(linux),'show',REV+':lib/tests/seq_buf_kunit.c');assert sha(raw)==KUNIT_SHA and hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==KUNIT_BLOB;t=raw.decode();cases=re.findall(r'KUNIT_CASE\((seq_buf_\w+_test)\)',t);assert len(cases)==11
    chosen=[n for n in cases if 'printf' not in n];parts=[]
    for n in chosen:
        a=t.index('static void '+n+'(');b=t.index('\n}',a)+2;parts.append(t[a:b])
    return chosen,[n for n in cases if n not in chosen],'\n\n'.join(parts)+'\n'
def main():
    p=argparse.ArgumentParser();p.add_argument('--linux',type=Path,required=True);p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA;assert shutil.disk_usage(ROOT).free>=5*(1<<30) and os.statvfs(ROOT).f_favail>=70000
    shapes,held,ex=original(a.linux);stream=hashlib.sha256();counts={};comparisons=0;native_calls=0
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);dirs=[d/x for x in ('h','state','append','hex')];[x.mkdir() for x in dirs];h,st,ap,hx=dirs;sr,srep,ssha=state.cbuild(st);ar,arep,asha=append.cbuild(ap);hr,hrep,hsha=memhex.cbuild(hx)
        inv=json.loads((ROOT/'compatibility/native-linux-ordinary-post-v8-coverage-v10.json').read_text());pins=[next(r for r in inv['selected_modules'] if r['module']==n) for n in NAMES];raw,g=build_graph(comp,[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in pins],h,27,3)
        f={op:raw['native_linux_seq_buf_'+op+'_v1'] for op in (*state.OPS,*append.OPS,'putmem_hex')}
        # Actual original DECLARE_SEQ_BUF macro with compile-time 24 array.
        orig=st/'original.c';macro=st/'declaration.c';macro.write_text(orig.read_text()+'\nvoid declared(char *o,unsigned long *size,unsigned long *len){DECLARE_SEQ_BUF(s,24);*size=s.size;*len=s.len;for(unsigned int i=0;i<s.size;i++)o[i]=s.buffer[i];}\n');so=st/'decl.so';run('cc','-shared','-fPIC','-O2','-I'+str(st),'-I'+str(state.BASE/'include'),str(macro),'-o',str(so));lib=C.CDLL(str(so));decl=lib.declared;decl.argtypes=[P,P,P];decl.restype=None
        class Sequence:
            def __init__(self,name,size,declared=False):
                nonlocal native_calls,comparisons
                self.name=name;self.size=size;self.len=0;self.old=(b'\0' if declared else b'\x91')*size;self.b=WriteGuard(self.old,True);self.cb=[WriteGuard(self.old,True) for _ in sr];self.cs=[append.State(b.pointer,size,0) for b in self.cb];counts[name]=0
                if declared:
                    if name=='seq_buf_declare_test':
                        check=WriteGuard(b'\x91'*24,True);ds=U();dl=U()
                        try:decl(check.pointer,C.byref(ds),C.byref(dl));assert (ds.value,dl.value)==(24,0);check.check(b'\0'*24);comparisons+=1
                        finally:check.close()
                else:
                    result=f['init'](self.b.pointer,size);assert result==0;native_calls+=1
                    for r,s,b in zip(sr,self.cs,self.cb):r['init'](C.byref(s),b.pointer,size);assert (s.buffer,s.size,s.len)==(b.pointer,size,0);comparisons+=1
                    self.old=b'\0'+self.old[1:];self.check('init',result)
            def check(self,op,r):
                self.b.check(self.old)
                for b,s in zip(self.cb,self.cs):b.check(self.old);assert s.len==self.len
                stream.update(self.name.encode()+op.encode()+struct.pack('<QQ',self.len,r&MASK)+self.old);counts[self.name]+=1
            def clear(self):
                nonlocal native_calls,comparisons
                result=f['clear'](self.b.pointer,self.size);assert result==0;native_calls+=1;self.len=0;self.old=b'\0'+self.old[1:]
                for r,s in zip(sr,self.cs):r['clear'](C.byref(s));comparisons+=1
                self.check('clear',result)
            def add(self,op,data=b'',value=0):
                nonlocal native_calls,comparisons
                inp=Guard(data,True);ptr=inp.pointer if data else inp.base
                try:
                    if op=='putmem_hex':
                        want,after=memhex.model(self.old,self.len,data,value);got=f[op](self.b.pointer,self.size,ptr,len(data),self.len,value);rs=[r(C.byref(s),ptr,value) for r,s in zip(hr,self.cs)]
                    else:
                        want,after=append.model(op,self.old,self.len,data,value);got=append.call(f,op,self.b.pointer,self.size,ptr,len(data),self.len,value);rs=[append.original(r,op,s,ptr,value) for r,s in zip(ar,self.cs)]
                    assert got==want;assert all(append.packed(s.len,rc)==want for s,rc in zip(self.cs,rs));native_calls+=1;comparisons+=len(rs);self.len=want>>32;self.old=after;self.check(op,got)
                finally:inp.close()
            def observe(self,want_used,want_overflow,want_string=None,want_left=None):
                nonlocal native_calls,comparisons
                for op,want in (('used',want_used),('has_overflowed',int(want_overflow))):
                    got=f[op](self.size,self.len);assert got==want and all(r[op](C.byref(s))==want for r,s in zip(sr,self.cs));native_calls+=1;comparisons+=len(sr);self.check(op,got)
                if want_left is not None:
                    got=f['buffer_left'](self.size,self.len);assert got==want_left and all(r['buffer_left'](C.byref(s))==want_left for r,s in zip(sr,self.cs));native_calls+=1;comparisons+=len(sr);self.check('left',got)
                if want_string is not None:
                    got=f['str'](self.b.pointer,self.size,self.len);assert got==0;native_calls+=1;i=min(self.len,self.size-1);self.old=self.old[:i]+b'\0'+self.old[i+1:];assert self.old.split(b'\0',1)[0]==want_string
                    for r,s,b in zip(sr,self.cs,self.cb):ptr=r['str'](C.byref(s));assert ptr==b.pointer and C.string_at(ptr)==want_string;comparisons+=1
                    self.check('str',got)
            def getcopycommit(self,data,num):
                nonlocal native_calls,comparisons
                got=f['get_buf'](self.size,self.len);expected=state.pack_get(self.size,self.len);assert got==expected;native_calls+=1;offset=got>>32;available=got&0xffffffff;assert offset==self.len
                pointers=[]
                for r,s,b in zip(sr,self.cs,self.cb):
                    ptr=P();n=r['get_buf'](C.byref(s),C.byref(ptr));assert n==available and ptr.value-b.pointer==offset;pointers.append(ptr.value);comparisons+=1
                self.check('get_buf',got)
                if data:
                    a0=Guard(data,True)
                    try:
                        assert raw['native_linux_memcpy_v1'](self.b.pointer+offset,available,a0.pointer,len(data),len(data))==0;native_calls+=1
                        for ptr in pointers:C.memmove(ptr,a0.pointer,len(data));comparisons+=1
                        self.old=self.old[:offset]+data+self.old[offset+len(data):];self.check('supplied_copy',0)
                    finally:a0.close()
                want=self.size+1 if num<0 else self.len+num;got=f['commit'](self.size,self.len,num&MASK);assert got==want;native_calls+=1
                for r,s in zip(sr,self.cs):r['commit'](C.byref(s),num);assert s.len==want;comparisons+=1
                self.len=want;self.check('commit',got)
            def close(self):
                self.b.close()
                for b in self.cb:b.close()
        def sequence(name,size,steps,declared=True):
            seq=Sequence(name,size,declared)
            try:
                for method,args in steps:getattr(seq,method)(*args)
            finally:seq.close()
        sequence('seq_buf_init_test',32,[('observe',(0,False,b'',32))],False)
        sequence('seq_buf_declare_test',24,[('observe',(0,False,b'',24))])
        sequence('seq_buf_clear_test',128,[('add',('puts',b'hello\0')),('observe',(5,False,b'hello')),('clear',()),('observe',(0,False,b''))])
        sequence('seq_buf_puts_test',16,[('add',('puts',b'hello\0')),('observe',(5,False,b'hello')),('add',('puts',b' world\0')),('observe',(11,False,b'hello world'))])
        sequence('seq_buf_puts_overflow_test',10,[('add',('puts',b'123456789\0')),('observe',(9,False)),('add',('puts',b'0\0')),('observe',(10,True,b'123456789')),('clear',()),('observe',(0,False,b''))])
        sequence('seq_buf_putc_test',4,[('add',('putc',b'',97)),('add',('putc',b'',98)),('add',('putc',b'',99)),('observe',(3,False,b'abc')),('add',('putc',b'',100)),('observe',(4,False,b'abc')),('add',('putc',b'',101)),('observe',(4,True,b'abc')),('clear',()),('observe',(0,False,b''))])
        sequence('seq_buf_get_buf_commit_test',16,[('getcopycommit',(b'hello',5)),('observe',(5,False,b'hello')),('getcopycommit',(b' worlds!',6)),('observe',(11,False,b'hello world')),('getcopycommit',(b'',-1)),('observe',(16,True))])
        sequence('seq_buf_putmem_hex_test',24,[('add',('putmem_hex',bytes(range(10)),10)),('observe',(22,False,b'0706050403020100 0908 '))])
        sequence('seq_buf_putmem_hex_overflow_test',20,[('add',('putmem_hex',bytes(range(10)),10)),('observe',(20,True,b'0706050403020100 '))])
        assert set(counts)==set(shapes);decl_tu_sha=sha(macro.read_bytes());decl_bin_sha=sha(so.read_bytes());allocated=sum(x.stat().st_blocks*512 for x in d.rglob('*'));assert allocated<2*(1<<20)
    report=dict(status='PASS',scope='nine original seq_buf KUnit host-owned bounded buffer sequences, exact state/append/memhex C/native; two original varargs printf cases HOLD, no actual seq_file/proc/log/kernel',linux_revision=REV,original_kunit_git_blob=KUNIT_BLOB,original_kunit_source_sha256=KUNIT_SHA,original_kunit_excerpt_sha256=sha(ex.encode()),compiler_sha256=COMPILER_SHA,original_state_tu_sha256=ssha,original_append_tu_sha256=asha,original_hex_tu_sha256=hsha,original_declaration_tu_sha256=decl_tu_sha,original_declaration_binary_sha256=decl_bin_sha,original_C_builds=dict(state=srep,append=arep,memhex=hrep),graph=g,case_operation_counts=counts,host_shape_cases=9,upstream_registered_cases=11,printf_varargs_cases_HOLD=held,native_calls=native_calls,original_C_and_host_copy_observations=comparisons,original_C_comparisons=comparisons-6,ordinary_host_copy_observations=6,result_stream_sha256=stream.hexdigest(),temporary_allocated_bytes=allocated,candidate_sources_changed=0,original_KUnit_runtime='NOT_RUN',production_symbols_replaced=0,full_linux='HOLD')
    a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(counts,native_calls,comparisons,allocated)
if __name__=='__main__':main()
