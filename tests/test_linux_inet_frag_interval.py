#!/usr/bin/env python3
"""Original Linux inet_frag_queue_insert on bounded local RB run fixture."""
import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import random
import re
import struct
import tempfile
import test_linux_ipv6_skip_exthdr as base

ROOT=base.ROOT
SOURCE=ROOT/"src/linux_inet_frag_interval.hepta"
ABI_BAD=0xffffffea
LOCK={
 "net/ipv4/inet_fragment.c":("c18da91c1f031ee0b97f9e072837d053380da2f2","115932ebbd305388520a025c7ab9390bc42babc3e035742299d2960c05c2deb0"),
 "include/net/inet_frag.h":("b02d2472b003ec6e7b8e391d56115e8f0578ca61","30e345549c7c4741151c0f3512f814f58de5d7056e85360ec4cbffed76424b5d"),
}

def build_oracle(linux,d):
    texts={}
    for name,(oid,digest) in LOCK.items():
        b=(linux/name).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(b)).encode()+b"\0"+b).hexdigest()==oid and base.sha(b)==digest
        texts[name]=b.decode()
    original=base.extract(texts["net/ipv4/inet_fragment.c"],r"^int inet_frag_queue_insert\([\s\S]+?\n\}")
    defs="\n".join(re.findall(r"^#define IPFRAG_(?:OK|DUP|OVERLAP|MIXED_SECPATH)[^\n]+",texts["include/net/inet_frag.h"],re.M))
    shim=r"""
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>
struct rb_node { struct rb_node *rb_left,*rb_right; };
struct rb_root { struct rb_node *rb_node; };
struct frag_cb { int ip_defrag_offset,frag_run_len; };
struct sk_buff {
    struct rb_node rbnode; struct frag_cb cb; int len;
    int sec,gso,nf,kind,clear;
};
struct inet_frag_queue { struct sk_buff *fragments_tail; struct rb_root rb_fragments; };
#define FRAG_CB(skb) (&(skb)->cb)
static struct sk_buff *rb_to_skb(struct rb_node *n){return (struct sk_buff*)((char*)n - offsetof(struct sk_buff,rbnode));}
/* Bounded RB fixture only. Record callbacks, do not invoke real queue,
   allocator, GSO, netfilter or reassembly side effects. */
static bool secpath_equal(struct sk_buff *last,struct sk_buff *skb){return skb->sec!=0;}
static void skb_gso_reset(struct sk_buff *skb){skb->gso++;}
static void fragrun_create(struct inet_frag_queue *q,struct sk_buff *skb){skb->kind=q->fragments_tail?3:1;}
static void fragrun_append_to_last(struct inet_frag_queue *q,struct sk_buff *skb){skb->kind=2;}
static void fragcb_clear(struct sk_buff *skb){skb->clear++;}
static void rb_link_node(struct rb_node *node,struct rb_node *parent,struct rb_node **link){
    rb_to_skb(node)->kind=4;*link=node;
}
static void rb_insert_color(struct rb_node *node,struct rb_root *root){}
static void nf_reset_ct(struct sk_buff *skb){skb->nf++;}
"""
    wrapper=r"""
static struct rb_node *tree(struct sk_buff *runs,int lo,int hi,int mode){
    if(lo>=hi)return NULL;
    int middle=mode==1?lo:mode==2?hi-1:(lo+hi)/2;
    struct rb_node *n=&runs[middle].rbnode;
    n->rb_left=tree(runs,lo,middle,mode);
    n->rb_right=tree(runs,middle+1,hi,mode);
    return n;
}
uint32_t interval_oracle(const uint32_t *runs,unsigned n,unsigned sec,unsigned off,unsigned end,unsigned mode,unsigned char *out){
    struct sk_buff nodes[16],tail,skb;
    memset(nodes,0,sizeof(nodes));memset(&tail,0,sizeof(tail));memset(&skb,0,sizeof(skb));
    for(unsigned i=0;i<n;i++){
        nodes[i].cb.ip_defrag_offset=runs[2*i];
        nodes[i].cb.frag_run_len=runs[2*i+1]-runs[2*i];
        nodes[i].len=nodes[i].cb.frag_run_len;
    }
    struct inet_frag_queue q={0};
    if(n){
        q.rb_fragments.rb_node=tree(nodes,0,n,mode);
        q.fragments_tail=&nodes[n-1];
        if(mode==2){
            /* Last actual skb can be only the terminal portion of a run. */
            tail.cb.ip_defrag_offset=runs[2*n-1]-1;tail.len=1;
            q.fragments_tail=&tail;
        }
    }
    skb.sec=sec;skb.len=end-off;skb.cb.ip_defrag_offset=-1;
    int ret=inet_frag_queue_insert(&q,&skb,(int)off,(int)end);
    out[0]=(unsigned char)skb.gso;out[1]=(unsigned char)skb.nf;
    out[2]=(unsigned char)skb.kind;out[3]=(unsigned char)skb.clear;
    uint32_t written=(uint32_t)skb.cb.ip_defrag_offset;
    memcpy(out+4,&written,4);out[8]=0;
    return (uint32_t)ret;
}
"""
    c=d/"inet-interval-original.c";c.write_text("\n".join((shim,defs,original,wrapper)))
    so=d/"inet-interval-original.so";base.cmd("cc","-std=gnu11","-O2","-shared","-fPIC","-o",str(so),str(c))
    f=ctypes.CDLL(str(so)).interval_oracle
    f.argtypes=[ctypes.c_void_p]+[ctypes.c_uint32]*5+[ctypes.c_void_p]
    f.restype=ctypes.c_uint32
    return f,base.sha(c.read_bytes())

def original(f,runs,sec,off,end,mode=0):
    raw=[x for y in runs for x in y];a=(ctypes.c_uint32*len(raw))(*raw)
    o=ctypes.create_string_buffer(9)
    r=f(a,len(runs),sec,off,end,mode,o)
    return r,o.raw

def encode(runs,sec,off,end):
    return struct.pack("<BBII",len(runs),sec,off,end)+b"".join(struct.pack("<II",*x) for x in runs)

def model(runs,sec,off,end):
    if runs and not sec:return 3,b"\0\0\0\0"+struct.pack("<I",0xffffffff)+b"\0"
    if not runs:kind=1
    elif end>runs[-1][1]:
        if off<runs[-1][1]:return 2,b"\1\0\0\0"+struct.pack("<I",0xffffffff)+b"\0"
        kind=2 if off==runs[-1][1] else 3
    else:
        for lo,hi in runs:
            if off<hi and end>lo:
                code=1 if lo<=off and end<=hi else 2
                return code,b"\1\0\0\0"+struct.pack("<I",0xffffffff)+b"\0"
        kind=4
    return 0,bytes((1,bool(off),kind,kind==4))+struct.pack("<I",off)+b"\0"

def cases():
    rng=random.Random(0x9122426)
    intervals=[(a,b) for a in range(9) for b in range(a+1,10)]
    shapes=[[]]+[[x] for x in intervals]+[[x,y] for x in intervals for y in intervals if x[1]<=y[0]]
    for runs in shapes:
        for off,end in intervals:
            for sec in (0,1):yield runs,sec,off,end
    # Adjacent separate runs versus single merged run, exact inclusion and
    # tail equality, endpoint65535, varied tree shape.
    for runs in ([(0,8),(8,16)],[(0,16)],[(0,8),(16,24)],[(65520,65528),(65528,65535)],
                 [(8*i,8*i+7) for i in range(16)],[(8*i,8*i+8) for i in range(16)]):
        xs={0,1,7,8,15,16,65534,65535}
        for a,b in runs:
            xs|={max(0,a-1),a,min(65535,a+1),max(0,b-1),b,min(65535,b+1)}
        for off in sorted(xs):
            for end in sorted(xs):
                if off<end:
                    for sec in (0,1):yield runs,sec,off,end
    for _ in range(120000):
        n=rng.randrange(17);runs=[];start=rng.randrange(0,64)
        for j in range(n):
            end=min(65535,start+rng.randrange(1,513))
            if end<=start:break
            runs.append((start,end));start=end+rng.randrange(0,65)
        if runs and rng.randrange(3):
            lo,hi=rng.choice(runs)
            off=max(0,lo+rng.randrange(-32,65));end=min(65535,hi+rng.randrange(-32,65))
            if end<=off:end=min(65535,off+1)
        else:
            off=rng.randrange(65535);end=rng.randrange(off+1,65536)
        yield runs,rng.randrange(2),off,end

def compare(f,oracle):
    count={"vectors":0,"ok":0,"dup":0,"overlap":0,"mixed_secpath":0,"first":0,"tail_append":0,"tail_create":0,"interior":0}
    for runs,sec,off,end in cases():
        want=model(runs,sec,off,end)
        for mode in (0,1,2):
            assert original(oracle,runs,sec,off,end,mode)==want,("original RB shape",runs,sec,off,end,mode)
        got=base.native(f,encode(runs,sec,off,end),9)
        assert got==want,("interval mismatch",runs,sec,off,end,want,got)
        count["vectors"]+=1;count[("ok","dup","overlap","mixed_secpath")[want[0]]]+=1
        if want[0]==0:count[("first","tail_append","tail_create","interior")[want[1][2]-1]]+=1
    return count

def guards(f):
    malformed=[bytes(i) for i in range(10)]
    malformed += [encode(r,s,o,e) for r,s,o,e in (
        ([(i,i+1) for i in range(17)],1,0,1),([(2,1)],1,0,1),([(1,1)],1,0,1),([(0,8),(7,10)],1,0,1),
        ([(8,10),(0,8)],1,0,1),([(0,65536)],1,0,1),([],2,0,1),([],1,0,0),([],1,2,1),([],1,65534,65536),([],1,0xffffffff,0xffffffff))]
    malformed += [encode([(0,8)],1,0,1)[:-1],encode([],1,0,1)+b"X"]
    for q in malformed:assert base.native(f,q,9)==(ABI_BAD,b"\xa5"*9)
    for cap in range(9):assert base.native(f,encode([],1,0,1),cap)==(ABI_BAD,b"\xa5"*cap)
    return len(malformed)+9

def main():
    p=argparse.ArgumentParser();p.add_argument("--compiler",type=Path,required=True);p.add_argument("--linux-source",type=Path,required=True)
    a=p.parse_args();core=a.compiler.resolve();assert base.sha(core.read_bytes())==base.COMPILER
    src=SOURCE.read_bytes()
    with tempfile.TemporaryDirectory() as temp:
        d=Path(temp);oracle,csha=build_oracle(a.linux_source,d)
        f,h=base.build_native(core,src,d,"interval")
        count=compare(f,oracle);guard=guards(f)
        mutants=(
            (b"compare.ne(ss,sz)",b"compare.eq(ss,ss)"),
            (b"compare.lt(ttail,tend)",b"compare.le(ttail,tend)"),
            (b"compare.le(until,voff)",b"compare.lt(until,voff)"),
            (b"compare.le(kend,kuntil)",b"compare.lt(kend,kuntil)"),
            (b"select(contiguous,k2,k3)",b"select(contiguous,k3,k3)"),
            (b"compare.ne(soff2,z64)",b"compare.eq(soff2,z64)"),
        )
        hit=[]
        for i,(old,new) in enumerate(mutants):
            assert src.count(old)==1
            m,_=base.build_native(core,src.replace(old,new),d,"m"+str(i))
            try:compare(m,oracle)
            except AssertionError as e:
                assert e.args[0][0]=="interval mismatch"
                hit.append(i)
            else:raise AssertionError(("compiled mutant survived",i))
        print(json.dumps({**count,**h,"original_C_tree_shapes":3,"guards":guard,"compiled_mutants_rejected":hit,"source_sha256":base.sha(src),"original_extraction_sha256":csha,"no_real_insert_or_tx":True},sort_keys=True))
if __name__=="__main__":main()
