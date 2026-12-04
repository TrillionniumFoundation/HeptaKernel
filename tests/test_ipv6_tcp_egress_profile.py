#!/usr/bin/env python3
"""Fixed local serializer profile: native delivery and independent mutations."""
import argparse,json,pathlib,random,runpy,struct,tempfile
here=pathlib.Path(__file__).resolve().parent
p=runpy.run_path(here/"test_ipv6_tcp_egress_credit.py")
a=p["a"]
build,sha,COMPILER,BAD,invoke,guard,req,state,put,meta,request,MAX,S,D,N,pair=(p[k] for k in ("build","sha","COMPILER","BAD","invoke","guard","req","state","put","meta","request","MAX","S","D","N","pair"))
w,u=p["w"],p["u"]
src=here.parent/"src"; WIN=65535<<14
def folded(data):
    data+=b"\0"*(len(data)%2)
    s=sum(int.from_bytes(data[i:i+2],"big") for i in range(0,len(data),2))
    while s>>16:s=(s&65535)+(s>>16)
    return s
def checksum(raw):
    return folded(raw[8:40]+struct.pack("!I3xB",len(raw)-40,6)+raw[40:])
def resign(raw):
    r=bytearray(raw);r[56:58]=b"\0\0"
    r[56:58]=struct.pack("!H",65535-checksum(bytes(r)));return bytes(r)
def oracle(ticket,st,q):
    old=p["oracle"](ticket,st,q)
    if old[0]==BAD:return old
    raw=q[N+4:N+4+old[0]]
    if raw[0]>>4!=6 or raw[6]!=6 or int.from_bytes(raw[4:6],"big")!=len(raw)-40 or raw[52:54]!=b"\x50\x10" or checksum(raw)!=65535:return BAD,st,q
    if raw[:4]!=bytes((96,0,0,0)) or raw[7]!=64 or raw[58:60]!=bytes(2):return BAD,st,q
    return old
def main():
    ap=argparse.ArgumentParser();ap.add_argument("--compiler",type=pathlib.Path,required=True)
    c=ap.parse_args().compiler.resolve();assert sha(c.read_bytes())==COMPILER
    source=(src/"ipv6_tcp_egress_profile.hepta").read_bytes()
    stats={"accepted":0,"refused":0};probes=0;rng=random.Random(202612022222)
    with tempfile.TemporaryDirectory() as td:
        t=pathlib.Path(td);f,obj,txt=build(t,c,source,"wire")
        old,_,_=build(t,c,(src/"ipv6_tcp_egress_credit.hepta").read_bytes(),"credit")
        parent,_,_=build(t,c,(src/"ipv6_tcp_egress_wire.hepta").read_bytes(),"parent")
        producer,_,_=build(t,c,(src/"ipv6_tcp_send_egress_reserved.hepta").read_bytes(),"producer")
        ser,_,_=build(t,c,(src/"ipv6_tcp_send_build.hepta").read_bytes(),"serializer")
        def produce(body,seq=100):
            z=invoke(ser,req(S,D,seq,seq,len(body),len(body),body),b"!"*(60+len(body)),struct.pack("!III",7,8,0)+b"?"*8)
            assert z[0]==60+len(body);raw=z[1];assert checksum(raw)==65535
            s=meta(state(seq,seq,WIN,65515),4,4,0)
            x=invoke(producer,raw,s,pair());assert x[0]==len(raw)
            y=invoke(producer,raw,request(x[1],5,2),x[2]);assert y[0]==len(raw)
            g=struct.unpack_from("!Q",y[1],52)[0]
            s=request(y[1],g,3)+w(seq)
            s+=a["record"](s[:36],0,0)+w(8)+w(seq)+w(WIN)
            assert len(s)==133
            return s+b"?"*len(raw),y[2],raw
        def check(st,q,guards=False):
            nonlocal probes
            ticket=st[60:69];want=oracle(ticket,st,q);got=invoke(f,ticket,st,q)
            assert got==want,(got[0],want[0])
            stats["accepted" if got[0]!=BAD else "refused"]+=1
            if guards:
                for right in (False,True):guard(f,ticket,st,q,want,right);probes+=1
            return got
        st,q,raw=produce(b"abcde")
        assert check(st,q,True)[0]==65
        corrupt=put(q,N+4+60,bytes([raw[60]^1]))
        assert invoke(old,st[60:69],st,corrupt)[0]==65
        assert check(st,corrupt,True)==(BAD,st,corrupt)
        for i in [0,4,5,6,52,53]:
            bad=bytearray(raw);bad[i]^=0x10 if i==0 else 1
            bad=resign(bad);assert checksum(bad)==65535
            qq=put(q,N+4,bad)
            assert invoke(old,st[60:69],st,qq)[0]==65
            assert check(st,qq,True)==(BAD,st,qq)
        profile_cases=[]
        for i,v in ((0,97),(1,1),(2,1),(3,1),(7,0),(58,1),(59,1),(7,255)):
            bad=resign(put(raw,i,bytes([v])))
            assert checksum(bad)==65535
            qq=put(q,N+4,bad)
            old_result=invoke(parent,st[60:69],st,qq)
            assert old_result[0]==65 and old_result[1][133:198]==bad
            assert check(st,qq,True)==(BAD,st,qq)
            profile_cases.append(qq)
        for i in [48,54,55,56,57,60,64]:
            qq=put(q,N+4+i,bytes([raw[i]^1]))
            assert check(st,qq,True)[0]==BAD
        for n in [1,2,3,4,5,16,17,255,256,257,65514,65515]:
            x,y,r=produce(rng.randbytes(n),0xfffffffe)
            assert check(x,y,n in (1,2,65514,65515))[0]==len(r)
            for i in {60,len(r)-1}:
                assert check(x,put(y,N+4+i,bytes([r[i]^1])))[0]==BAD
        for _ in range(80):
            x,y,r=produce(rng.randbytes(rng.randrange(1,200)),rng.randrange(1<<32))
            if rng.randrange(2):
                i=rng.randrange(60,len(r));y=put(y,N+4+i,bytes([r[i]^1]))
            check(x,y)
        mutants=[
          (b"compare.eq(result,mask)",b"compare.eq(mask,mask)",corrupt),
          (b"compare.eq(plen,actual)",b"compare.eq(plen,plen)",put(q,N+4,resign(put(raw,5,bytes([raw[5]^1]))))),
          (b"compare.eq(b53,ack)",b"compare.eq(b53,b53)",put(q,N+4,resign(put(raw,53,b"\x11")))),
          (b"compare.eq(word,expected)",b"compare.eq(word,word)",profile_cases[0]),
          (b"compare.eq(hop,fixed_hop)",b"compare.eq(hop,hop)",profile_cases[4]),
          (b"compare.eq(urgent,zero)",b"compare.eq(urgent,urgent)",profile_cases[5]),
        ]
        for i,(before,after,qq) in enumerate(mutants):
            assert source.count(before)==1
            m,_,_=build(t,c,source.replace(before,after,1),f"mutant{i}")
            assert invoke(m,st[60:69],st,qq)!=oracle(st[60:69],st,qq),i
        print(json.dumps({"compiler":COMPILER,"source_sha":sha(source),"object_sha":obj,"text_sha":txt,"stats":stats,"guard_probes":probes,"mutants_detected":len(mutants),"actual_parent_consumes_corrupt_payload":True,"actual_wire_parent_accepts_noncanonical":len(profile_cases),"actual_nic_tx":False,"concurrent_publication":False,"linux_full_acceptance":"HOLD"},sort_keys=True))
if __name__=="__main__":main()
