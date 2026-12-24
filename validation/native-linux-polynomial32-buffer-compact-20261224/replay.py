#!/usr/bin/env python3
"""Fixed historical 32-bit long polynomial reference plus independent fused packet."""
import hashlib,pathlib,sys
P=pathlib.Path
original=P(sys.argv.pop(1)).resolve()
candidate=P(sys.argv.pop(1)).resolve()
corpus=P(sys.argv.pop(1)).resolve()
raw=original.read_bytes()
assert hashlib.sha256(raw).hexdigest()=="74c009fdfd85d3bbe45076dd76e26f28c9260b127873153daacf02da753d82fd"
s=raw.decode()
def patch(a,b):
 global s
 assert s.count(a)==1,a
 s=s.replace(a,b)
patch('libs=[link("forward",objs),link("reverse",objs[::-1])]','libs=[link("forward",objs),link("reverse",objs[::-1])]\n candidate=P('+repr(str(candidate))+');new=compile(candidate.read_bytes(),"new");cold=compile(candidate.read_bytes(),"cold");assert new.read_bytes()==cold.read_bytes();assert not subprocess.check_output(["nm","-u",str(new)]).strip();assert "R_X86_64_PLT32" not in subprocess.check_output(["readelf","-Wr",str(new)],text=True)\n libs.extend([link("new",[new]),link("cold",[cold])])')
patch('target_rows=[]','target_rows=[];corpus=open('+repr(str(corpus))+',"xb")')
patch('digest.update(payload(row)+struct.pack("<Q",status)+struct.pack("<i",0 if exp is None else exp))','digest.update(payload(row)+struct.pack("<Q",status)+struct.pack("<i",0 if exp is None else exp));p=payload(row);corpus.write(struct.pack("<QQi",len(p),status,0 if exp is None else exp)+p)')
patch('malformed=[','corpus.close();malformed=[')
patch(' # True i386 original body',''' # Independently compiled fused candidate mutation controls (ordinary numeric only).
 new_source=candidate.read_text()
 anchor=[
    ("sum:i64 = int.add.wrap(part,prev)","sum:i64 = int.sub.wrap(part,prev)",(3,1,((2,1,2,1),(0,0,0,1)))),
    ("total:i64 = int.add.wrap(qp,dv)","total:i64 = int.sub.wrap(qp,dv)",(3,1,((1,1,2,1),(0,0,0,1)))),
    ("ok:bool = bool.and(good,nz)","ok:bool = bool.or(good,nz)",(1,1,((0,1,0,0),))),
    ("valid:bool = bool.and(deg_ok,agree)","valid:bool = bool.or(deg_ok,agree)",(1,1,((65,1,1,1),(0,1,0,1)))),
 ]
 for j,(before,after,row) in enumerate(anchor):
    assert new_source.count(before)==1,before
    mutant=compile(new_source.replace(before,after).encode(),"new-mutant-"+str(j));fn=link("new-mutant-"+str(j),[mutant])
    assert call(fn,row)!=model(*row),(j,row)
 # True i386 original body''')
patch('"typed_plt32":counts','"historical_typed_plt32":counts,"new_typed_plt32":{},"new_candidate_blob":blob(candidate.read_bytes()),"new_candidate_object_sha256":sha(new.read_bytes()),"new_cold_objects_identical":True,"new_compiled_mutants_detected":len(anchor)')
exec(compile(s,str(original),'exec'),{'__file__':str(original),'__name__':'__main__'})
