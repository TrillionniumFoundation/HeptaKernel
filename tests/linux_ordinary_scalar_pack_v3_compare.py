#!/usr/bin/env python3
"""Five-argument ordinary interpolation plus prior mixed-ABI scalar graph."""
import hashlib,itertools,random,struct
import linux_ordinary_scalar_pack_v2_compare as prior
MASK=(1<<64)-1
FIXP="native_linux_fixp_linear_interpolate_value_v1"
bind=prior.bind
def fixp(row):
    x0,y0,x1,y1,x=[prior.signed(v,32) for v in row]
    ok=1<<32
    low=-(1<<31);high=(1<<31)-1
    def checked(v):
        if not low<=v<=high:raise OverflowError
        return v
    if y0==y1 or x==x0:return ok|(y0&0xffffffff)
    if x0==x1 or x==x1:return ok|(y1&0xffffffff)
    try:
        dy=checked(y1-y0);dx=checked(x-x0);den=checked(x1-x0);p=checked(dy*dx)
        if p==low and den==-1:raise OverflowError
        return ok|(checked(y0+prior.trunc(p,den))&0xffffffff)
    except OverflowError:return 0
def rows(names,oldnames):
    idx={n:i for i,(n,_) in enumerate(names)}
    previous=[(n,sig) for n,sig in names if n!=FIXP]
    for _,n,row,want in prior.rows(previous,oldnames):yield idx[n],n,row,want
    rng=random.Random(20261225)
    edge=(-(1<<31),-1,0,1,(1<<31)-1)
    cases=[(0,0,4,6,2),(0,3,4,-5,2),(4,0,0,8,2),(1,5,1,6,3),(0,7,4,7,2),(0,1,4,8,0),(0,1,4,8,4)]
    cases.extend(itertools.islice(itertools.product(edge,repeat=5),0,None,19))
    cases.extend(tuple(rng.randrange(-100,101) for _ in range(5)) for _ in range(120))
    cases.extend(tuple(rng.randrange(-(1<<31),1<<31) for _ in range(5)) for _ in range(80))
    for row in cases:
        x=tuple(v&MASK for v in row)
        yield idx[FIXP],FIXP,x,fixp(x)
def compare(paths,names,oldnames,output):
    fs=[bind(p,names) for p in paths];h=hashlib.sha256();counts=[0]*len(names)
    with output.open("wb") as out:
        for idx,name,row,want in rows(names,oldnames):
            assert all((f[idx](*row)&MASK)==want for f in fs),(name,row,want)
            counts[idx]+=1;raw=struct.pack("<8Q",idx,len(row),*row,*([0]*(5-len(row))),want);out.write(raw);h.update(raw)
    assert all(counts)
    return dict(rows=sum(counts),native_calls=len(paths)*sum(counts),by_export={n:counts[i] for i,(n,_) in enumerate(names)},corpus_sha256=h.hexdigest())
