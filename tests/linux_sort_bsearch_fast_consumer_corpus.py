#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact historical deterministic ordinary numeric corpora."""
import random
MASK=(1<<64)-1

def order(x,sign):return x^(1<<63) if sign else x

def model(a,k,sign):
    lo,hi=0,len(a);key=order(k,sign)
    while lo<hi:
        mid=(lo+hi)//2;v=order(a[mid],sign)
        if v==key:return mid*8
        if v<key:lo=mid+1
        else:hi=mid
    return MASK

def bsearch_corpus():
    rng=random.Random(24122492)
    seed=(0,1,2,3,7,8,127,128,255,256,(1<<31)-1,1<<31,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK)
    for sign in (False,True):
        for n in range(65):
            for layout in (0,1,2):
                a=sorted([seed[(i//4 if layout==0 else i if layout==1 else 3)%len(seed)] for i in range(n)],key=lambda x:order(x,sign))
                for k in (*seed,42,1<<62):yield a,k,sign,True,0
        for i in range(2000):
            n=rng.randrange(257);a=sorted([rng.choice(seed) if i%2 else rng.getrandbits(64) for _ in range(n)],key=lambda x:order(x,sign))
            key=rng.choice(a) if n and i%2 else rng.getrandbits(64)
            yield a,key,sign,bool(i&1),i%8
        for n in (511,512,513,4095,4096,4097,8191,8192):
            a=sorted([seed[i%len(seed)] for i in range(n)],key=lambda x:order(x,sign))
            for k in (*seed,1234):yield a,k,sign,True,0

def sort_corpus():
    rng=random.Random(24122493);seed=[0,1,2,3,4,7,8,15,255,256,(1<<32)-1,1<<32,(1<<63)-1,1<<63,(1<<63)+1,MASK-1,MASK]
    for sign in (False,True):
        for n in range(65):
            x=[seed[i%len(seed)] for i in range(n)]
            for v in (x,x[::-1],[seed[7]]*n,rng.sample(x,len(x)) if n else []):
                yield v,seed[n%len(seed)],sign,True,0
        for i in range(700):
            n=rng.randrange(129);x=[rng.choice(seed) if i%2 else rng.getrandbits(64) for _ in range(n)]
            k=rng.choice(x) if n and i%2 else rng.getrandbits(64)
            yield x,k,sign,bool(i&1),i%8
        for n in (127,128,129,255,256,257,511,512,513,8191,8192):
            x=[seed[i%len(seed)] for i in range(n)];rng.shuffle(x)
            yield x,seed[7],sign,True,0
