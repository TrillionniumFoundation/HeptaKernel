#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Finite tree topologies, literal malformed inputs, and independent list orders."""
from __future__ import annotations
from functools import lru_cache
import sys
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
MASK=(1<<64)-1
BAD=(1<<64)-256
MAX_VIEW=(1<<63)-1
MAX_NODES=MAX_VIEW//24
NAMES=("native_linux_rb_first_v1","native_linux_rb_last_v1","native_linux_rb_next_v1","native_linux_rb_prev_v1","native_linux_rb_first_postorder_v1","native_linux_rb_next_postorder_v1")
ORACLE_NAMES=("oracle_rb_first_v1","oracle_rb_last_v1","oracle_rb_next_v1","oracle_rb_prev_v1","oracle_rb_first_postorder_v1","oracle_rb_next_postorder_v1")
def words(nodes):
    return b"".join(int(word).to_bytes(8,"little") for row in nodes for word in row)
def integer(value):
    assert type(value) is int and 0<=value<=MASK
    return value
def tree_orders(nodes,root):
    """An explicit DFS worklist gives whole inorder/postorder ID sequences."""
    n=len(nodes);seen=set();inorder=[];postorder=[]
    if root==0:
        assert n==0
        return inorder,postorder
    assert 1<=root<=n
    work=[(root,0,0)]
    while work:
        node,phase,parent=work.pop()
        assert 1<=node<=n
        parent_word,right,left=nodes[node-1]
        if phase==0:
            assert node not in seen,"Topology cycle or repeated child"
            seen.add(node)
            assert parent_word>>2==parent,"Parent topology differs"
            work.append((node,1,parent))
            if left:work.append((left,0,node))
        elif phase==1:
            inorder.append(node);work.append((node,2,parent))
            if right:work.append((right,0,node))
        else:postorder.append(node)
    assert len(seen)==n,"Unreachable fixture nodes"
    return inorder,postorder
def subtree_orders(nodes,start):
    """DFS only; no parent-climbing or successor algorithm is reproduced."""
    inorder=[];postorder=[];work=[(start,0)] if start else []
    seen=set()
    while work:
        node,phase=work.pop()
        assert 1<=node<=len(nodes)
        _,right,left=nodes[node-1]
        if phase==0:
            assert node not in seen
            seen.add(node);work.append((node,1))
            if left:work.append((left,0))
        elif phase==1:
            inorder.append(node);work.append((node,2))
            if right:work.append((right,0))
        else:postorder.append(node)
    return inorder,postorder
def model(name,nodes,root,start):
    mode=NAMES.index(name);inorder,postorder=tree_orders(nodes,root)
    if start==0:return 0
    if mode in (0,1,4):
        sub_in,sub_post=subtree_orders(nodes,start)
        return sub_in[0] if mode==0 else sub_in[-1] if mode==1 else sub_post[0]
    order=postorder if mode==5 else inorder
    index=order.index(start)+(-1 if mode==3 else 1)
    return order[index] if 0<=index<len(order) else 0
def make(name,nodes,root,start,label,alignment=0,base=0,suffix=0,literal=None,reference=True):
    assert name in NAMES and 0<=alignment<8 and base>=0 and suffix>=0
    assert all(len(row)==3 and all(type(x) is int and 0<=x<=MASK for x in row) for row in nodes)
    payload=bytes((0x43+11*i)%256 for i in range(base))+words(nodes)+bytes((0xb7+29*i)%256 for i in range(suffix))
    answer=model(name,nodes,root,start) if literal is None else integer(literal)
    defined=reference and not (NAMES.index(name) in (2,3) and start==0)
    return dict(name=name,mode=NAMES.index(name),nodes=[list(row) for row in nodes],root=root,start=start,
                label=label,alignment=alignment,base=base,count=len(nodes),length=len(payload),
                payload=payload,expected=answer,reference=defined)
def admitted(case):
    n=case["count"];length=case["length"];base=case["base"];start=case["start"]
    return length<=MAX_VIEW and base<=length and n<=MAX_NODES and 24*n<=length-base and start<=n
def expected(case):
    for field in ("length","base","count","start"):integer(case[field])
    if not admitted(case):return BAD
    if case["start"]==0:return 0
    return integer(case["expected"])
def public_case(case):
    return {key:value for key,value in case.items() if key not in ("payload","nodes")}
@lru_cache(None)
def shapes(count):
    if count==0:return (None,)
    return tuple((left,right) for nleft in range(count) for left in shapes(nleft) for right in shapes(count-1-nleft))
def from_shape(shape,ids,seed=0):
    nodes=[[0,0,0] for _ in ids];at=iter(ids)
    def visit(branch,parent):
        if branch is None:return 0
        node=next(at);left=visit(branch[0],node);right=visit(branch[1],node)
        nodes[node-1]=[(parent<<2)|((node+seed)%4),right,left]
        return node
    root=visit(shape,0)
    try:next(at);raise AssertionError("Unused fixture ID")
    except StopIteration:pass
    tree_orders(nodes,root)
    return nodes,root
def balanced(count,seed=0):
    nodes=[[0,0,0] for _ in range(count)]
    def visit(low,high,parent):
        if low>=high:return 0
        middle=(low+high)//2;node=middle+1
        left=visit(low,middle,node);right=visit(middle+1,high,node)
        nodes[node-1]=[(parent<<2)|((node+seed)%4),right,left]
        return node
    root=visit(0,count,0);tree_orders(nodes,root);return nodes,root
def chain(count,leftward,seed=0):
    nodes=[]
    for node in range(1,count+1):
        child=node+1 if node<count else 0
        nodes.append([((node-1)<<2)|((node+seed)%4),0 if leftward else child,child if leftward else 0])
    tree_orders(nodes,1 if count else 0)
    return nodes,1 if count else 0
def small_cases():
    serial=0
    for count in range(7):
        for shape_index,shape in enumerate(shapes(count)):
            for permutation in range(2):
                ids=list(range(1,count+1))
                if permutation:ids.reverse()
                nodes,root=from_shape(shape,ids,shape_index+permutation)
                for mode,name in enumerate(NAMES):
                    starts=(root,) if mode in (0,1,4) else tuple(range(count+1))
                    if mode in (0,1,4):starts=tuple(dict.fromkeys((0,root,1 if count else 0,count)))
                    for start in starts:
                        yield make(name,nodes,root,start,"exhaustive-small-topologies",
                                   serial%8,(serial//8)%8,serial%11)
                        serial+=1
def long_cases():
    serial=0
    for count in (7,8,15,16,31,32,63,64,127,128,255,256,511,512,1023,1024,4095,4096,8192):
        for shape in ("balanced","left-chain","right-chain"):
            nodes,root=balanced(count) if shape=="balanced" else chain(count,shape=="left-chain")
            for mode,name in enumerate(NAMES):
                starts=(root,) if mode in (0,1,4) else tuple(dict.fromkeys((1,count//2+1,count)))
                for start in starts:
                    yield make(name,nodes,root,start,"long-"+shape,
                               serial%8,(serial//8)%8,serial%17)
                    serial+=1
def alignment_cases():
    nodes,root=balanced(7,3)
    for alignment in range(8):
        for base in range(8):
            for name in NAMES:
                for start in (root,1,7):
                    yield make(name,nodes,root,start,"all-alignments",alignment,base,(alignment+base)%9)
def special_cases():
    # Exact standalone EMPTY_NODE topologies have literal original-C answers.
    for nodes,answers in (
        ([[4,0,0]],[1,1,0,0,1,1]),
        ([[4,2,2],[1,0,0]],[2,2,0,0,2,1]),
    ):
        for mode,name in enumerate(NAMES):
            yield make(name,nodes,1,1,"standalone-empty-node",mode%8,mode,7,
                       literal=answers[mode],reference=True)
    # Unvisited corrupt edges are not a whole-graph validation claim and are
    # excluded from the original C pointer-array campaign.
    yield make(NAMES[0],[[1,MASK,0]],1,1,"unvisited-right-edge",7,5,3,literal=1,reference=False)
    yield make(NAMES[1],[[1,0,MASK]],1,1,"unvisited-left-edge",6,4,2,literal=1,reference=False)
    yield make(NAMES[2],[[4,MASK,MASK]],1,1,"empty-skips-stale-edges",5,3,1,literal=0,reference=False)
    yield make(NAMES[3],[[4,MASK,MASK]],1,1,"empty-skips-stale-edges",4,2,0,literal=0,reference=False)
def malformed_cases():
    for bad in (2,1<<32,(1<<63)+1,MASK):
        for mode,fields in ((0,[1,0,bad]),(1,[1,bad,0]),(2,[1,bad,0]),(3,[1,0,bad]),(4,[1,0,bad])):
            yield make(NAMES[mode],[fields],1,1,"followed-child-out-of-range",mode,mode,3,literal=BAD,reference=False)
    for parent in (2,1<<32,(1<<62)-1):
        for mode in (2,3,5):
            yield make(NAMES[mode],[[(parent<<2)|1,0,0]],1,1,"followed-parent-out-of-range",mode,mode,1,literal=BAD,reference=False)
    for mode,fields in ((0,[1,0,1]),(1,[1,1,0]),(2,[1,1,1]),(3,[1,1,1]),(4,[1,0,1])):
        yield make(NAMES[mode],[fields],1,1,"bounded-self-cycle",mode,mode,5,literal=BAD,reference=False)
    nodes=[[8,0,0],[1,3,1],[9,0,3]]
    yield make(NAMES[5],nodes,2,1,"bounded-postorder-cycle",7,7,7,literal=BAD,reference=False)
    nodes=[[1,0,2],[4,0,3],[8,0,1]]
    for mode in (0,4):
        yield make(NAMES[mode],nodes,1,1,"bounded-three-node-cycle",mode,mode,2,literal=BAD,reference=False)
def shape_cases():
    for name in NAMES:
        for alignment in range(8):
            for size in (0,1,7,23,24,25,48,73):
                payload=bytes((0x19+17*i)%256 for i in range(size))
                rows=((size,size+1,0,0),(size,MASK,0,0),(size,0,size//24+1,0),
                      (size,0,1<<61,0),(size,0,MASK,0),(1<<63,0,0,0),
                      (MASK,0,0,0),(MAX_VIEW,MAX_VIEW,1,0),(MAX_VIEW,0,MAX_NODES+1,0),
                      (size,0,0,1),(size,0,0,MASK))
                for length,base,count,start in rows:
                    case=dict(name=name,mode=NAMES.index(name),nodes=[],root=0,start=start,
                              label="shape-refusal",alignment=alignment,base=base,count=count,
                              length=length,payload=payload,expected=BAD,reference=False)
                    assert expected(case)==BAD
                    yield case
def cases():
    yield from small_cases()
    yield from alignment_cases()
    yield from long_cases()
    yield from special_cases()
    yield from malformed_cases()
    yield from shape_cases()
def guard_cases():
    for count in (0,1,2,3,7,31,127,1023,8192):
        nodes,root=balanced(count,1)
        for mode,name in enumerate(NAMES):
            starts=(root,) if mode in (0,1,4) else tuple(dict.fromkeys((root,count)))
            for start in starts:
                case=make(name,nodes,root,start,"readonly-protected-end",0,mode%8,0)
                case["kind"]="readonly-end";yield case
    for mode,name in enumerate(NAMES):
        for label,length,base,count,start,wanted in (
            ("null-inaccessible",0,0,0,0,0),
            ("null-at-max-end",MAX_VIEW,MAX_VIEW,0,0,0),
            ("short-node-refusal",23,0,1,0,BAD),
            ("base-refusal",0,1,0,0,BAD),
            ("high-view-refusal",1<<63,0,0,0,BAD),
            ("count-wrap-refusal",0,0,1<<61,0,BAD),
            ("start-refusal",0,0,0,1,BAD),
        ):
            case=dict(name=name,mode=mode,nodes=[],root=0,start=start,label=label,alignment=0,
                      base=base,count=count,length=length,payload=b"",expected=wanted,
                      reference=False,kind="inaccessible")
            assert expected(case)==wanted
            yield case
def controls():
    tree=[[1,3,2],[4,0,0],[4,0,0]]
    return [
        ("first-direction",make(NAMES[0],tree,1,1,"compiled-incorrect-first",7,3,9),3),
        ("ignore-empty",make(NAMES[2],[[4,2,2],[1,0,0]],1,1,"compiled-incorrect-empty",7,3,9,literal=0),2),
        ("post-right-first",make(NAMES[4],tree,1,1,"compiled-incorrect-postorder",7,3,9),3),
    ]
def literal_checks():
    nodes=[[1,3,2],[4,0,0],[4,0,0]]
    assert tree_orders(nodes,1)==([2,1,3],[2,3,1])
    observations=[]
    for mode,start,wanted in ((0,1,2),(1,1,3),(2,2,1),(2,1,3),(2,3,0),
                              (3,3,1),(3,1,2),(3,2,0),(4,1,2),(5,2,3),(5,3,1),(5,1,0)):
        actual=model(NAMES[mode],nodes,1,start);assert actual==wanted
        observations.append(dict(name=NAMES[mode],start=start,result=actual))
    for variant,case,wrong in controls():
        assert expected(case)!=wrong
        observations.append(dict(variant=variant,correct=expected(case),wrong=wrong))
    return observations
if __name__=="__main__":
    import json
    from collections import Counter
    rows=list(cases());protected=list(guard_cases())
    print(json.dumps(dict(literal_checks=len(literal_checks()),ordinary=len(rows),protected=len(protected),
                          original_c_eligible=sum(row["reference"] for row in rows),
                          families=dict(Counter(row["label"] for row in rows))),sort_keys=True))
