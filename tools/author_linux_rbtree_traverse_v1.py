#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author bounded readonly HIA navigation over a versioned rb_node arena."""
from __future__ import annotations
import argparse,hashlib,json,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Assertions are required")
ROOT=Path(__file__).resolve().parents[1]
SOURCE=ROOT/"src/linux_rbtree_traverse_v1.hepta"
ABI=ROOT/"compatibility/native-linux-rbtree-traverse-v1-abi.json"
MASK64=(1<<64)-1
BAD=(1<<64)-256
MAX_NODES=((1<<63)-1)//24
EXPORTS=("native_linux_rb_first_v1","native_linux_rb_last_v1","native_linux_rb_next_v1","native_linux_rb_prev_v1","native_linux_rb_first_postorder_v1","native_linux_rb_next_postorder_v1")
VARIANTS=("correct","first-direction","ignore-empty","post-right-first")
class Function:
    def __init__(self,name,params):
        self.lines=[f"fn {name}({params}) -> (u64) effects(read,trap) entry(start)"];self.number=0;self.block_number=0;self.parameters={}
    def block(self,name,params):
        fields=[part.split(":") for part in params.split(",") if part]
        self.parameters={key:(key if name=="start" else f"b{self.block_number}_"+key) for key,_ in fields}
        renamed=",".join(self.parameters[key]+":"+typ for key,typ in fields)
        self.lines.append(f"block {name}({renamed})");self.block_number+=1
    def arg(self,value):return self.parameters.get(value,value)
    def op(self,typ,instruction,args=(),attrs=None):
        name="v"+str(self.number);self.number+=1
        line=f"  {name}:{typ} = {instruction}("+",".join(self.arg(value) for value in args)+")"
        if attrs is not None:line+=" "+json.dumps(attrs,separators=(",",":"))
        self.lines.append(line);return name
    def const(self,value):return self.op("u64","const",attrs={"value":value})
    def bin(self,op,left,right,typ="u64"):return self.op(typ,op,(left,right))
    def cmp(self,op,left,right):return self.bin("compare."+op,left,right,"bool")
    def call(self,name,*args):return self.op("u64","call",args,{"function":name})
    def jump(self,name,*args):self.lines.append("  jump "+name+"("+",".join(self.arg(value) for value in args)+")")
    def branch(self,c,left,la,right,ra):self.lines.append("  branch "+self.arg(c)+" "+left+"("+",".join(self.arg(value) for value in la)+") "+right+"("+",".join(self.arg(value) for value in ra)+")")
    def ret(self,v):self.lines.append("  ret("+self.arg(v)+")")
    def done(self):return "\n".join(self.lines+["end"])+"\n"
class DefinitionNameError(ValueError):
    def __init__(self,code,detail):
        self.code=code
        super().__init__(code+": "+detail)
def validate_definition_names(text):
    """Read all function/block declarations; reject missing or duplicate definitions."""
    def need(value,code,detail):
        if not value:raise DefinitionNameError(code,detail)
    identifier=r"[A-Za-z_][A-Za-z0-9_]*"
    parameter=re.compile(r"("+identifier+r"):(readbuf|u64)")
    function_header=re.compile(r"fn ("+identifier+r")\(([^()]*)\) -> \(u64\) effects\(read,trap\) entry\(start\)")
    block_header=re.compile(r"block ("+identifier+r")\(([^()]*)\)")
    ssa_line=re.compile(r"  (v[0-9]+):(u64|usize|bool|u8) = [a-z][a-z0-9_.]*\([^()]*\)(?: \{.*\})?")
    terminator=re.compile(r"  (?:ret\([^()]*\)|jump "+identifier+r"\([^()]*\)|branch "+identifier+r" "+identifier+r"\([^()]*\) "+identifier+r"\([^()]*\))")
    def params(value):
        if value=="":return []
        fields=[]
        for field in value.split(","):
            match=parameter.fullmatch(field)
            need(match is not None,"parameter-syntax",repr(field))
            fields.append(match.groups())
        return fields
    need(type(text) is str,"input-type","Expected text")
    need(text.isascii(),"non-ascii","ASCII HIA author output required")
    need(text.endswith("\n"),"final-newline","Missing final newline")
    lines=text.splitlines()
    need(len(lines)>=2 and lines[0]=="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf","header","Missing program header")
    export_header=re.fullmatch(r"exports\(("+identifier+r"(?:,"+identifier+r")*)\)",lines[1])
    need(export_header is not None,"exports","Malformed export list")
    exports=export_header.group(1).split(",")
    need(len(set(exports))==len(exports),"exports","Duplicate export")
    current=None;block=None;functions=[]
    def finish_block():
        need(block is not None,"missing-block","Function has no parsed blocks")
        need(block["terminated"],"missing-terminator",block["name"])
    for lineno,line in enumerate(lines[2:],3):
        if line.startswith("fn "):
            need(current is None,"nested-function",str(lineno))
            match=function_header.fullmatch(line)
            need(match is not None,"function-syntax",str(lineno))
            name,signature=match.groups()
            need(name not in [item["name"] for item in functions],"duplicate-function",name)
            current=dict(name=name,signature=params(signature),blocks=[],names=set(),ssa=[])
            block=None
        elif line.startswith("block "):
            need(current is not None,"outside-block",str(lineno))
            if block is not None:finish_block()
            match=block_header.fullmatch(line)
            need(match is not None,"block-syntax",str(lineno))
            name,fields=match.groups();definitions=params(fields)
            need(name not in current["blocks"],"duplicate-block",name)
            if not current["blocks"]:
                need(name=="start","entry-block",name)
                need(definitions==current["signature"],"entry-parameters",name)
            for name_,_ in definitions:
                need(name_ not in current["names"],"duplicate-definition",name_)
                current["names"].add(name_)
            current["blocks"].append(name);block=dict(name=name,terminated=False)
        elif line=="end":
            need(current is not None,"outside-end",str(lineno));finish_block()
            need(current["ssa"]==["v"+str(index) for index in range(len(current["ssa"]))],"non-dense-ssa",current["name"])
            functions.append(dict(name=current["name"],blocks=current["blocks"],
                                  ssa_definitions=len(current["ssa"]),definitions=len(current["names"])))
            current=None;block=None
        else:
            need(current is not None and block is not None,"unclassified-line",str(lineno))
            need(not block["terminated"],"after-terminator",str(lineno))
            match=ssa_line.fullmatch(line)
            if match is not None:
                name=match.group(1)
                need(name not in current["names"],"duplicate-definition",name)
                current["names"].add(name);current["ssa"].append(name)
            else:
                need(terminator.fullmatch(line) is not None,"unclassified-line",str(lineno))
                block["terminated"]=True
    need(current is None,"unclosed-function","Missing end")
    need(bool(functions),"missing-functions","No parsed functions")
    need(set(exports).issubset(item["name"] for item in functions),"undefined-export","Missing exported function")
    return dict(functions=functions,function_count=len(functions),
                block_count=sum(len(item["blocks"]) for item in functions))
def generate(variant="correct"):
    if variant not in VARIANTS:raise ValueError("Unknown variant")
    out=["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports("+",".join(EXPORTS)+")\n"]
    params="arena:readbuf,base:u64,count:u64,node:u64"
    for mode,name in enumerate(EXPORTS):
        f=Function(name,params);f.block("start",params)
        selected=1 if variant=="first-direction" and mode==0 else mode
        m=f.const(selected);v=f.call("rb_dispatch","arena","base","count","node",m);f.ret(v);out.append(f.done())
    p=params+",mode:u64";f=Function("rb_dispatch",p);f.block("start",p)
    length=f.op("usize","buffer.len",("arena",));length=f.op("u64","int.cast",(length,),{"mode":"wrap"})
    maximum=f.const((1<<63)-1);limit=f.const(MAX_NODES)
    a=f.cmp("le",length,maximum);b=f.cmp("le","base",length);c=f.cmp("le","count",limit)
    remain=f.bin("int.sub.wrap",length,"base");stride=f.const(24);need=f.bin("int.mul.wrap","count",stride)
    d=f.cmp("le",need,remain);e=f.bin("bool.and",a,b,"bool");e=f.bin("bool.and",e,c,"bool");e=f.bin("bool.and",e,d,"bool")
    f.branch(e,"shape",("arena","base","count","node","mode"),"bad",())
    f.block("shape","sa:readbuf,sb:u64,sc:u64,sn:u64,sm:u64")
    z=f.const(0);empty=f.cmp("eq","sn",z);f.branch(empty,"zero",(),"node",("sa","sb","sc","sn","sm"))
    f.block("node","na:readbuf,nb:u64,nc:u64,nn:u64,nm:u64")
    valid=f.cmp("le","nn","nc");f.branch(valid,"route",("na","nb","nc","nn","nm"),"bad",())
    f.block("route","ra:readbuf,rb:u64,rc:u64,rn:u64,rm:u64")
    one=f.const(1);direct=f.cmp("le","rm",one);f.branch(direct,"down",("ra","rb","rc","rn","rm"),"more",("ra","rb","rc","rn","rm"))
    f.block("down","da:readbuf,db:u64,dc:u64,dn:u64,dm:u64")
    result=f.call("rb_down","da","db","dc","dn","dm");f.ret(result)
    f.block("more","ma:readbuf,mb:u64,mc:u64,mn:u64,mm:u64")
    three=f.const(3);sib=f.cmp("le","mm",three);f.branch(sib,"sibling",("ma","mb","mc","mn","mm"),"post",("ma","mb","mc","mn","mm"))
    f.block("sibling","ia:readbuf,ib:u64,ic:u64,inn:u64,im:u64")
    two=f.const(2);side=f.bin("int.sub.wrap","im",two);result=f.call("rb_sibling","ia","ib","ic","inn",side);f.ret(result)
    f.block("post","pa:readbuf,pb:u64,pc:u64,pn:u64,pm:u64")
    four=f.const(4);first=f.cmp("eq","pm",four);f.branch(first,"postfirst",("pa","pb","pc","pn"),"postnext",("pa","pb","pc","pn"))
    f.block("postfirst","fa:readbuf,fb:u64,fc:u64,fnn:u64")
    two=f.const(2);result=f.call("rb_down","fa","fb","fc","fnn",two);f.ret(result)
    f.block("postnext","xa:readbuf,xb:u64,xc:u64,xn:u64")
    result=f.call("rb_postnext","xa","xb","xc","xn");f.ret(result)
    f.block("zero","");f.ret(f.const(0));f.block("bad","");f.ret(f.const(BAD));out.append(f.done())
    f=Function("rb_down",p);f.block("start",p);f.jump("loop","arena","base","count","node","mode","count")
    f.block("loop","la:readbuf,lb:u64,lc:u64,ln:u64,lm:u64,steps:u64")
    z=f.const(0);a=f.cmp("gt","ln",z);b=f.cmp("le","ln","lc");c=f.cmp("gt","steps",z)
    valid=f.bin("bool.and",a,b,"bool");valid=f.bin("bool.and",valid,c,"bool")
    f.branch(valid,"route",("la","lb","lc","ln","lm","steps"),"bad",())
    f.block("route","ra:readbuf,rb:u64,rc:u64,rn:u64,rm:u64,rs:u64")
    one=f.const(1);right=f.cmp("eq","rm",one);f.branch(right,"right",("ra","rb","rc","rn","rm","rs"),"left",("ra","rb","rc","rn","rm","rs"))
    f.block("right","qa:readbuf,qb:u64,qc:u64,qn:u64,qm:u64,qs:u64")
    field=f.const(8);child=f.call("rb_field","qa","qb","qn",field);f.jump("child","qa","qb","qc","qn","qm","qs",child)
    f.block("left","ea:readbuf,eb:u64,ec:u64,en:u64,em:u64,es:u64")
    if variant=="post-right-first":
        two=f.const(2);post=f.cmp("eq","em",two);f.branch(post,"wrongpost",("ea","eb","ec","en","em","es"),"normalleft",("ea","eb","ec","en","em","es"))
        f.block("wrongpost","wa:readbuf,wb:u64,wc:u64,wn:u64,wm:u64,ws:u64")
        field=f.const(8);child=f.call("rb_field","wa","wb","wn",field);f.jump("maybe","wa","wb","wc","wn","wm","ws",child)
        f.block("normalleft","na:readbuf,nb:u64,nc:u64,nn:u64,nm:u64,ns:u64")
        field=f.const(16);child=f.call("rb_field","na","nb","nn",field);f.jump("maybe","na","nb","nc","nn","nm","ns",child)
    else:
        field=f.const(16);child=f.call("rb_field","ea","eb","en",field);f.jump("maybe","ea","eb","ec","en","em","es",child)
    f.block("maybe","ma:readbuf,mb:u64,mc:u64,mn:u64,mm:u64,ms:u64,mchild:u64")
    z=f.const(0);two=f.const(2);empty=f.cmp("eq","mchild",z);post=f.cmp("eq","mm",two);second=f.bin("bool.and",empty,post,"bool")
    f.branch(second,"second",("ma","mb","mc","mn","mm","ms"),"child",("ma","mb","mc","mn","mm","ms","mchild"))
    f.block("second","sa:readbuf,sb:u64,sc:u64,sn:u64,sm:u64,ss:u64")
    field=f.const(16 if variant=="post-right-first" else 8);child=f.call("rb_field","sa","sb","sn",field);f.jump("child","sa","sb","sc","sn","sm","ss",child)
    f.block("child","ca:readbuf,cb:u64,cc:u64,cn:u64,cm:u64,cs:u64,child:u64")
    z=f.const(0);empty=f.cmp("eq","child",z);f.branch(empty,"done",("cn",),"again",("ca","cb","cc","child","cm","cs"))
    f.block("again","aa:readbuf,ab:u64,ac:u64,an:u64,am:u64,ast:u64")
    one=f.const(1);left=f.bin("int.sub.wrap","ast",one);f.jump("loop","aa","ab","ac","an","am",left)
    f.block("done","result:u64");f.ret("result");f.block("bad","");f.ret(f.const(BAD));out.append(f.done())
    f=Function("rb_sibling","arena:readbuf,base:u64,count:u64,node:u64,side:u64");f.block("start","arena:readbuf,base:u64,count:u64,node:u64,side:u64")
    zero=f.const(0);raw=f.call("rb_field","arena","base","node",zero);two=f.const(2);selftag=f.bin("int.shl.checked","node",two)
    if variant=="ignore-empty":
        one=f.const(1);empty=f.cmp("eq",one,zero)
    else:empty=f.cmp("eq",raw,selftag)
    f.branch(empty,"zero",(),"route",("arena","base","count","node","side"))
    f.block("route","ra:readbuf,rb:u64,rc:u64,rn:u64,rs:u64")
    zero=f.const(0);next_=f.cmp("eq","rs",zero);f.branch(next_,"right",("ra","rb","rc","rn","rs"),"left",("ra","rb","rc","rn","rs"))
    for block,field in (("right",8),("left",16)):
        f.block(block,"da:readbuf,db:u64,dc:u64,dn:u64,ds:u64")
        v=f.const(field);child=f.call("rb_field","da","db","dn",v);f.jump("child","da","db","dc","dn","ds",child)
    f.block("child","ca:readbuf,cb:u64,cc:u64,cn:u64,cs:u64,child:u64")
    z=f.const(0);has=f.cmp("gt","child",z);f.branch(has,"descend",("ca","cb","cc","child","cs"),"climb",("ca","cb","cc","cn","cs","cc"))
    f.block("descend","ea:readbuf,eb:u64,ec:u64,en:u64,es:u64")
    result=f.call("rb_down","ea","eb","ec","en","es");f.ret(result)
    f.block("climb","la:readbuf,lb:u64,lc:u64,ln:u64,ls:u64,steps:u64")
    z=f.const(0);more=f.cmp("gt","steps",z);f.branch(more,"parent",("la","lb","lc","ln","ls","steps"),"bad",())
    f.block("parent","pa:readbuf,pb:u64,pc:u64,pn:u64,ps:u64,pt:u64")
    z=f.const(0);raw=f.call("rb_field","pa","pb","pn",z);two=f.const(2);parent=f.bin("int.shr.checked",raw,two)
    empty=f.cmp("eq",parent,z);f.branch(empty,"zero",(),"admitparent",("pa","pb","pc","pn","ps","pt",parent))
    f.block("admitparent","aa:readbuf,ab:u64,ac:u64,an:u64,aside:u64,at:u64,ap:u64")
    valid=f.cmp("le","ap","ac");f.branch(valid,"parentside",("aa","ab","ac","an","aside","at","ap"),"bad",())
    f.block("parentside","sa:readbuf,sb:u64,sc:u64,sn:u64,ss:u64,st:u64,sp:u64")
    z=f.const(0);isnext=f.cmp("eq","ss",z);f.branch(isnext,"parentright",("sa","sb","sc","sn","ss","st","sp"),"parentleft",("sa","sb","sc","sn","ss","st","sp"))
    for block,field in (("parentright",8),("parentleft",16)):
        f.block(block,"qa:readbuf,qb:u64,qc:u64,qn:u64,qs:u64,qt:u64,qp:u64")
        v=f.const(field);child=f.call("rb_field","qa","qb","qp",v);f.jump("compare","qa","qb","qc","qn","qs","qt","qp",child)
    f.block("compare","ka:readbuf,kb:u64,kc:u64,kn:u64,ks:u64,kt:u64,kp:u64,kchild:u64")
    same=f.cmp("eq","kn","kchild");f.branch(same,"again",("ka","kb","kc","kp","ks","kt"),"done",("kp",))
    f.block("again","ga:readbuf,gb:u64,gc:u64,gn:u64,gs:u64,gt:u64")
    one=f.const(1);left=f.bin("int.sub.wrap","gt",one);f.jump("climb","ga","gb","gc","gn","gs",left)
    f.block("done","result:u64");f.ret("result");f.block("zero","");f.ret(f.const(0));f.block("bad","");f.ret(f.const(BAD));out.append(f.done())
    f=Function("rb_postnext",params);f.block("start",params)
    zero=f.const(0);raw=f.call("rb_field","arena","base","node",zero);two=f.const(2);parent=f.bin("int.shr.checked",raw,two)
    empty=f.cmp("eq",parent,zero);f.branch(empty,"zero",(),"admit",("arena","base","count","node",parent))
    f.block("admit","aa:readbuf,ab:u64,ac:u64,an:u64,ap:u64")
    valid=f.cmp("le","ap","ac");f.branch(valid,"left",("aa","ab","ac","an","ap"),"bad",())
    f.block("left","la:readbuf,lb:u64,lc:u64,ln:u64,lp:u64")
    field=f.const(16);left=f.call("rb_field","la","lb","lp",field);match=f.cmp("eq","ln",left)
    f.branch(match,"right",("la","lb","lc","lp"),"done",("lp",))
    f.block("right","ra:readbuf,rb:u64,rc:u64,rp:u64")
    field=f.const(8);right=f.call("rb_field","ra","rb","rp",field);z=f.const(0);has=f.cmp("gt",right,z)
    f.branch(has,"descend",("ra","rb","rc",right),"done",("rp",))
    f.block("descend","da:readbuf,db:u64,dc:u64,dn:u64")
    mode=f.const(2);result=f.call("rb_down","da","db","dc","dn",mode);f.ret(result)
    f.block("done","result:u64");f.ret("result");f.block("zero","");f.ret(f.const(0));f.block("bad","");f.ret(f.const(BAD));out.append(f.done())
    f=Function("rb_field","arena:readbuf,base:u64,node:u64,field:u64");f.block("start","arena:readbuf,base:u64,node:u64,field:u64")
    one=f.const(1);index=f.bin("int.sub.wrap","node",one);stride=f.const(24);offset=f.bin("int.mul.wrap",index,stride)
    offset=f.bin("int.add.wrap","base",offset);offset=f.bin("int.add.wrap",offset,"field")
    result=f.call("rb_word","arena",offset);f.ret(result);out.append(f.done())
    f=Function("rb_word","arena:readbuf,offset:u64");f.block("start","arena:readbuf,offset:u64")
    z=f.const(0);f.jump("loop","arena","offset",z,z)
    f.block("loop","la:readbuf,lo:u64,li:u64,value:u64")
    eight=f.const(8);more=f.cmp("lt","li",eight);f.branch(more,"byte",("la","lo","li","value"),"done",("value",))
    f.block("byte","ba:readbuf,bo:u64,bi:u64,bv:u64")
    offset=f.bin("int.add.wrap","bo","bi");offset=f.op("usize","int.cast",(offset,),{"mode":"wrap"})
    byte=f.op("u8","buffer.load",("ba",offset));byte=f.op("u64","int.cast",(byte,),{"mode":"wrap"})
    three=f.const(3);shift=f.bin("int.shl.checked","bi",three);part=f.bin("int.shl.checked",byte,shift);value=f.bin("bit.or","bv",part)
    one=f.const(1);index=f.bin("int.add.wrap","bi",one);f.jump("loop","ba","bo",index,value)
    f.block("done","result:u64");f.ret("result");out.append(f.done())
    text="".join(out)
    validate_definition_names(text)
    return text.encode()
def contract(raw):
    return dict(schema="heptakernel.native-linux-rbtree-traverse-abi.v1",source="src/linux_rbtree_traverse_v1.hepta",
      source_sha256=hashlib.sha256(raw).hexdigest(),profile="hepta.hia.program.disjoint.v1",
      exports={name:dict(parameters=[6,1,1,1],effects=10) for name in EXPORTS},
      arguments=["arena:readbuf","base:u64","count:u64","node:u64"],register_words=5,external_imports=0,
      representation=dict(stride_bytes=24,byte_order="little",node_ids="1 through count; 0 is null",
        fields={"0":"(parent_id << 2) | low_two_flag_bits","8":"right child ID","16":"left child ID"},
        empty_node="The parent/flag word equals node_id << 2 exactly; only next/prev apply this check.",
        original_layout="Versioned bounded-ID representation; not the Linux pointer ABI."),
      admission=dict(maximum_view_bytes=(1<<63)-1,maximum_nodes=MAX_NODES,base="base <= view.length",bytes="24 * count <= view.length - base",before_any_data_access=True),
      results=dict(null=0,found="node ID",invalid_u64=BAD,invalid_name="HIA_BAD_SHAPE",invalid_conditions=["Invalid view/base/count/start ID.","An actually followed child or parent ID exceeds count.","A descent or parent climb exhausts count node visits."]),
      null_start="All six exports return zero without data access after successful shape admission. This extends next/prev beyond original C's non-null precondition.",
      bounded_work="Every descent and parent-climb loop has a count-visit budget; byte loads iterate eight times.",
      malformed_graph="Bounds and budget checks apply only along the chosen traversal. Global tree validity, ordering, colors, acyclicity of unvisited edges and reciprocal links are caller preconditions, not validated claims.",
      mutation="No stores. Every byte of the arena and guards remains unchanged.",
      preconditions=["Stable resident readonly arena with no concurrent writes or unmapping.","A valid tree or explicitly admitted standalone empty-node fixture for original-C equivalence."],
      postorder_empty_node="No EMPTY_NODE shortcut. An isolated self-parent node with null children returns itself from next_postorder, matching the fixed original C.",
      qualification_variants=list(VARIANTS[1:]),reference=dict(repository="gregkh/linux",commit="7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",paths=["lib/rbtree.c","include/linux/rbtree.h","include/linux/rbtree_types.h","include/linux/rbtree_augmented.h"]),
      scope="Ordinary serial navigation only. Mutation, balance repair, cached/linked variants, augmentation, RCU and runtime adoption require separate qualification.",
      default_runtime_adopted=False,guest_calls=0,full_linux_acceptance="HOLD")
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--write",action="store_true");p.add_argument("--check",action="store_true");p.add_argument("--report",type=Path,required=True);a=p.parse_args()
    if a.write==a.check:raise ValueError("Choose exactly --write or --check")
    raw=generate();abi=(json.dumps(contract(raw),indent=2,sort_keys=True)+"\n").encode()
    if a.report.exists():raise ValueError("Fresh report required")
    if a.write:
        for path,data in ((SOURCE,raw),(ABI,abi)):
            path.parent.mkdir(parents=True,exist_ok=True)
            with path.open("xb") as out:out.write(data)
    if SOURCE.read_bytes()!=raw or ABI.read_bytes()!=abi:raise ValueError("Source or ABI differs")
    result=dict(schema="heptakernel.linux-rbtree-traverse-author.v1",status="PASS",source_bytes=len(raw),source_sha256=hashlib.sha256(raw).hexdigest(),abi_sha256=hashlib.sha256(abi).hexdigest(),functions=raw.count(b"\nfn "),exports=list(EXPORTS),compiler_calls=0,native_calls=0,guest_calls=0)
    a.report.parent.mkdir(parents=True,exist_ok=True)
    with a.report.open("x") as out:out.write(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
