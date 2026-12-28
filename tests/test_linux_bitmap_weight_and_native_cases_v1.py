#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-data qualification of the versioned WeightAnd native adapter."""
from __future__ import annotations
import argparse
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import stat
import sys
import tempfile
import time
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit("WeightAnd data qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_linux_bitmap_weight_and_native_v1 as provenance
import linux_bitmap_weight_and_native_cases_v1 as adapter
import linux_bitmap_weight_and_v1_cases as original
import linux_bitmap_weight_and_v1_reference as reference

MASK64=(1<<64)-1
SCHEMA="heptakernel.bitmap-weight-and-native-data.v1"
PARENT="tests/linux_bitmap_bitremap_native_v1.py"
PARENT_SHA256="56e2c746cfefd2a15bacada3f8ab05e3db02a94c8562d5bfc96da857d0695433"
OUTPUT=None
OBSERVATIONS=[]
REFUSALS=[]
GUARD_PROBES=[]
SOURCE_REPORT=None
FUNCTIONS={}
FUNCTION_IDENTITIES={}
SUBJECT={"name":"bitmap_weight_and","cases":adapter}
def no_execution(event,args):
    denied={"subprocess.Popen","os.system","os.posix_spawn","os.fork","os.forkpty",
      "os.spawn","os.exec","pty.spawn","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
      "socket.__new__","socket.connect","socket.bind","socket.getaddrinfo"}
    if event in denied or event.startswith(("os.spawn","os.exec")):
        raise AssertionError("SOURCE data-only execution guard: "+event)
sys.addaudithook(no_execution)

def json_bytes(value):
    return (json.dumps(value,sort_keys=True,indent=2,default=lambda item:
        {"python_type":type(item).__name__,"hex":bytes(item).hex()})+"\n").encode()
def raw_identity(raw):
    return provenance.identity(raw)
def write(name,raw):
    path=OUTPUT/name
    with path.open("xb") as stream:stream.write(raw)
    assert path.read_bytes()==raw
    return dict(path=str(path),**raw_identity(raw))
def snapshot():
    paths=set(provenance.source_paths(ROOT))|{ROOT/p["path"] for p in provenance.frozen_sources(ROOT)}
    rows={}
    for path in sorted(paths):
        name=path.relative_to(ROOT).as_posix()
        raw,mode=provenance.read(ROOT,name)
        rows[name]=dict(path=name,mode=mode,**raw_identity(raw))
    return rows
def pure_functions():
    raw,mode=provenance.read(ROOT,PARENT)
    assert mode==0o644 and hashlib.sha256(raw).hexdigest()==PARENT_SHA256
    tree=ast.parse(raw)
    allowed=("guard","encoded_arguments","validate_observation")
    nodes=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in allowed]
    assert {node.name for node in nodes}==set(allowed)
    functions={"GUARD":32}
    module=ast.Module(body=nodes,type_ignores=[])
    exec(compile(module,str(ROOT/PARENT),"exec"),functions)
    originals=provenance.whole_nodes(raw,ast.FunctionDef)
    derived=provenance.whole_nodes((ROOT/"tests/linux_bitmap_weight_and_native_v1.py").read_bytes(),ast.FunctionDef)
    for name in allowed:
        assert originals[name]==derived[name]
        FUNCTION_IDENTITIES[name]=raw_identity(originals[name])
    return functions
def independent_bits(entry,data,raw_count,right):
    width={"native_linux_bitmap_weight_and32_v1":32,
           "native_linux_bitmap_weight_and64_v1":64}[entry]
    count=raw_count%(1<<32)
    if len(data)>8192:
        return reference.EINVAL
    if count==0:
        return 0
    if count>32768:
        return reference.EINVAL
    extent=((count+width-1)//width)*(width//8)
    if extent>len(data) or right>len(data) or extent>len(data)-right:
        return reference.EINVAL
    result=0
    for bit in range(count):
        mask=1<<(bit%8)
        if data[bit//8]&mask and data[right+bit//8]&mask:
            result+=1
    return result
def case_for(entry,data,count,right,label="independent"):
    return {"entry":entry,"args":(bytes(data),count,right),"output_index":None,"id":label}
def observation(case,alignment,ordinal):
    result,args=adapter.expected(case)
    guard=FUNCTIONS["guard"]
    prefix,suffix=guard(0,0,32+alignment),guard(0,1,32)
    allocation=0x100000+ordinal*0x10000
    return {"id":case["id"],"entry":case["entry"],"alignment":alignment,"result":result,
      "arguments":FUNCTIONS["encoded_arguments"](case["args"]),
      "roots":[{"index":0,"allocation_address":allocation,"address":allocation+len(prefix),
       "before_hex":(prefix+bytes(case["args"][0])+suffix).hex(),
       "after_hex":(prefix+bytes(args[0])+suffix).hex()}]}
def refusal(label,payload,action,errors=(AssertionError,ValueError)):
    try:
        action()
    except errors as exc:
        REFUSALS.append({"label":label,"input":payload,"status":"REFUSED",
                         "exception":type(exc).__name__,"message":str(exc)})
    else:
        raise AssertionError("accepted malformed data: "+label)
def describe_args(values):
    result=[]
    for value in values:
        if type(value) in (bytes,bytearray):
            result.append({"type":type(value).__name__,"hex":bytes(value).hex()})
        elif type(value) is memoryview:
            result.append({"type":"memoryview","format":value.format,"ndim":value.ndim,
               "contiguous":value.c_contiguous,"bytes_hex":value.tobytes().hex()})
        else:result.append({"type":type(value).__name__,"repr":repr(value)})
    return result

class WeightAndDataTests(unittest.TestCase):
    def test_01_complete_source_derivations(self):
        self.assertEqual(SOURCE_REPORT["status"],"SOURCE_DERIVATION_PASS")
        self.assertEqual(SOURCE_REPORT["original_source_files"],63)
        self.assertEqual(SOURCE_REPORT["original_source_bytes"],1969002)
        self.assertEqual([r["name"] for r in SOURCE_REPORT["derivations"]],["adapter","runner"])
        self.assertTrue(all(r["complete_forward_and_reverse"] for r in SOURCE_REPORT["derivations"]))
        self.assertEqual(adapter.AUTHOR_DATA_PINS,tuple(provenance.frozen_sources(ROOT)))
        self.assertEqual(adapter.EXPORTS,tuple(reference.ENTRIES))
        self.assertEqual(adapter.PLANNED_ALIGNMENTS,tuple(range(8)))

    def test_02_complete_original_order_and_literals(self):
        corpus=original.frozen_corpus()
        originals=tuple(original.selected_cases())
        adapted=adapter.selected_cases()
        self.assertEqual(len(originals),len(adapted))
        self.assertEqual(len(adapted),220)
        self.assertEqual(len(corpus["literal_ids"]),44)
        for source,row,literal in zip(originals,adapted,corpus["rows"],strict=True):
            self.assertEqual(set(row),{"label","entry","arguments","id","output_index","origin","args"})
            self.assertEqual({key:row[key] for key in source},source)
            self.assertEqual(row["id"],literal["id"])
            self.assertEqual(row["args"],(bytes.fromhex(literal["data_hex"]),
                int(literal["raw_nbits"]),int(literal["raw_right_offset"])))
            self.assertEqual(adapter.expected(row),(int(literal["expected_return"]),row["args"]))
            self.assertEqual(row["output_index"],None)
        self.assertEqual([r["id"] for r in adapted if r["id"] in corpus["literal_ids"]],
                         corpus["literal_ids"])

    def test_03_independent_bitwise_oracle(self):
        for row in adapter.selected_cases():
            data,count,right=row["args"]
            self.assertEqual(adapter.expected(row)[0],
                             independent_bits(row["entry"],data,count,right))
        corpus=original.frozen_corpus()
        literal_rows=[r for r in corpus["rows"] if r["id"] in corpus["literal_ids"]]
        self.assertEqual(len(literal_rows),44)
        for row in literal_rows:
            self.assertEqual(independent_bits(row["entry"],bytes.fromhex(row["data_hex"]),
                int(row["raw_nbits"]),int(row["raw_right_offset"])),int(row["expected_return"]))

    def test_04_all_eight_alignments_complete_roots(self):
        for ordinal,case in enumerate(adapter.selected_cases()):
            for alignment in adapter.PLANNED_ALIGNMENTS:
                observed=observation(case,alignment,ordinal)
                total=FUNCTIONS["validate_observation"](case,alignment,observed,SUBJECT)
                self.assertEqual(total,64+alignment+len(case["args"][0]))
                OBSERVATIONS.append({"origin":"synthetic-data-only","observation":observed,
                                     "complete_guarded_root_bytes":total})
        self.assertEqual(len(OBSERVATIONS),1760)

    def test_05_complete_root_ownership(self):
        data=bytearray(range(24))
        cloned=adapter.clone_args((data,(1<<63)+65,MASK64))
        data[0]^=255
        self.assertEqual(cloned,(bytes(range(24)),(1<<63)+65,MASK64))
        cases=adapter.selected_cases()
        row=next(r for r in cases if len(r["args"][0])>0)
        before=row["args"]
        row["arguments"][0][0]^=255
        self.assertEqual(row["args"],before)
        self.assertEqual(adapter.clone_args((memoryview(b"abcd"),0,MASK64)),(b"abcd",0,MASK64))
        self.assertEqual(adapter.clone_args([b"",1<<32,MASK64]),(b"",1<<32,MASK64))

    def test_06_capture_cap_zero_and_raw_words(self):
        for entry in adapter.EXPORTS:
            samples=[
                (b"",0,MASK64,0),(b"",1<<32,MASK64,0),
                (bytes(8192),1<<63,MASK64,0),
                (bytes(8193),0,0,reference.EINVAL),
                (bytes(8193),1<<32,MASK64,reference.EINVAL),
                (bytes(8192),32769,0,reference.EINVAL),
                (bytes(8192),1,1<<32,reference.EINVAL),
                (bytes(8192),1,MASK64,reference.EINVAL),
                (b"\xff"*32,(1<<63)|(1<<32)|65,16,65)]
            for data,count,right,expected in samples:
                row=case_for(entry,data,count,right)
                self.assertEqual(adapter.expected(row),(expected,row["args"]))
            self.assertGreater(adapter.expected(case_for(entry,b"\xff"*16,5,8))[0],1)

    def test_07_complete_word_extents_aliases_and_tails(self):
        for entry,width in (("native_linux_bitmap_weight_and32_v1",32),
                            ("native_linux_bitmap_weight_and64_v1",64)):
            for count in (1,width-1,width,width+1,63,65,32768):
                extent=((count+width-1)//width)*(width//8)
                for right in (0,1,3,7,extent):
                    size=max(extent,right+extent)
                    data=bytes((i*73+19)&255 for i in range(size))
                    row=case_for(entry,data,count,right)
                    self.assertEqual(adapter.expected(row),
                        (independent_bits(entry,data,count,right),row["args"]))
                    short=data[:max(0,extent-1)]
                    self.assertEqual(adapter.expected(case_for(entry,short,count,0))[0],
                                     reference.EINVAL)
            for count in (1,7,9,33,65):
                extent=((count+width-1)//width)*(width//8)
                data=b"\xff"*(extent*2+7)
                row=case_for(entry,data,count,extent+7)
                self.assertEqual(adapter.expected(row)[0],count)
                # Only high padding bits change: the logical intersection is unchanged.
                changed=bytearray(data)
                for bit in range(count,extent*8):
                    changed[bit//8]&=~(1<<(bit%8))
                self.assertEqual(adapter.expected(case_for(entry,changed,count,extent+7))[0],count)
            boundary=case_for(entry,b"\xff"*4,1,0)
            self.assertEqual(adapter.expected(boundary)[0],1 if width==32 else reference.EINVAL)

    def test_08_malformed_argument_and_case_shapes(self):
        malformed=[
            (), (b"",0), (b"",0,0,0), (b"",True,0), (b"",0,False),
            (b"",1.0,0),(b"",0,"0"),(b"",-1,0),(b"",0,-1),
            (b"",1<<64,0),(b"",0,1<<64),("abcd",0,0),([1,2],0,0),
            (memoryview(bytearray(8))[::2],0,0),
            (memoryview(bytearray(8)).cast("I"),0,0),
            (memoryview(bytearray(8)).cast("B",shape=(2,4)),0,0)]
        for index,args in enumerate(malformed):
            refusal("malformed-arguments-%02d"%index,describe_args(args),
                    lambda args=args:adapter.clone_args(args),(ValueError,))
        base=case_for(adapter.EXPORTS[0],b"\xff"*16,5,8)
        bad=[dict(base,entry="unknown"),dict(base,entry=True),dict(base,output_index=0),
             {k:v for k,v in base.items() if k!="output_index"},
             dict(base,args=(b"",0)),dict(base,args=(b"",True,0))]
        for index,row in enumerate(bad):
            refusal("malformed-case-%02d"%index,
                    {"entry":row.get("entry"),"output_index":row.get("output_index"),
                     "args":describe_args(row.get("args",()))},
                    lambda row=row:adapter.expected(row),(ValueError,))

    def test_09_malformed_oracle_records(self):
        original_function=reference.expected
        entry=adapter.EXPORTS[0]
        valid=case_for(entry,b"\xff"*16,5,8)
        zero=case_for(entry,b"",1<<32,MASK64)
        invalid=case_for(entry,b"",1,0)
        answer=original_function(entry,*valid["args"])
        rows=[
          ("extra",valid,dict(answer,other=0)),
          ("missing",valid,{k:v for k,v in answer.items() if k!="input"}),
          ("boolean-result",valid,dict(answer,**{"return":True})),
          ("negative-result",valid,dict(answer,**{"return":-1})),
          ("overflow-result",valid,dict(answer,**{"return":1<<64})),
          ("input-type",valid,dict(answer,input=bytearray(answer["input"]))),
          ("input-byte",valid,dict(answer,input=b"\x00"+answer["input"][1:])),
          ("extent-byte",valid,dict(answer,required_bytes=3)),
          ("extent-boolean",valid,dict(answer,required_bytes=True)),
          ("population-bound",valid,dict(answer,**{"return":6})),
          ("zero-identity",zero,{"return":1,"input":b"","required_bytes":0}),
          ("refusal-result",invalid,{"return":0,"input":b"","required_bytes":None}),
          ("refusal-extent",invalid,{"return":reference.EINVAL,"input":b"","required_bytes":0})]
        try:
            for label,case,proposed in rows:
                reference.expected=lambda *args,proposed=proposed:proposed
                refusal("oracle-"+label,
                    {"entry":case["entry"],"arguments":FUNCTIONS["encoded_arguments"](case["args"]),
                     "proposed_oracle":proposed},
                    lambda case=case:adapter.expected(case),(ValueError,))
        finally:
            reference.expected=original_function
        self.assertIs(reference.expected,original_function)
        self.assertEqual(adapter.expected(valid)[0],5)

    def test_10_complete_observation_refusal_controls(self):
        case=case_for(adapter.EXPORTS[0],b"\xff"*16,(1<<63)|5,8,"guarded-control")
        baseline=observation(case,0,0)
        changes=[]
        def change(label,mutator):
            row=copy.deepcopy(baseline);mutator(row);changes.append((label,case,row))
        change("result",lambda r:r.update(result=4))
        change("boolean-result",lambda r:r.update(result=True))
        change("negative-result",lambda r:r.update(result=-1))
        change("extra-key",lambda r:r.update(other=0))
        change("id",lambda r:r.update(id="wrong"))
        change("entry",lambda r:r.update(entry=adapter.EXPORTS[1]))
        change("boolean-alignment",lambda r:r.update(alignment=False))
        change("alignment",lambda r:r.update(alignment=1))
        change("scalar-high-bits",lambda r:r["arguments"][1].update(word=5))
        change("scalar-boolean",lambda r:r["arguments"][2].update(word=True))
        change("captured-byte",lambda r:r["arguments"][0].update(hex="00"+r["arguments"][0]["hex"][2:]))
        change("captured-tail",lambda r:r["arguments"][0].update(hex=r["arguments"][0]["hex"][:-2]))
        change("root-index",lambda r:r["roots"][0].update(index=1))
        change("root-index-boolean",lambda r:r["roots"][0].update(index=False))
        change("root-duplicate",lambda r:r["roots"].append(copy.deepcopy(r["roots"][0])))
        change("missing-root",lambda r:r.update(roots=[]))
        change("root-extra-key",lambda r:r["roots"][0].update(other=0))
        change("allocation-zero",lambda r:r["roots"][0].update(allocation_address=0))
        change("allocation-boolean",lambda r:r["roots"][0].update(allocation_address=True))
        change("wrong-view-address",lambda r:r["roots"][0].update(address=r["roots"][0]["address"]+8))
        change("allocation-overflow",lambda r:r["roots"][0].update(
            allocation_address=(1<<64)-64,address=(1<<64)-32))
        for label,offset,fields in (
          ("prefix",0,("before_hex","after_hex")),
          ("suffix",-1,("before_hex","after_hex")),
          ("readonly-first",32,("after_hex",)),
          ("readonly-last",47,("after_hex",)),
          ("before-payload",33,("before_hex",))):
            def corrupt(row,offset=offset,fields=fields):
                for field in fields:
                    raw=bytearray.fromhex(row["roots"][0][field]);raw[offset]^=1
                    row["roots"][0][field]=raw.hex()
            change(label,corrupt)
        high_right=case_for(adapter.EXPORTS[0],b"\xff"*16,5,(1<<32)+8,"right-high-word")
        proposed=observation(high_right,0,1);proposed["arguments"][2]["word"]=8
        changes.append(("right-high-bits",high_right,proposed))
        for label,source,row in changes:
            refusal("observation-"+label,{"source":FUNCTIONS["encoded_arguments"](source["args"]),
                      "case_id":source["id"],"observation":row},
                    lambda source=source,row=row:FUNCTIONS["validate_observation"](source,0,row,SUBJECT))
        self.assertEqual(FUNCTIONS["validate_observation"](case,0,baseline,SUBJECT),80)

    def test_11_complete_corpus_parser_refusals(self):
        corpus=original.frozen_corpus()
        changes=[]
        def changed(label,edit):
            row=copy.deepcopy(corpus);edit(row);changes.append((label,json.dumps(row)))
        changed("boolean-count",lambda r:r.update(case_count=True))
        changed("row-order",lambda r:r["rows"].reverse())
        changed("extra-row-field",lambda r:r["rows"][0].update(other=0))
        changed("noncanonical-decimal",lambda r:r["rows"][0].update(raw_nbits="00"))
        changed("numeric-raw-word",lambda r:r["rows"][0].update(raw_nbits=0))
        changed("negative-right",lambda r:r["rows"][0].update(raw_right_offset="-1"))
        changed("overflow-right",lambda r:r["rows"][0].update(raw_right_offset=str(1<<64)))
        changed("impossible-return",lambda r:r["rows"][0].update(expected_return="32769"))
        changed("uppercase-bytes",lambda r:r["rows"][0].update(data_hex="FF"))
        changed("odd-bytes",lambda r:r["rows"][0].update(data_hex="f"))
        changed("duplicate-literal",lambda r:r["literal_ids"].__setitem__(0,r["literal_ids"][1]))
        changed("unknown-literal",lambda r:r["literal_ids"].__setitem__(0,"unknown"))
        text=json.dumps(corpus)
        changes.append(("duplicate-key",'{"schema":"duplicate",'+text[1:]))
        changes.append(("float-count",text.replace('"case_count": 220','"case_count": 220.0')))
        changes.append(("nonfinite-count",text.replace('"case_count": 220','"case_count": NaN')))
        for label,payload in changes:
            refusal("corpus-"+label,{"complete_json":payload},
                    lambda payload=payload:original.parse_corpus(payload),(ValueError,))

    def test_12_derivation_and_json_refusals(self):
        plan=provenance.strict_json((ROOT/provenance.PLAN).read_bytes())
        for recipe in plan["recipes"]:
            parent=(ROOT/recipe["parent"]["path"]).read_bytes()
            cases=[]
            row=copy.deepcopy(recipe);row["edits"][0]["count"]=True;cases.append(("boolean-count",row))
            row=copy.deepcopy(recipe);row["edits"][0]["count"]+=1;cases.append(("wrong-count",row))
            row=copy.deepcopy(recipe);row["edits"][0]["after"]+="\n# unexpected\n";cases.append(("changed-transform",row))
            row=copy.deepcopy(recipe);row["edits"][0]["output"]["sha256"]="0"*64;cases.append(("changed-intermediate",row))
            row=copy.deepcopy(recipe);row["derived"]["sha256"]="0"*64;cases.append(("changed-output-pin",row))
            for label,row in cases:
                refusal("derivation-"+recipe["name"]+"-"+label,row,
                        lambda row=row,parent=parent:provenance.derive(parent,row),(AssertionError,))
            corrupt=parent+b"\n"
            refusal("derivation-"+recipe["name"]+"-changed-parent",
                    {"parent_identity":raw_identity(corrupt),"parent_utf8":corrupt.decode(),"recipe":recipe},
                    lambda corrupt=corrupt,recipe=recipe:provenance.derive(corrupt,recipe),(AssertionError,))
        for payload in ('{"a":1,"a":2}','{"a":1.0}','{"a":NaN}','{"a":Infinity}'):
            refusal("strict-json-"+str(len(REFUSALS)),{"complete_json":payload},
                    lambda payload=payload:provenance.strict_json(payload),(AssertionError,))

    def test_13_pin_refusals_use_only_new_scratch(self):
        with tempfile.TemporaryDirectory(prefix="pin-controls-",dir=OUTPUT) as directory:
            root=Path(directory).resolve()
            data=b"WeightAnd source identity fixture\n"
            good=root/"good.txt";good.write_bytes(data);good.chmod(0o644)
            pin=dict(path="good.txt",mode=0o644,**raw_identity(data))
            self.assertEqual(adapter._checked_pin(root,pin),good)
            self.assertEqual(provenance.checked(root,pin),data)
            variations=[
                ("size",dict(pin,bytes=len(data)+1)),
                ("sha256",dict(pin,sha256="0"*64)),
                ("git",dict(pin,git_blob="0"*40)),
                ("mode",dict(pin,mode=0o600)),
                ("absolute",dict(pin,path=str(good))),
                ("traversal",dict(pin,path="../good.txt"))]
            link=root/"link.txt";link.symlink_to(good)
            variations.append(("symlink",dict(pin,path="link.txt")))
            sub=root/"sub";sub.mkdir();(sub/"good.txt").write_bytes(data);(sub/"good.txt").chmod(0o644)
            alias=root/"alias";alias.symlink_to(sub,target_is_directory=True)
            variations.append(("parent-symlink",dict(pin,path="alias/good.txt")))
            for label,row in variations:
                refusal("pin-"+label,row,
                        lambda row=row:adapter._checked_pin(root,row),(AssertionError,OSError))
            for label,row in (("shape",dict(pin,extra=True)),("boolean-bytes",dict(pin,bytes=True))):
                refusal("strict-pin-"+label,row,
                        lambda row=row:provenance.checked(root,row),(AssertionError,))
            self.assertEqual(good.read_bytes(),data)

    def test_14_unrelated_components_do_no_io(self):
        class NoFilesystem:
            def __fspath__(self):
                raise AssertionError("unrelated branch touched filesystem")
        self.assertEqual(adapter.author_data_paths(NoFilesystem(),component="bitmap_cut"),set())
        self.assertEqual(adapter.author_data_paths("/missing/unrelated/root",component="values"),set())
        paths=adapter.author_data_paths(ROOT,component=adapter.COMPONENT)
        self.assertEqual(paths,{ROOT/p["path"] for p in adapter.AUTHOR_DATA_PINS})

    def test_15_original_abi_keeps_its_historical_scope(self):
        abi=provenance.strict_json((ROOT/"compatibility/native-linux-bitmap-weight-and-v1-abi.json").read_bytes())
        self.assertEqual(abi["export_count"],2)
        self.assertEqual(abi["import_count"],0)
        self.assertEqual(tuple(row["name"] for row in abi["exports"]),adapter.EXPORTS)
        for row,width in zip(abi["exports"],(32,64),strict=True):
            self.assertEqual(row["parameter_codes"],[6,1,1])
            self.assertEqual(row["scalar_register_words"],4)
            self.assertEqual(row["result_code"],1)
            self.assertEqual(row["effect_mask"],10)
            self.assertEqual(row["unsigned_long_bits"],width)
            self.assertEqual(row["output_argument_index"],None)
        self.assertEqual(abi["qualification"]["state"],"UNEXECUTED_H0_CANDIDATE")
        self.assertEqual(abi["qualification"]["compiler_invocations"],0)
        self.assertEqual(abi["qualification"]["native_calls"],0)
        self.assertFalse(abi["default_runtime_integrated"])
        self.assertEqual(abi["full_linux_acceptance"],"HOLD")

    def test_16_data_guard_refuses_execution_events(self):
        for event in ("subprocess.Popen","os.system","os.posix_spawn","os.fork","os.forkpty",
          "os.spawn","os.exec","ctypes.dlopen","ctypes.dlsym","ctypes.call_function",
          "socket.__new__","socket.connect","socket.getaddrinfo"):
            refusal("execution-audit-"+event,{"synthetic_audit_event":event},
                    lambda event=event:sys.audit(event),(AssertionError,))
            GUARD_PROBES.append({"event":event,"refused":True,"actual_execution_attempted":False})
        self.assertNotIn("linux_bitmap_weight_and_native_v1",sys.modules)
        self.assertNotIn("ctypes",sys.modules)

def main():
    global OUTPUT,SOURCE_REPORT,FUNCTIONS
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    assert a.output.is_absolute()
    OUTPUT=a.output.resolve()
    assert not OUTPUT.exists() and not OUTPUT.is_relative_to(ROOT)
    OUTPUT.mkdir(parents=True,exist_ok=False)
    start=time.monotonic_ns()
    SOURCE_REPORT=provenance.check(ROOT)
    before=snapshot()
    FUNCTIONS=pure_functions()
    stream=io.StringIO()
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(WeightAndDataTests)
    result=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    after=snapshot()
    assert before==after and provenance.check(ROOT)==SOURCE_REPORT
    artifacts={
       "test_log":write("unittest.log",stream.getvalue().encode()),
       "observations":write("complete-synthetic-observations.json",json_bytes(OBSERVATIONS)),
       "refusal_inputs":write("complete-refusal-inputs.json",json_bytes(REFUSALS)),
       "source_derivation":write("source-derivation-report.json",json_bytes(SOURCE_REPORT))}
    report=dict(schema=SCHEMA,status="PASS" if result.wasSuccessful() else "FAIL",
       source="tests/test_linux_bitmap_weight_and_native_cases_v1.py",
       actual_tests_run=result.testsRun,failures=len(result.failures),errors=len(result.errors),
       skipped=len(result.skipped),frozen_original_source_rows=220,manual_literal_rows=44,
       complete_synthetic_observations=len(OBSERVATIONS),synthetic_alignment_values=list(adapter.PLANNED_ALIGNMENTS),
       complete_synthetic_guarded_root_bytes=sum(r["complete_guarded_root_bytes"] for r in OBSERVATIONS),
       refusal_controls=len(REFUSALS),all_refusals_preserved=True,guard_probes=GUARD_PROBES,
       checked_pure_parent_functions=FUNCTION_IDENTITIES,source_identities=before,
       all_source_bytes_modes_unchanged=True,artifacts=artifacts,
       elapsed_monotonic_ns=time.monotonic_ns()-start,
       compiler_invocations=0,native_subject_calls=0,guest_executions=0,
       source_interpreter_executions=0,
       ordinary_native_qualification_by_this_report=False,
       original_abi_and_63_source_files_changed=False,full_linux_acceptance="HOLD")
    write("report.json",json_bytes(report))
    print(json.dumps({k:report[k] for k in ("schema","status","actual_tests_run",
        "complete_synthetic_observations","refusal_controls","compiler_invocations",
        "native_subject_calls","guest_executions")},sort_keys=True),flush=True)
    if not result.wasSuccessful():
        print(stream.getvalue(),file=sys.stderr)
        raise SystemExit(1)
if __name__=="__main__":
    main()
