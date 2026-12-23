#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret actual routed-owner selector/dispatch IR with explicit model seams.

The imported read entry is also interpreted from its published HIA. Its 33
private helpers and the 126 retained owner functions use independent Python
models where called. No machine code, native library, guest or compiler runs.
"""
from __future__ import annotations
import ctypes,functools,hashlib,json,re,struct,sys,unittest
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_ext2_regular_fd_read_dispatch_v1 as author
import ext2_regular_fd_read_dispatch_v1_reference as model
import ext2_regular_fd_read_dispatch_v1_cases as cases
import test_author_ext2_regular_read_owner_v1 as provider_ir
MASK=model.MASK
RESULTS={}

@functools.lru_cache(maxsize=48)
def parse_function(source):
    header=re.match(r"fn (\w+)\(",source);assert header
    found=list(re.finditer(r"^block (\w+)\(([^)]*)\)\n",source,re.M))
    blocks={}
    for i,match in enumerate(found):
        end=found[i+1].start() if i+1<len(found) else source.rfind("end\n")
        fields=[x.split(":") for x in match[2].split(",")] if match[2] else []
        assert all(t in ("u64","bool","readbuf","mutbuf") for _,t in fields)
        lines=source[match.end():end].splitlines();operations=[]
        for line in lines[:-1]:
            item=re.fullmatch(r"  (\w+):(u64|bool) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
            assert item,line
            name,kind,op,args,attributes=item.groups()
            assert op in ("const","call","bit.and","int.add.wrap","int.mul.wrap",
                          "compare.eq","compare.lt","bool.and","bool.or"),op
            operations.append((name,kind,op,args.split(",") if args else [],json.loads(attributes) if attributes else None))
        blocks[match[1]]=(fields,operations,lines[-1].strip())
    assert len(blocks)==len(found) and "start" in blocks
    return blocks

def interpret_function(source,arguments,helper):
    blocks=parse_function(source);label="start";visited=[]
    for _ in range(100):
        assert label not in visited,"Actual routing functions must be acyclic"
        visited.append(label)
        fields,operations,terminator=blocks[label]
        assert len(fields)==len(arguments)
        env=dict(zip((name for name,_ in fields),arguments))
        for name,kind,op,args,attributes in operations:
            values=[env[a] for a in args]
            if op=="const":value=attributes["value"]
            elif op=="call":value=helper(attributes["function"],values)
            elif op=="bit.and":value=values[0]&values[1]
            elif op=="int.add.wrap":value=(values[0]+values[1])&MASK
            elif op=="int.mul.wrap":value=(values[0]*values[1])&MASK
            elif op=="compare.eq":value=values[0]==values[1]
            elif op=="compare.lt":value=values[0]<values[1]
            elif op=="bool.and":value=values[0] and values[1]
            elif op=="bool.or":value=values[0] or values[1]
            else:raise AssertionError(op)
            assert type(value) is (bool if kind=="bool" else int),(name,kind,type(value))
            if kind=="u64":assert 0<=value<=MASK
            env[name]=value
        match=re.fullmatch(r"ret\((\w+)\)",terminator)
        if match:return env[match[1]],visited
        match=re.fullmatch(r"jump (\w+)\(([^)]*)\)",terminator)
        if match:label,args=match.groups()
        else:
            match=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",terminator)
            assert match,terminator
            condition,yes,ya,no,na=match.groups();assert type(env[condition]) is bool
            label,args=(yes,ya) if env[condition] else (no,na)
        arguments=[env[x] for x in args.split(",")] if args else []
    raise AssertionError("Actual function did not terminate")

def no_helpers(name,args):raise AssertionError("Pure selector called helper "+name)

class HelperModels:
    def __init__(self,image,context,output,selector,read_entry,linear_return,linear_payload):
        self.image=image;self.context=context;self.output=output
        self.selector=selector;self.read_entry=read_entry
        self.linear_return=linear_return;self.linear_payload=linear_payload
        self.events=[];self.provider_traces=[];self.selector_traces=[]
    def call(self,name,args):
        self.events.append(name)
        if name=="dfo_shape":return len(args[0])==model.CONTEXT and len(args[1])==model.OUTPUT
        if name=="dfo_bound":return model.bound(bytes(args[0]))
        if name=="dfo_op_state_at":return struct.unpack_from("<Q",args[0],args[1])[0]
        if name==author.SELECTOR:
            code,blocks=interpret_function(self.selector,args,no_helpers)
            self.selector_traces.append(blocks);return code
        if name=="dfo_lookup":
            context,fd=args;fd&=0xffffffff
            if fd>=8:return MASK
            ref=model.owner.get(context,model.owner.STATE+32*fd+8)
            return ref-1 if ref else MASK
        if name==author.READ_IMPORT:
            assert args==[self.image,self.context,self.output]
            result,trace=provider_ir.interpret(self.read_entry,args[0],bytes(args[1]),bytes(args[2]))
            self.provider_traces.append(trace)
            self.context[:]=result[1];self.output[:]=result[2];return result[0]
        nr=model.owner.get(self.context)
        retained_names={
            "dfo_run_lifecycle":(3,32),"dfo_run_replace":(33,292),
            "dfo_getdents":(217,),"dfstat1_fstat":(5,),"drf1_fstat":(5,),
            "rseek1_regular_seek":(8,),"dfo_directory_seek":(8,),"dfo_run_seek":(8,72)}
        assert name in retained_names and nr in retained_names[name],(name,nr)
        if name not in ("dfo_run_lifecycle","dfo_run_replace","dfo_run_seek"):
            state=model.owner.decode(self.context[model.owner.STATE:model.owner.STATE+model.owner.STATE_BYTES])
            index=state["fd"][model.owner.get(self.context,24)&0xffffffff][1]-1
            assert args[-1]==index
            kind=model.owner.get(self.context,model.owner.ROWS+64*index)
            assert kind==({"dfo_getdents":2,"dfstat1_fstat":2,"drf1_fstat":3,
                           "rseek1_regular_seek":3,"dfo_directory_seek":2}[name])
        result=model.previous.oracle(model.DISPATCH,self.image,bytes(self.context),bytes(self.output),
            linear_return=self.linear_return,linear_payload=self.linear_payload)
        self.context[:]=result[1];self.output[:]=result[2]
        return result[0]

def interpret(dispatch,selector,read_entry,image,before_context,before_output,*,linear_return=None,linear_payload=None):
    context=bytearray(before_context);output=bytearray(before_output)
    helpers=HelperModels(image,context,output,selector,read_entry,linear_return,linear_payload)
    code,blocks=interpret_function(dispatch,[image,context,output],helpers.call)
    return (code,bytes(context),bytes(output)),dict(blocks=blocks,helpers=helpers.events,
        selector_traces=helpers.selector_traces,provider_traces=helpers.provider_traces)

def assert_route_events(context,output,trace):
    events=trace["helpers"]
    if len(context)!=model.CONTEXT or len(output)!=model.OUTPUT:
        assert events==["dfo_shape"];return
    if not model.bound(context):
        assert events==["dfo_shape","dfo_bound"];return
    nr=model.owner.get(context)
    assert events.count(author.READ_IMPORT)==int(nr in model.READ_NUMBERS)
    if nr in model.LIFECYCLE_NUMBERS:
        assert author.SELECTOR not in events and "dfo_lookup" not in events
    elif nr in model.READ_NUMBERS:
        assert events==["dfo_shape","dfo_bound","dfo_op_state_at",author.SELECTOR,author.READ_IMPORT]
    elif nr not in model.OTHER_KNOWN_NUMBERS:
        assert "dfo_lookup" not in events

class ReadDispatchSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs=author.read_inputs()
        cls.raw=(ROOT/author.SOURCE_REL).read_bytes()
        cls.functions=author.functions(cls.raw.decode())
        cls.dispatch=cls.functions[author.DISPATCH];cls.selector=cls.functions[author.SELECTOR]
        cls.read_entry=author.functions(cls.inputs[author.provider.SOURCE_REL].decode())[author.READ_IMPORT]
    def test_complete_module_inverse_126_functions_capacity_and_abi(self):
        self.assertEqual(self.raw,author.derive_source(self.inputs))
        self.assertEqual(author.restore_parent(self.raw,self.inputs),self.inputs[author.PARENT_SOURCE])
        old=author.functions(self.inputs[author.PARENT_SOURCE].decode())
        untouched=set(old)-{author.OLD_SELECTOR,author.DISPATCH}
        self.assertEqual(len(untouched),126)
        for name in untouched:self.assertEqual(self.functions[name],old[name],name)
        self.assertEqual(len(self.functions),128)
        abi=json.loads((ROOT/author.ABI_REL).read_bytes())
        self.assertEqual(abi,author.abi_document(self.inputs))
        self.assertEqual(abi["exports"],list(author.EXPORTS))
        self.assertEqual([x["name"] for x in abi["imports"]],
            ["native_ext2_dir_linear","native_ext2_dir_emit_batch",author.READ_IMPORT])
        self.assertEqual(abi["composition_delta"]["proposed_seven_object"],
            dict(objects=7,records=18,relocations=7,exports=11,metadata_bytes=5984))
        limits=author.parent.module_capacity(self.raw.decode())
        self.assertEqual(limits["counts"]["functions"],128)
        self.assertEqual(limits["limits"],dict(functions=128,blocks=1536,instructions=8192))
        self.assertEqual(author.check()["status"],"SOURCE_PASS")
        RESULTS["module_capacity"]=limits
        RESULTS["complete_unchanged_parent_functions"]=126
    def test_actual_pure_selector_full_width_and_lifecycle_values(self):
        numbers=set(range(301))|{MASK,(1<<63)-1}
        for high in (1<<32,1<<63):
            numbers|={high|nr for nr in range(301)}
        for nr in sorted(numbers):
            actual,_=interpret_function(self.selector,[nr],no_helpers)
            self.assertEqual(actual,model.route(nr),str(nr))
        RESULTS["actual_selector_ir_vectors"]=len(numbers)
    def test_actual_dispatch_and_imported_read_entry_all_goldens(self):
        counts=Counter();calls=Counter();blocks=Counter();provider_calls=0
        digest=hashlib.sha256();flows={}
        for row in cases.rows():
            if row["kind"]=="call" and row["scenario"] in flows:
                self.assertEqual(row["before"],flows[row["scenario"]],row["name"])
            if row["exported"]==model.DISPATCH:
                inputs=row["input"]
                result,trace=interpret(self.dispatch,self.selector,self.read_entry,
                    inputs[0],inputs[1],inputs[3],
                    linear_return=row.get("linear_return"),linear_payload=row.get("linear_payload"))
                assert_route_events(inputs[1],inputs[3],trace)
                actual=(result[0],(inputs[0],result[1],inputs[2],result[2]))
                calls.update(trace["helpers"]);blocks.update(trace["blocks"])
                provider_calls+=len(trace["provider_traces"])
                counts["actual_dispatch_ir"]+=1
            else:
                actual=model.expected_row(row)
                counts["unchanged_python_entry_model"]+=1
            cases.assert_row(row,actual)
            if row["kind"]=="call":flows[row["scenario"]]=actual[1]
            digest.update((row["scenario"]+"/"+row["name"]).encode()+struct.pack("<Q",actual[0]))
            for raw in actual[1]:digest.update(hashlib.sha256(raw).digest())
        self.assertEqual(sum(counts.values()),1669);self.assertEqual(len(flows),17)
        self.assertGreater(provider_calls,500)
        RESULTS["actual_routing_ir"]={"rows":1669,"counts":dict(counts),
            "read_entry_ir_calls":provider_calls,"blocks":dict(blocks),"helper_seams":dict(calls),
            "transcript_sha256":digest.hexdigest(),"ordinary_native_calls":0}
    def test_compact_directory_errors_preserve_reachable_contract(self):
        fix=cases.read_cases.fixture(1024)
        directory,_=model.owner.directory_context(fix["image"],fix["records"][0]["directory"],inode=2)
        memory=model.owner.initialized(model.owner.canonical((dict(fd=0),)))
        bases={1:memory,2:directory,3:fix["context"]}
        numbers=(1,18,19,20,77)
        directory_errors={1:9,18:9,19:21,20:9,77:22}
        checked=0
        for kind,base in bases.items():
            for fd in (0,7,MASK):
                for high in (0,1<<32,1<<63):
                    for nr in numbers:
                        context=model.request(base,nr=high|nr,fd=fd,count=31,offset=7,argument=9)
                        error=38 if high else (9 if fd else (directory_errors[nr] if kind==2 else 95))
                        wanted=(-error&MASK,context,cases.read_cases.POISON)
                        self.assertEqual(model.previous.oracle(model.DISPATCH,fix["image"],context,cases.read_cases.POISON),wanted)
                        actual,trace=interpret(self.dispatch,self.selector,self.read_entry,
                            fix["image"],context,cases.read_cases.POISON)
                        self.assertEqual(actual,wanted,(kind,fd,high,nr))
                        assert_route_events(context,cases.read_cases.POISON,trace)
                        self.assertFalse(trace["provider_traces"]);checked+=1
        self.assertEqual(checked,135)
        mutations=(
            ("directory-readv-is-badfd",self.dispatch.replace('v183:u64 = const() {"value":19}','v183:u64 = const() {"value":20}',1),19),
            ("directory-truncate-is-badfd",self.dispatch.replace('v194:u64 = const() {"value":77}','v194:u64 = const() {"value":76}',1),77),
            ("directory-write-is-unsupported",self.dispatch.replace('branch v195 invalid() badfd()','branch v195 invalid() unsupported()',1),1))
        rejected=[]
        for name,wrong,nr in mutations:
            self.assertNotEqual(wrong,self.dispatch)
            context=model.request(directory,nr=nr,fd=0,count=31,offset=7,argument=9)
            wanted=(-directory_errors[nr]&MASK,context,cases.read_cases.POISON)
            actual,_=interpret(wrong,self.selector,self.read_entry,fix["image"],context,cases.read_cases.POISON)
            self.assertNotEqual(actual,wanted,name);rejected.append(name)
        RESULTS["directory_error_compaction"]={"actual_ir_vectors":checked,
            "independent_errno_table":directory_errors,"wrong_ir_controls":rejected,
            "complete_roots_preserved":True,"new_machine_execution":False}
    def test_actual_guard_and_negative_pread_priority(self):
        fix=cases.read_cases.fixture(1024)
        directory,_=model.owner.directory_context(fix["image"],fix["records"][0]["directory"],inode=2)
        memory=model.owner.initialized(model.owner.canonical((dict(fd=0),)))
        checked=0
        for base in (fix["context"],directory,memory):
            for fd in (0,7,MASK):
                context=model.request(base,nr=17,fd=fd,count=MASK,offset=MASK)
                for raw,error in ((context,22),
                    (model.owner.changed_word(context,model.owner.HEADER,0),5),
                    (context[:-1],22)):
                    result,trace=interpret(self.dispatch,self.selector,self.read_entry,b"",raw,cases.read_cases.POISON)
                    self.assertEqual(result,(-error&MASK,raw,cases.read_cases.POISON))
                    assert_route_events(raw,cases.read_cases.POISON,trace);checked+=1
        RESULTS["actual_priority_ir_vectors"]=checked
    def test_all_ancestor_and_candidate_mutations_rejected(self):
        for name in self.inputs:
            wrong=dict(self.inputs);wrong[name]+=b"\n"
            with self.assertRaises(ValueError,msg=name):author.derive_source(wrong)
        old=author.functions(self.inputs[author.PARENT_SOURCE].decode())
        untouched=next(name for name in sorted(old) if name not in (author.DISPATCH,author.OLD_SELECTOR))
        modified_helper=self.raw.decode().replace(self.functions[untouched],self.functions[untouched].replace("\nblock ","\n\nblock ",1),1).encode()
        mutations=(modified_helper,self.raw.replace(author.IMPORT_LINE.encode(),b"",1),
            self.raw.replace(author.NEW_BLOCK.encode(),author.OLD_BLOCK.encode(),1),
            self.raw.replace(self.selector.encode(),self.selector.replace('{"value":1}','{"value":2}',1).encode(),1),
            self.raw.replace(author.ERROR_NEW_BLOCK.encode(),author.ERROR_OLD_BLOCK.encode(),1))
        for candidate in mutations:
            self.assertNotEqual(candidate,self.raw)
            with self.assertRaises(ValueError):author.restore_parent(candidate,self.inputs)
        RESULTS["source_inverse_refusal_controls"]={"ancestor_mutations":len(self.inputs),"candidate_mutations":len(mutations)}
    def test_wrong_source_routes_and_offset_are_detected(self):
        fix=cases.read_cases.fixture(1024)
        success=cases.read_cases.read_case(fix,"read-control",position=0,count=41)
        pread=cases.read_cases.read_case(fix,"pread-control",position=9,count=41,nr=17)
        high=dict(pread,context=model.request(fix["context"],nr=(1<<32)|17,fd=MASK,count=MASK,offset=MASK))
        high["expected_result"]=-38&MASK;high["expected_context"]=high["context"];high["expected_output"]=high["output"]
        start=self.read_entry.index("\nblock offset_sign(");end=self.read_entry.index("\nblock lookup(")
        body=self.read_entry[start:end];self.assertEqual(body.count('{"value":48}'),1)
        wrong_offset=self.read_entry[:start]+body.replace('{"value":48}','{"value":32}')+self.read_entry[end:]
        truncated=self.selector.replace("block start(start_number:u64)\n",
            'block start(start_number:u64)\n  control_mask:u64 = const() {"value":4294967295}\n  control_low:u64 = bit.and(start_number,control_mask)\n',1)
        truncated=truncated.replace("compare.eq(start_number,","compare.eq(control_low,")
        missing17=self.selector.replace('{"value":17}','{"value":16}',1)
        old_lookup=self.dispatch.replace(
            "typed_read(fd_number_image,fd_number_context,fd_number_output)",
            "lookup(fd_number_image,fd_number_context,fd_number_output,fd_number_number)",1)
        omitted=self.dispatch.replace(
            'typed_read_result:u64 = call(typed_read_image,typed_read_context,typed_read_output) {"function":"'+author.READ_IMPORT+'"}',
            'typed_read_result:u64 = const() {"value":0}',1)
        controls=(
            ("provider-offset32-not48",self.dispatch,self.selector,wrong_offset,pread),
            ("selector-truncates-number",self.dispatch,truncated,self.read_entry,high),
            ("selector-omits-pread17",self.dispatch,missing17,self.read_entry,pread),
            ("read-enters-old-fd-lookup",old_lookup,self.selector,self.read_entry,success),
            ("read-provider-call-omitted",omitted,self.selector,self.read_entry,success))
        rejected=[]
        for name,dispatch,selector,read_entry,row in controls:
            actual,trace=interpret(dispatch,selector,read_entry,row["image"],row["context"],row["output"])
            wanted=(row["expected_result"],row["expected_context"],row["expected_output"])
            if name=="selector-truncates-number":
                # The inner provider still rejects the high number. Detect the
                # incorrect extra import call, rather than inventing data loss.
                self.assertEqual(actual,wanted)
                with self.assertRaises(AssertionError):assert_route_events(row["context"],row["output"],trace)
            else:self.assertNotEqual(actual,wanted,name)
            rejected.append(name)
        self.assertEqual(len(rejected),5)
        RESULTS["synthetic_actual_ir_mutants"]=rejected
    def test_lifecycle_still_bypasses_selector_and_read_import(self):
        fix=cases.read_cases.fixture(1024);tested=0
        for nr,fd,target,count in ((3,0,0,0),(32,0,0,0),(33,0,0,0),
                                  (292,9,9,0),(292,MASK,MASK,1)):
            context=model.request(fix["context"],nr=nr,fd=fd,count=count,offset=MASK,argument=target)
            wanted=model.previous.oracle(model.DISPATCH,fix["image"],context,cases.read_cases.POISON)
            actual,trace=interpret(self.dispatch,self.selector,self.read_entry,
                                  fix["image"],context,cases.read_cases.POISON)
            self.assertEqual(actual,wanted);assert_route_events(context,cases.read_cases.POISON,trace)
            self.assertNotIn(author.SELECTOR,trace["helpers"]);tested+=1
        RESULTS["lifecycle_priority_ir_vectors"]=tested

def main():
    assert sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    result=unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ReadDispatchSourceTests))
    print(json.dumps({"schema":"heptakernel.typed-read-dispatch-source-ir-checks.v1",
        "status":"PASS" if result.wasSuccessful() else "FAIL","tests":result.testsRun,
        "failures":len(result.failures),"errors":len(result.errors),"results":RESULTS,
        "new_hia_compilers":0,"new_gate_calls":0,"new_native_calls":0,"new_guests":0,
        "scope":"actual selector/dispatcher/read-entry IR; explicitly modeled retained helpers"},sort_keys=True))
    if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
