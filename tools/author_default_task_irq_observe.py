#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author and compile a privileged native PIT observation producer."""
from __future__ import annotations
import argparse, ast, hashlib, json, os, re, shutil, subprocess, sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("IRQ observer requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
from virtio_blk_legacy_support import elf

SOURCE = ROOT / "src/default_task_irq_observe.hepta"
ABI = ROOT / "compatibility/default-task-irq-observe-abi.json"
ORIGINAL = ROOT / "tests/fixtures/x86_irq_user_callback.hepta"
ORIGINAL_SHA256 = "3c2a9a280d8d793036727056d0a05eba85a87893730f93aa61c3b143af4bedbd"
SCHEMA = "heptakernel.default-task-irq-observe-native.v1"
sha = lambda raw: hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def functions(raw):
    pairs = re.findall(rb"(?ms)^(fn ([A-Za-z0-9_]+)\(.*?^end\n)", raw)
    result = {name.decode(): body for body, name in pairs}
    assert len(result) == len(pairs)
    return result


def render():
    original = ORIGINAL.read_bytes()
    assert sha(original) == ORIGINAL_SHA256
    prior = functions(original)
    helpers, derivation = [], []
    for before, after in (("f1", "irq_observe_load64"), ("f2", "irq_observe_store64")):
        body = prior[before]
        changed = body.replace(("fn " + before + "(").encode(), ("fn " + after + "(").encode(), 1)
        assert changed.replace(("fn " + after + "(").encode(), ("fn " + before + "(").encode(), 1) == body
        helpers.append(changed)
        derivation.append(dict(original=before, derived=after, original_sha256=sha(body), derived_sha256=sha(changed), name_only=True))
    lines = ['hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf', 'exports(f0)',
             'fn f0(frame:u64,witness:u64,tss:u64,entry_rsp:u64,fs_selector:u64,gs_selector:u64) -> (u64) effects(privilege,read,write,trap) entry(start)',
             'block start(frame:u64,witness:u64,tss:u64,entry_rsp:u64,fs_selector:u64,gs_selector:u64)',
             '  observed_flags:u64 = x86.rflags.read()',
             '  forbidden:u64 = const() {"value":1536}',
             '  required:u64 = const() {"value":2}',
             '  zero:u64 = const() {"value":0}',
             '  forbidden_present:u64 = bit.and(observed_flags,forbidden)',
             '  required_present:u64 = bit.and(observed_flags,required)',
             '  clear:bool = compare.eq(forbidden_present,zero)',
             '  fixed_bit:bool = compare.eq(required_present,required)',
             '  valid:bool = bool.and(clear,fixed_bit)',
             '  branch valid observe(frame,witness,tss,entry_rsp,fs_selector,gs_selector,observed_flags) refused()',
             'block observe(o_frame:u64,o_witness:u64,o_tss:u64,o_entry_rsp:u64,o_fs_selector:u64,o_gs_selector:u64,o_flags:u64)',
             '  actual_cr3:u64 = x86.cr3.read()',
             '  actual_tr16:u16 = x86.tr.read()',
             '  actual_tr:u64 = int.cast(actual_tr16) {"mode":"wrap"}',
             '  fs_index:u32 = const() {"value":3221225728}',
             '  gs_index:u32 = const() {"value":3221225729}',
             '  kgs_index:u32 = const() {"value":3221225730}',
             '  actual_fs:u64 = x86.msr.read(fs_index)',
             '  actual_gs:u64 = x86.msr.read(gs_index)',
             '  actual_kgs:u64 = x86.msr.read(kgs_index)',
             '  rsp0_at:u64 = const() {"value":4}',
             '  ist1_at:u64 = const() {"value":36}',
             '  actual_rsp0:u64 = call(o_tss,rsp0_at) {"function":"irq_observe_load64"}',
             '  actual_ist1:u64 = call(o_tss,ist1_at) {"function":"irq_observe_load64"}',
             '  kind:u64 = const() {"value":2}',
             '  version:u64 = const() {"value":1}']
    values = {8:"kind",16:"actual_cr3",24:"actual_rsp0",32:"actual_ist1",40:"actual_tr",48:"actual_gs",
              56:"actual_kgs",64:"actual_fs",72:"o_frame",80:"o_entry_rsp",88:"o_flags",96:"o_fs_selector",104:"o_gs_selector",0:"version"}
    for at, value in values.items():
        lines += [f'  output_at{at}:u64 = const() {{"value":{at}}}',
                  f'  _ = call(o_witness,output_at{at},{value}) {{"function":"irq_observe_store64"}}']
    lines += ['  success:u64 = const() {"value":0}', '  ret(success)',
              'block refused()', '  failure:u64 = const() {"value":18446744073709551611}', '  ret(failure)', 'end']
    source = ("\n".join(lines) + "\n").encode() + b"".join(helpers)
    assert list(functions(source)) == ["f0", "irq_observe_load64", "irq_observe_store64"]
    spec = dict(schema="heptakernel.default-task-irq-observe-abi.v1", version=1,
                source=str(SOURCE.relative_to(ROOT)), source_sha256=sha(source),
                profile="hepta.hia.program.kernel-tlb.v1", export="f0", result="u64",
                parameters=[dict(name=name,type="u64",register=reg) for name,reg in zip(
                    ("frame","witness","tss","entry_rsp","fs_selector","gs_selector"),
                    ("rdi","rsi","rdx","rcx","r8","r9"),strict=True)],
                witness_bytes=112, frame_bytes=160, tss_minimum_readable_bytes=44,
                writes=[dict(offset=at,value=value) for at,value in values.items()],
                hardware_reads=dict(rflags="collector entry before witness writes", cr3=True,tr_u16_zero_extended=True,
                                    fs_msr="0xc0000100",active_gs_msr="0xc0000101",inactive_gs_msr="0xc0000102",
                                    tss_rsp0_offset=4,tss_ist1_offset=36),
                status=dict(success=0,flags_refusal="18446744073709551611"),
                refusal=dict(forbidden_rflags_mask=1536,required_rflags_mask=2,witness_unchanged=True,
                             cr3_tr_msr_and_tss_reads_after_flags_check=True),
                publication=dict(all_hardware_reads_before_first_witness_write=True,version_written_last=True,
                                 ordinary_multiword_stores_not_atomic=True),
                helper_derivation=dict(source=str(ORIGINAL.relative_to(ROOT)),source_sha256=sha(original),functions=derivation),
                caller_preconditions=[
                    "Actual native kernel context, exclusive single-CPU nonnested invocation; FS/GS MSRs and TR readable.",
                    "The fixed wrapper supplies actual direct callback-entry RSP before its prologue, and zero-extended actual FS/GS selectors.",
                    "Frame points to the admitted160-byte IRQ frame; witness points to an exclusive writable112-byte supervisor extent.",
                    "TSS points to the actual loaded fixed GDT descriptor backing, readable through at least byte43.",
                    "Witness, frame, TSS, active stacks and executable text do not overlap physically; both relevant roots retain their mappings.",
                    "Pointers and selectors are trusted fixed-wrapper inputs; this producer is not a general scalar authorization predicate.",
                    "The ordinary PIT authority separately checks all expected values and raw/default frame semantics before selection."],
                scope=dict(no_page_table_writes=True,no_interrupt_acknowledgement=True,no_task_selection=True,
                           no_userspace_scalar_entry=True,guest_execution_required_for_hardware_qualification=True,
                           full_linux_acceptance="HOLD"))
    return source, (json.dumps(spec,indent=2,sort_keys=True) + "\n").encode()


def source_paths():
    pending, seen = [Path(__file__).resolve()], set()
    while pending:
        path = pending.pop().resolve()
        if path in seen:
            continue
        assert path.is_relative_to(ROOT)
        seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = [r.name for r in node.names] if isinstance(node,ast.Import) else [node.module] if isinstance(node,ast.ImportFrom) and node.module else []
            for name in names:
                suffix = Path(*name.split('.')).with_suffix('.py')
                for base in (ROOT,ROOT/'tests',ROOT/'tools'):
                    if (base/suffix).is_file():
                        pending.append(base/suffix)
    seen.update((SOURCE,ABI,ORIGINAL,kernel.LOCK,stack.POLICY))
    return sorted(seen)


def inspect(native, decoder):
    native, decoder = Path(native).resolve(), Path(decoder).resolve()
    parsed = elf(native.read_bytes())
    assert not {n for n,row in parsed['symbols'].items() if n and row['section']==0}
    assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
    text = parsed['sections']['.text']
    symbols = {name:row['value'] for name,row in parsed['symbols'].items()}
    assert {name for name,row in parsed['symbols'].items() if row['info']==18 and row['section']==text['index']} == {'f0'}
    decoded = stack.decode(text['data'],text['address'],decoder)
    registers = {kind:[dict(address=i.address,bytes=i.raw.hex(),operation=i.operation,operands=i.operands) for i in decoded.values() if predicate(i)]
                 for kind,predicate in (
                     ('rflags',lambda i:i.operation=='pushf'),
                     ('cr3',lambda i:i.operation=='mov' and i.operands.endswith(',cr3')),
                     ('tr',lambda i:i.operation=='str'),
                     ('msr',lambda i:i.operation=='rdmsr'))}
    assert {k:len(v) for k,v in registers.items()} == dict(rflags=1,cr3=1,tr=1,msr=3)
    analyzer=stack.Analyzer(decoded,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
    bound=analyzer.function(symbols['f0'])
    assert bound['return_sites'] and not analyzer.handoff_sites
    required=3*(bound['bytes']+8)+4096
    assert required<=65536
    return dict(text_bytes=text['size'],text_sha256=sha(text['data']),native=identity(native),decoder=identity(decoder),
                architectural_read_sites=registers,export_stack_bound=bound,required_stack_bytes=required,
                fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
                decoded_entire_native_text=True,subject_loaded_or_executed=False)


def build(output, kernel_compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),compiler_runs=[],subject_calls=0,guest_boots=0)
    try:
        source,abi=render();assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
        directory=Path(kernel_compiler_dir).resolve();qualification=kernel.validate_compiler(directory)
        compiler=directory/'compiler-rebuilt-2';compiler_id=identity(compiler)
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        inputs={str(p.relative_to(ROOT)):identity(p) for p in source_paths()}
        for name in inputs:
            dst=output/'inputs'/name;dst.parent.mkdir(parents=True,exist_ok=True);dst.write_bytes((ROOT/name).read_bytes())
        (output/'source.hepta').write_bytes(source)
        report.update(source_inputs=inputs,compiler=compiler_id,qualification=qualification,decoder=identity(decoder))
        outputs=[]
        for generation in range(2):
            environment={'PATH':''}
            if 'TMPDIR' in os.environ:environment['TMPDIR']=os.environ['TMPDIR']
            run=subprocess.run([str(compiler)],input=source,capture_output=True,env=environment,timeout=120)
            stdout,stderr=(output/f'compile-{generation}.{suffix}' for suffix in ('stdout','stderr'))
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            report['compiler_runs'].append(dict(command=[str(compiler)],environment=environment,returncode=run.returncode,
                                                stdout=identity(stdout),stderr=identity(stderr)))
            assert run.returncode==0 and not run.stderr and run.stdout.startswith(b'\x7fELF')
            outputs.append(run.stdout)
        assert outputs[0]==outputs[1]
        native=output/'irq-observe.o';native.write_bytes(outputs[0])
        disassembly=subprocess.run([str(decoder),'-drw','-M','intel',str(native)],capture_output=True,timeout=30)
        (output/'objdump.stdout').write_bytes(disassembly.stdout);(output/'objdump.stderr').write_bytes(disassembly.stderr)
        assert disassembly.returncode==0 and not disassembly.stderr
        report.update(status='COMPILED',object=identity(native),inspection=inspect(native,decoder),
                      disassembly=dict(command=[str(decoder),'-drw','-M','intel',str(native)],returncode=0,
                                       stdout=identity(output/'objdump.stdout'),stderr=identity(output/'objdump.stderr')))
        verify(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        (output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report


def verify(report):
    assert report['schema']==SCHEMA and report['status']=='COMPILED'
    output=Path(report['output']);source,abi=render()
    assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi and (output/'source.hepta').read_bytes()==source
    assert set(report['source_inputs'])=={str(p.relative_to(ROOT)) for p in source_paths()}
    for name,row in report['source_inputs'].items():
        assert identity(ROOT/name)==row and (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert identity(report['compiler']['path'])==report['compiler']
    assert kernel.validate_compiler(Path(report['compiler']['path']).parent)==report['qualification']
    assert identity(report['decoder']['path'])==report['decoder']
    assert identity(report['object']['path'])==report['object']
    assert report['inspection']==inspect(report['object']['path'],report['decoder']['path'])
    raw=Path(report['object']['path']).read_bytes();assert len(report['compiler_runs'])==2
    for row in report['compiler_runs']:
        assert row['command']==[report['compiler']['path']] and row['environment']['PATH']=='' and row['returncode']==0
        assert set(row['environment'])<={'PATH','TMPDIR'}
        for key in ('stdout','stderr'):assert identity(row[key]['path'])==row[key]
        assert Path(row['stdout']['path']).read_bytes()==raw and not Path(row['stderr']['path']).read_bytes()
    disassembly=report['disassembly']
    assert disassembly['command']==[report['decoder']['path'],'-drw','-M','intel',report['object']['path']]
    assert disassembly['returncode']==0
    for key in ('stdout','stderr'):assert identity(disassembly[key]['path'])==disassembly[key]
    assert not Path(disassembly['stderr']['path']).read_bytes()
    assert report['subject_calls']==report['guest_boots']==0
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check',action='store_true');parser.add_argument('--output',type=Path)
    parser.add_argument('--kernel-compiler-dir',type=Path);parser.add_argument('--verify',type=Path)
    args=parser.parse_args()
    if args.verify:
        report=verify(json.loads(args.verify.read_bytes()))
    elif args.output:
        assert args.kernel_compiler_dir
        report=build(args.output,args.kernel_compiler_dir)
    else:
        for path,raw in zip((SOURCE,ABI),render(),strict=True):
            if args.check:assert path.read_bytes()==raw,path
            else:
                with path.open('xb') as stream:stream.write(raw)
        print(json.dumps(dict(status='CHECKED' if args.check else 'AUTHORED',source=identity(SOURCE),abi=identity(ABI)),sort_keys=True))
        return
    print(json.dumps(dict(status=report['status'],object=report['object'],stack=report['inspection']['required_stack_bytes'],subject_calls=0,guest_boots=0),sort_keys=True))


if __name__=='__main__':
    main()
