#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a bounded syscall-frame adapter around the original owned TLS SET."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_tls_owner as owner
import author_disk_init_tls_set as original
import author_disk_init_arch_prctl_plan as planner

ROOT = Path(__file__).resolve().parents[1]
ADMIT = ROOT / "src/disk_init_tls_frame_admit.hepta"
SOURCE = ROOT / "src/disk_init_tls_frame.hepta"
ABI = ROOT / "compatibility/disk-init-tls-frame-abi.json"
PREPARE, FINISH = "native_tls_frame_prepare", "native_tls_frame_finish"
EXPORT = "native_disk_init_tls_frame"
MASK = (1 << 64) - 1
LIMIT = planner.LIMIT
assert LIMIT == (1 << 47) - 4096
MAGIC = int.from_bytes(b"TLSFRM01", "little")
FRAME, BINDING, WORK = 160, 64, 1280
CAPTURED, FROZEN, HEADER = 1024, 1184, 1248
sha = lambda raw: hashlib.sha256(raw).hexdigest()


class Text(owner.Text):
    def read(self, root, at):
        return self.call("u64", "tf_read", root, self.c(at, "usize") if isinstance(at, int) else at)

    def write(self, root, at, value):
        return self.call("u32", "tf_write", root,
                         self.c(at, "usize") if isinstance(at, int) else at, value)

    def slice(self, root, at, size, writable=False):
        return self.op("mutbuf" if writable else "readbuf",
                       "borrow.mut_range" if writable else "borrow.read_range",
                       root, self.c(at, "usize"), self.c(size, "usize"))

    def same(self, left, right):
        return self.op("bool", "compare.eq", left, right)

    def cast32(self, value):
        return self.value("u32", "int.cast(" + value + ') {"mode":"wrap"}')


def equal_and_copy(t):
    t.fn("tf_equal", "left:readbuf,right:readbuf", result="bool")
    lengths = t.same(t.op("usize", "buffer.len", "left"), t.op("usize", "buffer.len", "right"))
    t.line("  branch " + lengths + " begin(left,right) no()")
    t.line("block begin(bl:readbuf,br:readbuf)")
    t.line("  jump loop(bl,br," + t.c(0, "usize") + ")")
    t.line("block loop(ll:readbuf,lr:readbuf,li:usize)")
    more = t.op("bool", "compare.lt", "li", t.op("usize", "buffer.len", "ll"))
    t.line("  branch " + more + " word(ll,lr,li) yes()")
    t.line("block word(wl:readbuf,wr:readbuf,wi:usize)")
    same = t.same(t.read("wl", "wi"), t.read("wr", "wi"))
    following = t.op("usize", "int.add.wrap", "wi", t.c(8, "usize"))
    t.line("  branch " + same + " loop(wl,wr," + following + ") no()")
    t.line("block yes()"); t.ret(t.c(True, "bool"))
    t.line("block no()"); t.ret(t.c(False, "bool"))
    t.line("end")

    t.fn("tf_copy_into", "source:readbuf,target:mutbuf,offset:usize",
         result="u32", effects="read,write,trap")
    t.line("  jump loop(source,target,offset," + t.c(0, "usize") + ")")
    t.line("block loop(ls:readbuf,lt:mutbuf,lo:usize,li:usize)")
    more = t.op("bool", "compare.lt", "li", t.op("usize", "buffer.len", "ls"))
    t.line("  branch " + more + " word(ls,lt,lo,li) done()")
    t.line("block word(ws:readbuf,wt:mutbuf,wo:usize,wi:usize)")
    at = t.op("usize", "int.add.wrap", "wo", "wi")
    t.write("wt", at, t.read("ws", "wi"))
    following = t.op("usize", "int.add.wrap", "wi", t.c(8, "usize"))
    t.line("  jump loop(ws,wt,wo," + following + ")")
    t.line("block done()"); t.ret(t.c(0, "u32")); t.line("end")


def normal_frame(t):
    t.fn("tf_frame_valid", "frame:readbuf", result="bool")
    rip, rsp, flags = (t.read("frame", at) for at in (120, 144, 136))
    allowed = 2428887  # Original default task frame mask; no extra privilege flags.
    checks = [t.eq(t.read("frame", 128), 67), t.eq(t.read("frame", 152), 59),
              t.same(t.read("frame", 96), rip), t.same(t.read("frame", 32), flags),
              t.eq(t.op("u64", "bit.and", flags, t.c(514)), 514),
              t.eq(t.op("u64", "bit.and", flags, t.c(MASK ^ allowed)), 0)]
    for value in (rip, rsp):
        checks += [t.op("bool", "compare.gt", value, t.c(0)),
                   t.op("bool", "compare.lt", value, t.c(LIMIT))]
    t.ret(t.all(*checks)); t.line("end")

    t.fn("tf_is_set", "frame:readbuf", result="bool")
    nr, option = t.cast32(t.read("frame", 112)), t.cast32(t.read("frame", 72))
    number = t.same(nr, t.c(158, "u32"))
    options = t.either(t.same(option, t.c(0x1001, "u32")),
                       t.same(option, t.c(0x1002, "u32")))
    t.ret(t.all(number, options)); t.line("end")


def tail_check(t):
    t.fn("tf_tail_check", "work:readbuf")
    magic = t.read("work", HEADER)
    t.line("  branch " + t.eq(magic, 0) + " initial(work) existing(work," + magic + ")")
    t.line("block initial(iw:readbuf)")
    tail = t.slice("iw", CAPTURED, WORK - CAPTURED)
    zero = t.call("bool", "tf_zero", tail); t.end(tail)
    t.line("  branch " + zero + " okay() invalid()")
    t.line("block existing(ew:readbuf,em:u64)")
    t.line("  branch " + t.eq("em", MAGIC) + " phase(ew) invalid()")
    t.line("block phase(pw:readbuf)")
    phase = t.read("pw", HEADER + 8)
    t.line("  branch " + t.eq(phase, 2) + " completed(pw) other(" + phase + ")")
    t.line("block other(op:u64)")
    t.line("  branch " + t.eq("op", 1) + " busy() invalid()")
    t.line("block completed(cw:readbuf)")
    previous, returned = t.read("cw", HEADER + 16), t.read("cw", HEADER + 24)
    valid = t.all(t.either(t.eq(previous, 0), t.eq(previous, 2)),
                  t.either(t.eq(returned, 0), t.eq(returned, MASK)))
    t.line("  branch " + valid + " okay() invalid()")
    t.result("okay", 0); t.result("busy", -16); t.result("invalid", -22); t.line("end")


def prepare(t):
    t.fn(PREPARE, "frame:readbuf,binding:readbuf,work:mutbuf", effects="read,write,trap")
    t.shape((("frame", FRAME), ("binding", BINDING), ("work", WORK)), "classify(frame,binding,work)")
    t.line("block classify(cf:readbuf,cb:readbuf,cw:mutbuf)")
    selected = t.call("bool", "tf_is_set", "cf")
    t.line("  branch " + selected + " frame_check(cf,cb,cw) delegate()")
    t.line("block frame_check(ff:readbuf,fb:readbuf,fw:mutbuf)")
    valid = t.call("bool", "tf_frame_valid", "ff")
    t.line("  branch " + valid + " binding_check(ff,fb,fw) invalid()")
    t.line("block binding_check(bf:readbuf,bb:readbuf,bw:mutbuf)")
    valid = t.all(t.call("bool", "tf_binding_valid", "bb"), t.eq(t.read("bb", 24), 0),
                  t.op("bool", "compare.gt", t.read("bb", 48), t.c(0)))
    t.line("  branch " + valid + " generation(bf,bb,bw) invalid()")
    t.line("block generation(gf:readbuf,gb:readbuf,gw:mutbuf)")
    room = t.op("bool", "compare.lt", t.read("gb", 40), t.c(MASK))
    t.line("  branch " + room + " identity(gf,gb,gw) exhausted()")
    t.line("block identity(ifr:readbuf,ib:readbuf,iw:mutbuf)")
    owned = t.slice("iw", 272, 320)
    status = t.call("u64", "tf_identity", "ib", owned); t.end(owned)
    t.line("  branch " + t.eq(status, 0) + " current(ifr,ib,iw) refused(" + status + ")")
    t.line("block current(uf:readbuf,ub:readbuf,uw:mutbuf)")
    current = t.slice("uw", 0, 64)
    equal = t.call("bool", "tf_equal", "ub", current); t.end(current)
    t.line("  branch " + equal + " phase(uf,ub,uw) stale()")
    t.line("block phase(pf:readbuf,pb:readbuf,pw:mutbuf)")
    view = t.op("readbuf", "borrow.read", "pw")
    phase, last = t.read(view, 280), t.read(view, 576); t.end(view)
    settled = t.either(t.eq(phase, 0), t.eq(phase, 2))
    t.line("  branch " + settled + " settled(pf,pb,pw," + phase + "," + last + ") other(" + phase + ")")
    t.line("block other(op:u64)")
    t.line("  branch " + t.eq("op", 3) + " failed() pending(op)")
    t.line("block pending(pp:u64)")
    t.line("  branch " + t.eq("pp", 1) + " busy() invalid()")
    t.line("block settled(sf:readbuf,sb:readbuf,sw:mutbuf,sp:u64,sl:u64)")
    t.line("  branch " + t.eq("sl", 0) + " tail(sf,sb,sw,sp) invalid()")
    t.line("block tail(tf:readbuf,tb:readbuf,tw:mutbuf,tp:u64)")
    view = t.op("readbuf", "borrow.read", "tw")
    status = t.call("u64", "tf_tail_check", view); t.end(view)
    t.line("  branch " + t.eq(status, 0) + " publish(tf,tb,tw,tp) refused(" + status + ")")
    t.line("block publish(vf:readbuf,vb:readbuf,vw:mutbuf,vp:u64)")
    t.write("vw", 64, t.read("vf", 72)); t.write("vw", 72, t.read("vf", 80))
    t.call("u32", "tf_copy_into", "vf", "vw", t.c(CAPTURED, "usize"))
    t.call("u32", "tf_copy_into", "vb", "vw", t.c(FROZEN, "usize"))
    t.write("vw", HEADER, t.c(MAGIC))
    t.write("vw", HEADER + 16, "vp")
    t.write("vw", HEADER + 24, t.c((-115) & MASK))
    t.write("vw", HEADER + 8, t.c(1))
    t.ret(t.c(0))
    t.line("block refused(rs:u64)"); t.ret("rs")
    for label, value in (("delegate", 1), ("invalid", -22), ("busy", -16),
                         ("stale", -116), ("exhausted", -75), ("failed", -5)):
        t.result(label, value)
    t.line("end")


def finish_check(t):
    t.fn("tf_finish_check", "frame:readbuf,binding:readbuf,work:readbuf")
    prepared = t.all(t.eq(t.read("work", HEADER), MAGIC), t.eq(t.read("work", HEADER + 8), 1))
    t.line("  branch " + prepared + " frozen(frame,binding,work) stale()")
    t.line("block frozen(ff:readbuf,fb:readbuf,fw:readbuf)")
    prior_frame, prior_binding = t.slice("fw", CAPTURED, FRAME), t.slice("fw", FROZEN, BINDING)
    same_frame = t.call("bool", "tf_equal", "ff", prior_frame)
    same_binding = t.call("bool", "tf_equal", "fb", prior_binding)
    t.end(prior_binding, prior_frame)
    t.line("  branch " + t.all(same_frame, same_binding) + " request(ff,fb,fw) stale()")
    t.line("block request(rf:readbuf,rb:readbuf,rw:readbuf)")
    valid = t.all(t.call("bool", "tf_frame_valid", "rf"),
                  t.call("bool", "tf_is_set", "rf"),
                  t.call("bool", "tf_binding_valid", "rb"),
                  t.eq(t.read("rb", 24), 0),
                  t.op("bool", "compare.gt", t.read("rb", 48), t.c(0)),
                  t.same(t.read("rw", 64), t.read("rf", 72)),
                  t.same(t.read("rw", 72), t.read("rf", 80)))
    t.line("  branch " + valid + " identity(rb,rw) invalid()")
    t.line("block identity(ib:readbuf,iw:readbuf)")
    current, owned = t.slice("iw", 0, 64), t.slice("iw", 272, 320)
    status = t.call("u64", "tf_identity", current, owned)
    t.end(owned, current)
    identity = t.all(*[t.same(t.read("ib", at), t.read("iw", at))
                      for at in (0, 8, 16, 24, 32, 48, 56)])
    t.line("  branch " + t.all(t.eq(status, 0), identity) + " result(ib,iw) stale()")
    t.line("block result(eb:readbuf,ew:readbuf)")
    returned, saved = t.read("ew", HEADER + 24), t.read("ew", 920)
    previous = t.read("ew", HEADER + 16)
    stable = t.all(t.same(returned, saved),
                   t.either(t.eq(previous, 0), t.eq(previous, 2)),
                   t.op("bool", "compare.lt", t.read("eb", 40), t.c(MASK)),
                   t.eq(t.read("ew", 576), 0))
    t.line("  branch " + stable + " classify(eb,ew," + returned + ") protocol()")
    t.line("block classify(cb:readbuf,cw:readbuf,cr:u64)")
    t.line("  branch " + t.eq("cr", 0) + " applied(cb,cw) refused(cb,cw,cr)")
    t.line("block applied(ab:readbuf,aw:readbuf)")
    generation = t.op("u64", "int.add.wrap", t.read("ab", 40), t.c(1))
    valid = t.all(t.eq(t.read("aw", 280), 2), t.same(t.read("aw", 40), generation),
                  t.same(t.read("aw", 320), generation))
    t.line("  branch " + valid + " okay() protocol()")
    t.line("block refused(db:readbuf,dw:readbuf,dr:u64)")
    valid = t.all(t.eq("dr", MASK),
                  t.op("bool", "compare.ge", t.read("dw", 72), t.c(LIMIT)),
                  t.same(t.read("dw", 280), t.read("dw", HEADER + 16)),
                  t.same(t.read("dw", 40), t.read("db", 40)),
                  t.same(t.read("dw", 320), t.read("db", 40)))
    t.line("  branch " + valid + " okay() protocol()")
    t.result("okay", 0); t.result("stale", -116)
    t.result("invalid", -22); t.result("protocol", -71); t.line("end")


def finish(t):
    t.fn(FINISH, "frame:mutbuf,binding:readbuf,work:mutbuf", effects="read,write,trap")
    t.shape((("frame", FRAME), ("binding", BINDING), ("work", WORK)), "check(frame,binding,work)")
    t.line("block check(cf:mutbuf,cb:readbuf,cw:mutbuf)")
    frame, work = t.op("readbuf", "borrow.read", "cf"), t.op("readbuf", "borrow.read", "cw")
    status = t.call("u64", "tf_finish_check", frame, "cb", work)
    returned = t.read(work, HEADER + 24)
    t.end(work, frame)
    t.line("  branch " + t.eq(status, 0) + " publish(cf,cw," + returned + ") refused(" + status + ")")
    t.line("block publish(pf:mutbuf,pw:mutbuf,pr:u64)")
    t.write("pf", 112, "pr")
    t.write("pw", HEADER + 8, t.c(2))
    t.ret(t.c(0))
    t.line("block refused(rs:u64)"); t.ret("rs")
    t.result("invalid", -22); t.line("end")


def wrapper():
    t = original.Text()
    t.fn(EXPORT, "frame:mutbuf,binding:readbuf,work:mutbuf",
         effects="privilege,atomic,read,write,trap")
    t.shape((("frame", FRAME), ("binding", BINDING), ("work", WORK)),
            "prepare(frame,binding,work)")
    t.line("block prepare(pf:mutbuf,pb:readbuf,pw:mutbuf)")
    frame = t.op("readbuf", "borrow.read", "pf")
    status = t.call("u64", PREPARE, frame, "pb", "pw"); t.end(frame)
    t.line("  branch " + t.eq(status, 0) + " apply(pf,pb,pw) refused(" + status + ")")
    t.line("block apply(af:mutbuf,ab:readbuf,aw:mutbuf)")
    owned = t.op("mutbuf", "borrow.mut_range", "aw", t.c(0, "usize"), t.c(1024, "usize"))
    returned = t.call("u64", original.EXPORTS[1], owned); t.end(owned)
    # Bind the actual current full-u64 return before the ordinary completion gate.
    t.write("aw", HEADER + 24, returned)
    completed = t.call("u64", FINISH, "af", "ab", "aw")
    t.ret(completed)
    t.line("block refused(rs:u64)"); t.ret("rs")
    t.result("invalid", -22); t.line("end")
    return t.bytes()


def functions(raw):
    pairs = re.findall(rb"^(fn ([A-Za-z0-9_]+)\(.*?^end\n)", raw, re.M | re.S)
    result = {name.decode(): body for body, name in pairs}
    assert len(result) == len(pairs)
    return result


def compose():
    old_source, old_abi = original.compose()
    old_owner, _ = owner.compose()
    assert original.SOURCE.read_bytes() == old_source
    assert owner.SOURCE.read_bytes() == old_owner
    t = Text()
    t.line("hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf")
    t.line("exports(" + PREPARE + "," + FINISH + ")")
    for generate in (prepare, finish, finish_check, normal_frame, tail_check, equal_and_copy):
        generate(t)
    admit = t.bytes()
    derivations = {}
    names = ("tls_read", "tls_write", "tls_binding_valid", "tls_identity", "tls_zero")
    before = functions(old_owner)
    mapping = {name: name.replace("tls_", "tf_", 1) for name in names}
    for name in names:
        body = before[name]
        changed = body
        for old, new in mapping.items():
            changed = re.sub(rb"\b" + old.encode() + rb"\b", new.encode(), changed)
        admit += changed
        derivations[mapping[name]] = dict(original_function=name, original_sha256=sha(body),
            derived_sha256=sha(changed), function_names_only=True)
    lines = old_source.splitlines(keepends=True)
    assert lines[1] == ("exports(" + ",".join(original.EXPORTS) + ")\n").encode()
    lines[1] = ("exports(" + ",".join((*original.EXPORTS, EXPORT)) + ")\n").encode()
    extra = (f"import {PREPARE}(readbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n"
             f"import {FINISH}(mutbuf,readbuf,mutbuf) -> (u64) effects(read,write,trap)\n").encode()
    index = next(i for i, line in enumerate(lines) if line.startswith(b"fn "))
    composite = b"".join(lines[:index]) + extra + b"".join(lines[index:]) + wrapper()
    old_functions, new_functions = functions(old_source), functions(composite)
    assert all(new_functions[name] == body for name, body in old_functions.items())
    assert len(new_functions) == len(old_functions) + 1
    spec = dict(schema="heptakernel.disk-init-tls-frame-abi.v1",
        source=dict(path=str(SOURCE.relative_to(ROOT)),sha256=sha(composite)),
        admission_source=dict(path=str(ADMIT.relative_to(ROOT)),sha256=sha(admit)),
        profiles=dict(admission="hepta.hia.program.disjoint.v1",coordinator="hepta.hia.program.tlscall.v1"),
        admission_exports={PREPARE:dict(parameters=[6,6,7],result=1,effects=14),
                           FINISH:dict(parameters=[7,6,7],result=1,effects=14)},
        coordinator_export=dict(name=EXPORT,parameters=[7,6,7],result=1,effects=62),
        root_bytes=dict(frame=FRAME,binding=BINDING,work=WORK),
        work=dict(original_owned_tls=[0,1024],captured_frame=[CAPTURED,FRAME],
                  frozen_binding=[FROZEN,BINDING],magic_offset=HEADER,magic=MAGIC,
                  phase_offset=HEADER+8,previous_owner_phase_offset=HEADER+16,
                  current_full_provider_return_offset=HEADER+24,
                  phases=dict(empty=0,prepared=1,completed=2)),
        syscall=dict(number=158,number_low32=True,option_low32=True,
                     options=dict(SET_GS=0x1001,SET_FS=0x1002),task_size_max=LIMIT,
                     delegate_result=1,handled_status=0,linux_results=[0,-1],
                     published_frame_range=[112,8],get_copyout_supported=False),
        binding=dict(bytes=64,original_owner_binding_unchanged=True,required_cpu=0,
                     initial_task_incarnation_and_ownership_epoch_nonzero=True,
                     actual_task_authentication=False,maximum_generation_refused=True),
        retained_original_coordinator=dict(source=str(original.SOURCE.relative_to(ROOT)),
            sha256=sha(old_source),abi_sha256=sha(original.ABI.read_bytes()),
            functions={name:sha(body) for name,body in old_functions.items()},
            complete_function_bodies_unchanged=True),
        retained_owner_helpers=derivations,
        graph=dict(objects=6,abi_records=23,external_calls=10,native_gate_capacity=24),
        scope=dict(normal_single_bsp=True,exclusive_root_required=True,
                   physical_task_authentication=False,migration_or_async_exclusion_proved=False,
                   production_runtime_connected=False,default_syscall_158_integrated=False,
                   get_copyout=False,automatic_pending_failed_recovery=False,
                   runtime_qualified=False,full_hia_rewrite_complete=False,full_linux_acceptance="HOLD"))
    return admit, composite, spec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    admitted, composite, spec = compose()
    outputs = {ADMIT: admitted, SOURCE: composite,
               ABI: (json.dumps(spec,sort_keys=True,indent=2)+"\n").encode()}
    for path, raw in outputs.items():
        if args.check:
            assert path.read_bytes() == raw, path
        else:
            path.parent.mkdir(parents=True,exist_ok=True)
            assert not path.exists(), "refuse to overwrite authored source; use --check"
            path.write_bytes(raw)
    print(json.dumps(dict(status="CHECKED" if args.check else "AUTHORED",
        sources={str(p.relative_to(ROOT)):dict(bytes=len(b),sha256=sha(b)) for p,b in outputs.items()},
        native_compiler_invocations=0,subject_calls=0,guest_executions=0),sort_keys=True))


if __name__ == "__main__":
    main()
