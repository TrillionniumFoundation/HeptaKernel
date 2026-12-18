#!/usr/bin/env python3
"""Read original failed-link files; never invokes an ELF, linker, or process helper."""
import ast
from collections import Counter
import hashlib
import json
from pathlib import Path
import stat
import struct

OLD = Path("/tmp/heptakernel-8180-pmm-weight-offline-link-01")
HERE = Path(__file__).resolve().parents[1]
BASE = OLD / "source/observe.py"
CANDIDATE = HERE / "source/observe_symbol_repaired.py.in"
EXPECTED_BASE = "554695cdc901bddb4bcedfcc82bfa145cfabfe38"
EXPECTED_CANDIDATE = "9a17c76715800cdf53cba58d8274ec534b141ac9"
PURE = {"need", "identity", "parse_elf", "dynamic_dependencies", "elf", "metadata",
        "object_record", "signature", "align", "strict_elf", "relocation_rows",
        "admit_objects", "planned_layout", "patched_sections", "program_headers", "verify_image"}

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def snapshot(root):
    rows = {}
    for p in sorted(root.rglob("*")):
        st = p.lstat()
        assert not p.is_symlink()
        if stat.S_ISDIR(st.st_mode):
            continue
        assert stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        rows[str(p.relative_to(root))] = {"mode":stat.S_IMODE(st.st_mode),**identity(p.read_bytes())}
    return rows

def load_pure(path, expected):
    raw = path.read_bytes()
    assert identity(raw)["git_blob"] == expected
    tree = ast.parse(raw)
    selected = [n for n in tree.body if isinstance(n,(ast.Import,ast.ImportFrom))
                or isinstance(n,ast.Assign) and any(isinstance(t,ast.Name)
                   and t.id in ("PROFILE","LIBRARY_IDS") for t in n.targets)
                or isinstance(n,ast.FunctionDef) and n.name in PURE]
    assert {n.name for n in selected if isinstance(n,ast.FunctionDef)} == PURE
    ns = {"__name__":"saved_data_only"}
    exec(compile(ast.Module(body=selected,type_ignores=[]),str(path),"exec"),ns)
    return raw, tree, ns

def symbol_rows(raw):
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", raw)
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, header[6]+64*i) for i in range(header[12])]
    namesec = rows[header[13]]
    names = raw[namesec[4]:namesec[4]+namesec[5]]
    def string(data, start):
        end = data.index(0,start)
        return data[start:end].decode("ascii")
    by_name = {string(names,r[0]):(i,r) for i,r in enumerate(rows)}
    index, table = by_name[".symtab"]
    strings = rows[table[6]]
    text = raw[strings[4]:strings[4]+strings[5]]
    out = []
    for offset in range(table[4],table[4]+table[5],24):
        name,info,other,section,value,size = struct.unpack_from("<IBBHQQ",raw,offset)
        out.append({"offset":offset,"name_offset":name,"name":string(text,name),
                    "info":info,"other":other,"section":section,"value":value,"size":size})
    return header, by_name, out

def main():
    before = snapshot(OLD)
    assert len(before) == 66
    base_raw, base_tree, old = load_pure(BASE,EXPECTED_BASE)
    candidate_raw, candidate_tree, new = load_pure(CANDIDATE,EXPECTED_CANDIDATE)
    defs_old = {n.name:ast.get_source_segment(base_raw.decode(),n) for n in base_tree.body if isinstance(n,ast.FunctionDef)}
    defs_new = {n.name:ast.get_source_segment(candidate_raw.decode(),n) for n in candidate_tree.body if isinstance(n,ast.FunctionDef)}
    assert set(defs_old) == set(defs_new)
    unchanged = sorted(n for n in defs_old if defs_old[n] == defs_new[n])
    assert set(defs_old)-set(unchanged) == {"verify_image"}
    cfg = json.loads((OLD/"source/config.json").read_bytes())
    raws = {p:(OLD/"work"/p).read_bytes() for p in cfg["objects"]}
    parsed,typed = new["admit_objects"](raws,cfg)
    command = cfg["commands"][0]
    raw = (OLD/"work"/command["target"]).read_bytes()
    assert identity(raw)["git_blob"] == "90a28f52d58f9b6ca2801d1e43943230702b5c24"
    h,secs,actual = symbol_rows(raw)
    mapping,_,globals_ = new["planned_layout"](parsed,command)
    expected = Counter()
    attributions = []
    for path in command["objects"]:
        _,_,symbols = symbol_rows(raws[path])
        for sym in symbols:
            if not sym["name"] or sym["section"] == 0:
                continue
            if sym["section"] == 65521:
                section,value = 65521,sym["value"]
            else:
                location = mapping[(path,sym["section"])]
                section,value = secs[location["output"]][0],location["address"]+sym["value"]
            key = (sym["name"],sym["info"],sym["other"],section,value,sym["size"])
            expected[key] += 1
            attributions.append({"object":path,"original_symbol":{k:sym[k] for k in ("name","info","other","section","value","size")},
                                 "final_tuple":list(key)})
    script = {"__kernel_start","__bss_start","__bss_end","__kernel_end"}
    observed = Counter((s["name"],s["info"],s["other"],s["section"],s["value"],s["size"])
                       for s in actual if s["name"] and s["name"] not in script)
    missing,extra = expected-observed,observed-expected
    exact = ("boot-pmm-bitmap-hw.o",4,0,65521,0,0)
    assert not missing and extra == Counter({exact:1})
    assert not any(s["original_symbol"]["info"] & 15 == 4 for s in attributions)
    old_failure = None
    try:
        old["verify_image"](raw,parsed,command,cfg)
    except ValueError as error:
        old_failure = str(error)
    assert old_failure == "all complete named symbols preserve input identities and addresses"
    binding = new["verify_image"](raw,parsed,command,cfg)
    assert binding["relocations"] == 499 and binding["whole_metadata"] == cfg["whole_metadata"]
    chosen = [s for s in actual if (s["name"],s["info"],s["other"],s["section"],s["value"],s["size"]) == exact]
    assert len(chosen) == 1
    file_sym = chosen[0]
    mutants = []
    def field(label,format_,at,value):
        data = bytearray(raw)
        struct.pack_into(format_,data,at,value)
        mutants.append((label,bytes(data)))
    field("generated_FILE_missing_name","<I",file_sym["offset"],0)
    field("generated_FILE_global_binding","<B",file_sym["offset"]+4,20)
    field("generated_FILE_wrong_type","<B",file_sym["offset"]+4,0)
    field("generated_FILE_other_nonzero","<B",file_sym["offset"]+5,1)
    field("generated_FILE_wrong_section","<H",file_sym["offset"]+6,secs[".text"][0])
    field("generated_FILE_nonzero_value","<Q",file_sym["offset"]+8,1)
    field("generated_FILE_nonzero_size","<Q",file_sym["offset"]+16,1)
    data = bytearray(raw)
    strtab = secs[".strtab"][1]
    name_at = strtab[4]+file_sym["name_offset"]
    data[name_at] = ord("B")
    mutants.append(("generated_FILE_wrong_basename",bytes(data)))
    original = next(s for s in actual if s["name"] and s["name"] not in script
                    and s["section"] == secs[".text"][0] and s["info"] >> 4 == 1)
    data = bytearray(raw)
    data[original["offset"]:original["offset"]+24] = raw[file_sym["offset"]:file_sym["offset"]+24]
    mutants.append(("generated_FILE_duplicate_and_original_missing",bytes(data)))
    field("original_global_symbol_changed","<Q",original["offset"]+8,original["value"]+1)
    field("symtab_is_DYNSYM","<I",h[6]+64*secs[".symtab"][0]+4,11)
    field("strtab_allocated","<Q",h[6]+64*secs[".strtab"][0]+8,2)
    field("shstrtab_allocated","<Q",h[6]+64*secs[".shstrtab"][0]+8,2)
    data=bytearray(raw);data[secs[".text"][1][4]]^=1
    mutants.append(("allocated_text_changed",bytes(data)))
    data=bytearray(raw);data[secs[".hia.abi"][1][4]]^=1
    mutants.append(("metadata_changed",bytes(data)))
    controls=[]
    for label,data in mutants:
        error_text=None
        try:
            new["verify_image"](data,parsed,command,cfg)
        except (ValueError,KeyError,UnicodeDecodeError,struct.error,IndexError) as error:
            error_text=str(error)
        assert error_text is not None,label
        controls.append({"case":label,"input":identity(data),"rejected":True,"error":error_text})
    assert snapshot(OLD) == before
    out=HERE/"data"
    out.mkdir(mode=0o700,exist_ok=True)
    def save(name,obj):
        p=out/name
        assert not p.exists()
        data=(json.dumps(obj,sort_keys=True,indent=2)+"\n").encode()
        with p.open("xb") as f:f.write(data)
        assert p.read_bytes()==data
        return {"path":str(p),"mode":p.stat().st_mode&511,**identity(data)}
    bind_id=save("repaired-hw-binding.json",binding)
    report={"schema":"heptakernel.pmm-weight-offline-symbol-saved-data-repair.v1",
            "status":"SAVED_FIRST_IMAGE_REPAIRED_GATE_PASS",
            "base_source":identity(base_raw),"candidate_source":identity(candidate_raw),
            "configuration":identity((OLD/"source/config.json").read_bytes()),
            "original_failure_report":before["output/report.json"],"original_image":identity(raw),
            "old_gate_failure":old_failure,"missing":[],"extra":[{"tuple":list(exact),"count":1}],
            "expected_named_count":sum(expected.values()),"actual_named_count":sum(observed.values()),
            "all_original_named_attributions":attributions,"unchanged_functions":unchanged,
            "original_input_FILE_symbols":0,"generated_FILE_symbols":1,
            "repaired_binding":bind_id,"negative_controls":controls,
            "original_66_file_inventory":before,"original_files_unchanged":True,
            "linker_calls":0,"compiler_calls":0,"native_calls":0,"guest_calls":0,"Analyzer_calls":0}
    result=save("symbol-repair-saved-data-report.json",report)
    print(json.dumps({"status":report["status"],"report":result,"binding":bind_id,
                      "rejected_controls":len(controls),"subject_calls":0},sort_keys=True))

if __name__=="__main__":
    main()
