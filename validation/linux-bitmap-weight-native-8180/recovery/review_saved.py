#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read one completed bitmap-weight archive and its saved outputs. No subject invocation."""
from pathlib import Path, PurePosixPath
import base64, gzip, hashlib, io, json, stat, struct, tarfile

ROOT = Path("/tmp/heptakernel-8180-bitmap-weight-native-01")
ARCHIVE = {"bytes":751367,"sha256":"7a27387ce96d5ba05e93e9028fadb1e3ce5503652f092560b7c270eb4f1fdfb5","git_blob":"5dd88fc0fad7283f7827e62ed698520df04fefac"}
REPORT = {"bytes":61237,"sha256":"7c081d0bf4104692d8665e97d86917015d0e7595b85bfad428d28befb80a3839","git_blob":"5fed83e91bdc9651e2bb2d967307665aea81075b"}
RECEIPT = {"bytes":32092,"sha256":"1fdb92b1c0f2e3cf3d6cdb100d344559c76ab8df550d36d143bf2d2571d3c5b3","git_blob":"c2f069d4a8c14970b987f49df3537c0a38282ea0"}

def need(ok, text):
    if not ok:
        raise ValueError(text)

def identity(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),
            "git_blob":hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

def read(path):
    before=path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and not path.is_symlink()
         and before.st_size<=64*1024**2,"ordinary bounded saved file")
    raw=path.read_bytes()
    after=path.lstat()
    need((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)==
         (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
         and len(raw)==before.st_size,"stable full saved bytes")
    return raw,stat.S_IMODE(after.st_mode)

def elf(raw):
    h=struct.unpack_from("<16sHHIQQQIHHHHHH",raw)
    need(h[0]==b"\x7fELF\x02\x01\x01"+bytes(9) and h[2:4]==(62,1)
         and h[11]==64,"ELF64 x86-64 header")
    headers=[struct.unpack_from("<IIQQQQIIQQ",raw,h[6]+i*64) for i in range(h[12])]
    strings=raw[headers[h[13]][4]:headers[h[13]][4]+headers[h[13]][5]]
    sections={}
    for i,row in enumerate(headers):
        name=strings[row[0]:].split(b"\0",1)[0].decode("ascii")
        if not name:
            continue
        need(row[4]+row[5]<=len(raw) or row[1]==8,"ELF section extent")
        sections[name]={"index":i,"type":row[1],"flags":row[2],"address":row[3],
            "offset":row[4],"size":row[5],"link":row[6],"info":row[7],"stride":row[9],
            "data":raw[row[4]:row[4]+row[5]]}
    sym=sections[".symtab"]
    linked=headers[sym["link"]]
    names=raw[linked[4]:linked[4]+linked[5]]
    records=[]
    for at in range(0,sym["size"],24):
        name,info,other,index,value,size=struct.unpack_from("<IBBHQQ",sym["data"],at)
        records.append({"name":names[name:].split(b"\0",1)[0].decode("ascii"),
            "info":info,"other":other,"section":index,"value":value,"size":size})
    return h,sections,records

def main():
    need(ROOT.resolve(strict=True)==ROOT,"canonical saved root")
    packed,_=read(ROOT/"originals.tar.gz")
    receipt_raw,_=read(ROOT/"custody.json")
    need(identity(packed)==ARCHIVE and identity(receipt_raw)==RECEIPT,"fixed completed originals")
    custody=json.loads(receipt_raw)
    tarraw=gzip.decompress(packed)
    need(len(tarraw)<=64*1024**2 and identity(tarraw)==custody["uncompressed_TAR"],"full gzip CRC/EOF/TAR identity")
    files={}
    with tarfile.open(fileobj=io.BytesIO(tarraw),mode="r:") as archive:
        for member in archive:
            p=PurePosixPath(member.name)
            need(member.isfile() and p.as_posix()==member.name and not p.is_absolute()
                 and ".." not in p.parts and member.name not in files
                 and member.uid==member.gid==member.mtime==0
                 and not member.pax_headers and member.size<=64*1024**2,"exact regular USTAR path")
            raw=archive.extractfile(member).read()
            need(len(raw)==member.size and
                 {**identity(raw),"mode":member.mode}==custody["members"][member.name],"full member identity/mode")
            disk,mode=read(ROOT/member.name)
            need(disk==raw and mode==member.mode,"all retained physical originals equal archive")
            files[member.name]=raw
    need(len(files)==113 and set(files)==set(custody["members"]),"complete 113-member inventory")
    report=json.loads(files["output/report.json"])
    need(identity(files["output/report.json"])==REPORT and report["status"]=="LINUX_BITMAP_WEIGHT_GUARDED_8488_PASS",
         "exact original successful report")
    need(custody["observer"]["exit_code"]==0 and custody["observer"]["error"] is None
         and custody["observer"]["owned_group_absent"] is True,"original child terminal")
    cfg=json.loads(files["output/control/configuration.json"])
    need(identity(files["output/control/configuration.json"])==report["configuration"],"whole configuration")
    for role,row in cfg["inputs"].items():
        triple={key:row[key] for key in ("bytes","sha256","git_blob")}
        a,b=files["checkout/"+row["path"]],files["output/"+row["saved_path"]]
        need(a==b and identity(a)==triple,"all thirty source pairs")
    need(files["original-compiler"]==files["output/compile/original-compiler"]
         and identity(files["original-compiler"])==cfg["compiler"],"exact original58c")
    expected_labels=["gcc-version","weight-provider-compile-1","weight-provider-compile-2",
                     "weight-public-compile-1","weight-public-compile-2","gcc-build","native-guarded"]
    need([r["label"] for r in report["commands"]]==expected_labels,"one exact seven-command sequence")
    for row in report["commands"]:
        name=row["label"]
        stem="output/compile/" if name.startswith("weight-") else "output/streams/"
        need(row["started"] is True and row["exit_code"]==0
             and identity(files[stem+name+".stdout"])==row["stdout"]
             and identity(files[stem+name+".stderr"])==row["stderr"]
             and row["stderr"]["bytes"]==0,"complete actual command streams")
        need(json.loads(files["output/commands/"+name+"-result.json"])==row,"unaltered original command result")
        limit=10 if name=="gcc-version" else 60 if name=="native-guarded" else 120
        need(row["timeout_seconds"]==limit and 0<=row["seconds"]<limit,"unchanged command wall limit")
    need((report["actual_HIA_compiler_calls"],report["actual_GCC_builds"],report["actual_native_runs"],
          report["actual_native_entries"])==(4,1,1,8488),"actual command/entry counts")
    objects={}
    for label in ("provider","public"):
        raw=files["output/compile/"+label+".o"]
        need(raw==files["output/compile/weight-"+label+"-compile-1.stdout"]==
             files["output/compile/weight-"+label+"-compile-2.stdout"]
             and identity(raw)==report["objects"][label],"two full compiler outputs equal")
        h,sections,records=elf(raw)
        need(h[1]==1 and sections[".text"]["flags"]==6,"original relocatable text")
        wanted=bytes.fromhex(files["output/source/"+label+"-metadata.hex"].decode("ascii"))
        need(sections[".hia.abi"]["data"]==wanted and len(wanted)==(352 if label=="provider" else 672),
             "complete independently authored metadata")
        objects[label]=(raw,h,sections,records)
    image=files["output/native/guarded"]
    nh,ns,nr=elf(image)
    need(nh[1]==2,"actual non-PIE native image")
    native_symbols={r["name"]:r for r in nr if r["section"]!=0 and r["info"]==18}
    linked=[]
    for label,(raw,h,sections,records) in objects.items():
        export_name="__bitmap_weight" if label=="provider" else "bitmap_weight"
        original=next(r for r in records if r["name"]==export_name)
        base=native_symbols[export_name]["value"]-original["value"]
        text=bytearray(sections[".text"]["data"])
        rel=[]
        if ".rela.text" in sections:
            data=sections[".rela.text"]["data"]
            for at in range(0,len(data),24):
                offset,info,addend=struct.unpack_from("<QQq",data,at)
                target=records[info>>32]["name"]
                need(info&0xffffffff==4 and addend==-4 and text[offset-1]==0xe8
                     and text[offset:offset+4]==bytes(4),"exact original CALL relocation")
                displacement=native_symbols[target]["value"]+addend-(base+offset)
                text[offset:offset+4]=struct.pack("<i",displacement)
                rel.append({"name":target,"offset":offset,"displacement":displacement})
        at=base-ns[".text"]["address"]
        need(0<=at<=ns[".text"]["size"]-len(text)
             and ns[".text"]["data"][at:at+len(text)]==text,"whole relocated text equality")
        linked.append({"label":label,"base":base,"whole_text":identity(text),"relocations":rel})
    need(sum(len(r["relocations"]) for r in linked)==1
         and linked[1]["relocations"][0]["name"]=="__bitmap_weight","one actual external CALL")
    combined=b"".join(objects[k][2][".hia.abi"]["data"] for k in ("provider","public"))
    need(ns[".hia.abi"]["data"]==combined and len(combined)==1024,"all 1024 linked metadata bytes")
    stacks=[struct.unpack_from("<IIQQQQQQ",image,nh[5]+i*nh[9]) for i in range(nh[10])]
    need(len([p for p in stacks if p[0]==0x6474e551 and p[1]&1==0])==1,"nonexecutable native stack")
    controls=report["metadata_negative_controls"]
    need(controls["status"]=="PASS" and controls["positive_objects"]==2 and controls["rejected"]==32
         and controls["modified_objects_linked_or_executed"]==0,"metadata control scope")
    mutated=0
    for row in controls["rejections"]:
        need(row["status"]=="REJECTED","every negative rejected")
        label=row["case"].split("-",1)[0]
        raw=objects[label][0]
        need(row["object"]==identity(raw),"negative based on complete original")
        if row["mutated"]:
            at=row["absolute_offset"]
            need(int.from_bytes(raw[at:at+8],"little")==row["original_u64"],"one exact original field")
            changed=raw[:at]+row["replacement_u64"].to_bytes(8,"little")+raw[at+8:]
            need(identity(changed)==row["changed"],"complete reconstructable one-field control")
            mutated+=1
        else:
            need(row["error"]=="record type/effect","exact original-reader rejection")
    need(mutated==30 and len({r["case"] for r in controls["rejections"]})==32,"all distinct metadata cases")
    fixture=files["output/source/fixture.bin"]
    magic,count,maximum=struct.unpack_from("<8sII",fixture)
    need(magic==b"BWGT01\0\0" and count==1414 and maximum==8200,"exact fixed fixture header")
    generated=["BITMAP_WEIGHT_GUARDED_V1"]
    offset=16;total_bits=0
    for i in range(count):
        row,nbits,extent,wanted=struct.unpack_from("<IIII",fixture,offset);offset+=16
        need(row==i and extent==8*((nbits+63)//64),"fixture word-padded extent")
        payload=fixture[offset:offset+extent];offset+=extent
        need(len(payload)==extent,"full fixture payload")
        actual=sum((payload[j//8]>>(j%8))&1 for j in range(nbits))
        need(actual==wanted,"independent per-bit finite oracle")
        total_bits+=nbits
        fnv=14695981039346656037
        for b in payload:
            fnv=((fnv^b)*1099511628211)&0xffffffffffffffff
        for placement in range(3):
            for export in range(2):
                generated.append("ROW,"+",".join(map(str,(i,placement,export,nbits,extent,wanted,actual)))+","+format(fnv,"016x"))
    need(offset==len(fixture),"whole fixture EOF")
    for pointer in range(2):
        for export in range(2):
            generated.append("ZERO,"+",".join(map(str,(pointer,export,0))))
    generated.append("DONE,1414,3,2,4,8488")
    transcript=("\n".join(generated)+"\n").encode("ascii")
    need(transcript==files["output/streams/native-guarded.stdout"]==
         files["output/source/expected-native-stdout.txt"],"every native row and complete expected stdout")
    tools=custody["actual_external_tools"]
    need(len(tools)==6 and len({r["path"] for r in tools})==6,"six explicit external tools")
    tool_bytes=sum(r["bytes"] for r in tools)
    raw_bytes=sum(r["bytes"] for r in custody["members"].values())
    need(custody["budget_before_receipt"]["physical_bytes"]==raw_bytes+len(packed)+tool_bytes,
         "full original capture budget sum")
    final_bytes=raw_bytes+len(packed)+len(receipt_raw)+tool_bytes
    need(final_bytes<=128*1024**2,"unchanged 128MiB aggregate")
    return {"schema":"heptakernel.linux-bitmap-weight-saved-data-review.v1","status":"SAVED_DATA_PASS",
        "original_report":REPORT,"archive":ARCHIVE,"receipt":RECEIPT,
        "canonical_base64":identity(base64.b64encode(packed)+b"\n"),
        "whole_USTAR":identity(tarraw),"members":custody["members"],"members_checked":113,
        "every_retained_file_full_bytes_checked":True,"source_pairs_checked":30,
        "actual_command_count":7,"original_compiler_calls":4,"GCC_builds":1,"native_invocations":1,
        "objects":report["objects"],"whole_linked_text":linked,"whole_metadata":identity(combined),
        "typed_exports":2,"typed_imports":1,"external_CALLs":1,"metadata_rejections":32,
        "finite_records":1414,"finite_valid_bits_recomputed":total_bits,"native_entries":8488,
        "direct_provider_entries":4244,"public_entries":4244,"internal_provider_entries_separate":4244,
        "complete_native_stdout":identity(transcript),"final_physical_files":113+2+6,
        "final_physical_bytes_including_receipt":final_bytes,"physical_limit":128*1024**2,
        "recovery_scope":"Read completed originals only; no imported subject/oracle/helper module or external command.",
        "subject_invocations_by_this_reader":0,"original_compiler_bootstrap_replayed":False,
        "system_library_complete_custody":False,"kernel_or_guest_qualification":False}

if __name__=="__main__":
    print(json.dumps(main(),sort_keys=True,indent=2))
