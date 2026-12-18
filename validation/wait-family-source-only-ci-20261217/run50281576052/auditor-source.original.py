#!/usr/bin/env python3
"""Passive byte/JSON/AST audit of one source-only CI ZIP. Never import project code."""
import argparse,ast,hashlib,json,math,re,stat,sys,zipfile
from pathlib import Path,PurePosixPath
EXPECTED_HEAD="0f21cb374a799f252c4c5620abea6d465065945d"
EXPECTED_TREE="75e9f96eaf7bacbeed30b9ad5fc531657d18d8d4"
RUN_ID=50281576052
CONTROLLER="ci/check_waitid_wait4_source_only.py"
WORKFLOW=".github/workflows/hia-waitid-wait4-source-only.yml"
BLOBS={CONTROLLER:"4785a864bd76fb28d6535f0f1966c998035db5e2",
       WORKFLOW:"7f65ca84d9695ea9ff7ca1107ba2296f015f8406"}
COMPONENTS={
 "composition":("tests/test_task_waitid_normal_siginfo_step.py","tests/task_waitid_normal_siginfo_step_build_support.py",994),
 "wait4":("tests/test_task_wait4_normal_step.py","tests/task_wait4_normal_step_build_support.py",1680)}
def sha(raw):return hashlib.sha256(raw).hexdigest()
def obj(kind,raw):return hashlib.sha1(kind.encode()+b" "+str(len(raw)).encode()+b"\0"+raw).hexdigest()
def ident(raw):return dict(bytes=len(raw),sha256=sha(raw),git_blob=obj("blob",raw))
def payload(path):
    value=json.loads(Path(path).read_bytes())
    if "structuredContent" in value and isinstance(value["structuredContent"],dict):
        text=value["structuredContent"].get("content")
        if isinstance(text,str):return json.loads(text)
    return value
def clean(name):
    path=PurePosixPath(name)
    assert name and "\0" not in name and "\\" not in name
    assert not path.is_absolute() and ".." not in path.parts and str(path)==name
    return name
def reconstructed_tree_sha(entries):
    root={}
    for path,row in entries.items():
        parts=PurePosixPath(path).parts;node=root
        for part in parts[:-1]:
            node=node.setdefault(part,{})
            assert isinstance(node,dict)
        assert parts[-1] not in node
        assert row['kind'] in ('blob','commit')
        node[parts[-1]]=(row['mode'],row['digest'])
    def build(node):
        rows=[]
        for name,value in node.items():
            if isinstance(value,dict):mode,digest='40000',build(value)
            else:mode,digest=value
            key=name.encode()+(b'/' if isinstance(value,dict) else b'')
            raw=mode.encode()+b' '+name.encode()+b'\0'+bytes.fromhex(digest)
            rows.append((key,raw))
        return obj('tree',b''.join(raw for _,raw in sorted(rows)))
    return build(root)
def finite(value):
    assert isinstance(value,(int,float)) and not isinstance(value,bool)
    assert math.isfinite(value) and value>=0
    return float(value)
def timing(row):
    wall=finite(row["wall_seconds"]);cpu=finite(row["cpu_seconds"])
    assert wall>0 and cpu<=wall+0.05
    peak=row.get("process_peak_rss_bytes_through_return_or_error",
                 row.get("process_peak_rss_bytes_through_return"))
    assert isinstance(peak,int) and peak>0
    return dict(wall_seconds=wall,cpu_seconds=cpu,process_peak_rss_bytes=peak)
def passive_order_offsets(source):
    """Inspect lexical bytes only; never import or invoke the repository helper."""
    assert source.count(b"fn w4s_publish(")==1
    start=source.index(b"fn w4s_publish(")
    end=source.index(b"\nend\n",start)+5
    body=source[start:end]
    assert re.search(rb"^\s*(?:branch|jump)\b",body,re.M) is None
    tokens=(b"public_120_written:u32",b"publish_ledger_copied:u32",b"public_ready_written:u32")
    assert all(body.count(token)==1 for token in tokens)
    offsets=[body.index(token) for token in tokens]
    assert offsets==sorted(offsets)
    return dict(zip((token.decode() for token in tokens),offsets,strict=True))
def passive_order_fixtures(source):
    start=source.index(b"fn w4s_publish(")
    end=source.index(b"\nend\n",start)+5
    body=source[start:end]
    pattern=rb"^\s*(?:branch|jump)\b"
    published={word:[] for word in ("branch","jump")}
    for number,line in enumerate(source.splitlines(),1):
        for word in published:
            if line.lstrip().startswith(word.encode()+b" "):
                assert re.search(pattern,line,re.M)
                published[word].append(dict(line=number,text=line.decode("ascii")))
    assert all(published.values())
    block=body.index(b"\nblock ")
    insertion=start+body.index(b"\n",block+1)+1
    fixtures=[]
    for word in ("branch","jump"):
        line=published[word][0]["text"].encode("ascii")+b"\n"
        fixtures.append(("published-"+word+"-syntax-rejected-in-publisher",
                         source[:insertion]+line+source[insertion:],True))
    for word in ("branching","jumping"):
        line=b"  "+word.encode()+b':u64 = const() {"value":0}\n'
        fixtures.append(("identifier-prefix-"+word+"-allowed",
                         source[:insertion]+line+source[insertion:],False))
    ready=[line for line in body.splitlines(keepends=True) if b"public_ready_written:u32" in line]
    assert len(ready)==1
    changed=body.replace(ready[0],b"")
    offset=insertion-start
    changed=changed[:offset]+ready[0]+changed[offset:]
    fixtures.append(("READY-before-payload-and-ledger-rejected",
                     source[:start]+changed+source[end:],True))
    return published,fixtures
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zip",required=True,type=Path)
    parser.add_argument("--run-api",required=True,type=Path)
    parser.add_argument("--artifacts-api",required=True,type=Path)
    parser.add_argument("--output",required=True,type=Path)
    args=parser.parse_args()
    assert not args.output.exists()
    run=payload(args.run_api);artifacts=payload(args.artifacts_api)
    assert run["id"]==RUN_ID and run["head_sha"]==EXPECTED_HEAD and run["run_attempt"]==1
    assert run["head_commit"]["tree_id"]==EXPECTED_TREE and run["event"]=="push"
    assert run["head_branch"]=="codex/hia-task-wait-observe-284970-candidate97"
    assert run["status"]=="completed"
    name="hia-waitid-wait4-source-only-"+str(RUN_ID)+"-1"
    candidates=[item for item in artifacts["artifacts"] if item["name"]==name]
    assert len(candidates)==1 and not candidates[0]["expired"]
    artifact=candidates[0];archive=args.zip.read_bytes()
    assert len(archive)==artifact["size_in_bytes"]
    if artifact.get("digest") is not None:
        assert artifact["digest"]=="sha256:"+sha(archive)
    if artifact.get("workflow_run") is not None:
        assert artifact["workflow_run"]["id"]==RUN_ID
        assert artifact["workflow_run"]["head_sha"]==EXPECTED_HEAD
    result=dict(schema="heptakernel.source-only-ci-passive-artifact-audit.v1",
        status="STARTED",run_id=RUN_ID,head=EXPECTED_HEAD,tree=EXPECTED_TREE,
        run_status=run["status"],run_conclusion=run["conclusion"],
        artifact_id=artifact["id"],ZIP=dict(path=str(args.zip.resolve()),**ident(archive)),
        project_imports=0,project_controller_runs=0,CI_starts=0,CI_reruns=0,
        HIA_compiler_invocations_by_auditor=0,C_compiler_invocations_by_auditor=0,
        native_component_entries_by_auditor=0,full_linux_acceptance="HOLD")
    with zipfile.ZipFile(args.zip) as z:
        infos=z.infolist();assert len(infos)<10000
        names=[info.filename for info in infos];assert len(names)==len(set(names))
        assert sum(info.file_size for info in infos)<=160*1024*1024
        for info in infos:
            clean(info.filename.rstrip("/"))
            assert not (info.flag_bits&1)
            mode=(info.external_attr>>16)&0xffff
            assert not stat.S_ISLNK(mode)
            assert info.is_dir() or stat.S_IFMT(mode) in (0,stat.S_IFREG)
        receipts=[name for name in names if name.endswith("terminal-receipt.json")]
        assert len(receipts)==1
        prefix=receipts[0][:-len("terminal-receipt.json")]
        files={}
        for info in infos:
            if info.is_dir():continue
            assert info.filename.startswith(prefix)
            name=clean(info.filename[len(prefix):])
            raw=z.read(info)
            assert len(raw)==info.file_size
            files[name]=ident(raw)
        def raw(name):return z.read(prefix+clean(name))
        def data(name):return json.loads(raw(name))
        partial=dict(result,status='ALL_ZIP_MEMBER_BYTES_HASHED_ACCEPTANCE_PENDING',
                     all_archive_regular_files=files)
        Path(str(args.output)+'.partial.json').write_text(json.dumps(partial,indent=2,sort_keys=True)+'\n')
        terminal=data("terminal-receipt.json")
        inventory=data("artifact-inventory.json")
        assert set(inventory["excluded_self_and_receipt"])=={"artifact-inventory.json","terminal-receipt.json"}
        expected_files={key:value for key,value in files.items() if key not in inventory["excluded_self_and_receipt"]}
        assert set(inventory["files"])==set(expected_files)
        for key,row in inventory["files"].items():
            assert row=={field:expected_files[key][field] for field in ("bytes","sha256")},key
        assert inventory["regular_files"]==len(expected_files)
        assert inventory["bytes"]==sum(row["bytes"] for row in expected_files.values())
        assert terminal["artifact_inventory"]=={field:files["artifact-inventory.json"][field] for field in ("bytes","sha256")}
        report=data("report.json")
        result.update(all_archive_regular_files=files,regular_file_count=len(files),
                      all_retained_byte_hashes_verified=True,terminal_receipt=terminal,
                      controller_status=report["status"])
        if report["status"]!="SOURCE_ONLY_PASS":
            result.update(status="ARTIFACT_INTEGRITY_VERIFIED_CONTROLLER_NOT_PASS",
                          controller_report=report,
                          unobserved_execution_counts_not_imputed=True)
        else:
            assert run["conclusion"]=="success"
            assert terminal["status"]=="SOURCE_ONLY_PASS" and terminal["controller_exit"]==0
            assert raw("controller.exit")==b"0\n" and raw("metadata.exit")==b"0\n"
            assert report["host_qualified"] is False and report["runtime_qualified"] is False
            assert report["full_linux_acceptance"]=="HOLD"
            for field in ("HIA_compiler_invocations","C_compiler_invocations","native_component_entries"):
                assert report[field]==0
            assert report["local_execution126_started"] is False
            assert report["local_formatter_UNKNOWN_resolved"] is False
            assert report["CI_timing_qualifies_local_runtime_budget"] is False
            binding=report["current_checkout_binding"]
            assert binding["commit"]==EXPECTED_HEAD and binding["tree"]==EXPECTED_TREE
            assert obj("commit",raw("git-metadata/commit.stdout"))==EXPECTED_HEAD
            assert obj("tree",raw("git-metadata/tree.stdout"))==EXPECTED_TREE
            assert raw("git-metadata/head.stdout")==EXPECTED_HEAD.encode()+b"\n"
            assert raw("git-metadata/commit.stdout").split(b"\n",1)[0]==b"tree "+EXPECTED_TREE.encode()
            tree={}
            listing=raw("git-metadata/tree-list.stdout");assert listing.endswith(b"\0")
            for line in listing[:-1].split(b"\0"):
                left,path=line.split(b"\t",1);mode,kind,digest=left.decode().split(" ")
                key=clean(path.decode());assert key not in tree
                tree[key]=dict(mode=mode,kind=kind,digest=digest)
            assert binding["listed_leaves"]==len(tree)
            assert reconstructed_tree_sha(tree)==EXPECTED_TREE
            metadata=data("git-metadata/receipt.json");assert metadata["status"]=="PASS"
            for command in metadata["commands"]:
                assert command["exit_code"]==0 and command["status"]=="RETURNED"
                for field in ("stdout","stderr"):
                    value=raw("git-metadata/"+command[field])
                    assert len(value)==command[field+"_bytes"] and sha(value)==command[field+"_sha256"]
            assert metadata["python"]==report["runtime"]["python"]==report["python_after"]
            snapshots=data("source-snapshot-manifest.json")
            assert {p[len("source-snapshot/"):] for p in files if p.startswith("source-snapshot/")}==set(snapshots)
            for path,row in snapshots.items():
                value=raw("source-snapshot/"+path)
                assert ident(value)=={key:row[key] for key in ("bytes","sha256","git_blob")}
                assert tree[path]==dict(mode=row["mode"],kind="blob",digest=row["git_blob"])
            for path,blob in BLOBS.items():assert snapshots[path]["git_blob"]==blob
            controller_ast=ast.parse(raw("source-snapshot/"+CONTROLLER))
            constants={}
            for wanted in ("PINS","META_COMMANDS"):
                assignments=[node.value for node in controller_ast.body if isinstance(node,ast.Assign)
                    and any(isinstance(target,ast.Name) and target.id==wanted for target in node.targets)]
                assert len(assignments)==1
                constants[wanted]=ast.literal_eval(assignments[0])
            for path,digest in constants["PINS"].items():assert snapshots[path]["git_blob"]==digest
            assert len(metadata["commands"])==len(constants["META_COMMANDS"])==6
            for command,(name,argv) in zip(metadata["commands"],constants["META_COMMANDS"],strict=True):
                assert command["name"]==name and command["argv"]==argv
                assert command["resolved_argv"]==[metadata["git_executable"]["path"],*argv[1:]]
            assert report["controller_git_object"]==snapshots[CONTROLLER]
            assert report["workflow_git_object"]==snapshots[WORKFLOW]
            preserved=report["final_source_preservation"]
            assert preserved["status"]=="PASS" and preserved["complete_snapshotted_files"]==len(snapshots)
            assert preserved["controller_and_workflow_included"] is True
            assert report["audit_denials"]==report["expected_synthetic_denial_probes"]
            assert [row["event"] for row in report["audit_denials"]]==[
                "subprocess.Popen","ctypes.dlopen","os.system","mmap.__new__"]
            assert all(row["phase"]=="synthetic-audit-denial-probes" for row in report["audit_denials"])
            runtime=report["runtime"]
            assert runtime["effective_CPUs"]==[runtime["selected_CPU"]]
            assert runtime["selected_CPU"] in runtime["allowed_CPUs_before"]
            assert runtime["address_space_limit_bytes"]==2*1024**3
            components={}
            for name,(host,builder,expected_controls) in COMPONENTS.items():
                row=report["components"][name]
                assert row["status"]=="SOURCE_ONLY_PASS"
                assert (row["prepare_attempts"],row["prepare_returns"],row["prepare_verified"])==(1,1,1)
                assert (row["verify_inputs_attempts"],row["verify_inputs_returns"],row["verify_inputs_verified"])==(3,3,3)
                prepared_path=name+"/prepared/report.json";prepared=data(prepared_path)
                for field in ("bytes","sha256","git_blob"):
                    assert row["prepared_report"][field]==files[prepared_path][field]
                assert row["prepared_report"]==row["prepared_report_after"]
                assert prepared["status"]=="PREPARED" and prepared["model_only"] is True
                assert prepared["host_qualified"] is False
                for field in ("compiler_executions","native_entries","native_entry_attempts","native_entry_returns","verified_entries"):
                    assert type(prepared[field]) is int and prepared[field]==0
                assert prepared["oracle_control_rejections"]==row["pure_model_control_rejections"]==expected_controls
                inputs=prepared["source_inputs"]
                saved_prefix=name+"/prepared/inputs/"
                assert {p[len(saved_prefix):] for p in files if p.startswith(saved_prefix)}==set(inputs)
                assert len(inputs)==row["actual_source_file_count"]==prepared["source_check"]["actual_source_file_count"]
                assert row["source_check"]==prepared["source_check"]
                source_names=sorted(inputs)
                assert data(name+"/declared-source-paths.json")==source_names
                assert row["initial_fresh_source_paths"]["source_paths"]==source_names
                for path,source_id in inputs.items():
                    saved=raw(name+"/prepared/inputs/"+path)
                    assert saved==raw("source-snapshot/"+path)
                    assert len(saved)==source_id["bytes"] and sha(saved)==source_id["sha256"]
                    assert source_id["path"]==report["source_root"]+"/"+path
                ast_hashes={}
                for path in (host,builder):
                    parsed=ast.parse(raw("source-snapshot/"+path),filename=report["source_root"]+"/"+path)
                    ast_hashes[path]=sha(ast.dump(parsed,include_attributes=False).encode())
                assert prepared["source_check"]["freshly_parsed_current_python_sources"]==ast_hashes
                rounds=row["verification_measurements"];assert len(rounds)==3
                observations=[]
                for number,measurement in enumerate(rounds,1):
                    assert measurement["round"]==number and measurement["status"]=="VERIFIED"
                    assert measurement["source_check"]==prepared["source_check"]
                    assert measurement["active_open_or_compile_event_counters"] is False
                    assert measurement["denial_only_audit_hook_active"] is True
                    assert measurement["current_and_saved_complete_byte_checks"] is True
                    assert measurement["two_fresh_host_key_ASTs_required_by_unchanged_function"] is True
                    assert data(name+"/measurement-"+str(number)+".json")==measurement
                    observations.append(dict(round=number,**timing(measurement)))
                path_rounds=row["separate_source_paths_measurements"];assert len(path_rounds)==3
                for number,measurement in enumerate(path_rounds,1):
                    assert measurement["round"]==number
                    assert measurement["source_paths"]==source_names
                    assert measurement["actual_source_file_count"]==len(inputs)
                    timing(measurement["timing"])
                assert row["planned_model_cases"]==len(data(name+"/prepared/case-inventory.json"))
                if name=="wait4":
                    assert prepared["required_tool_source_snapshot"]=={p:i for p,i in inputs.items() if p.startswith("tools/")}
                    order=data(name+"/source-order-checks.json")
                    assert order["status"]=="SOURCE_ONLY_REGEX_AND_ORDER_CONTROLS_PASS"
                    assert order["actual_helper"]==prepared["source_publication_order"]
                    assert order["native_write_order_probe"] is False
                    assert [item["actual_rejection"] for item in order["fixtures"]]==[True,True,False,False,True]
                    actual_hia=raw("source-snapshot/src/task_wait4_normal_step.hepta")
                    assert order["actual_helper"]["token_offsets"]==passive_order_offsets(actual_hia)
                    assert order["actual_helper"]["source_sha256"]==sha(actual_hia)
                    assert order["actual_helper"]["evidence_kind"]=="SYNTHETIC_SOURCE_ONLY"
                    assert order["pattern_hex"]==rb"^\s*(?:branch|jump)\b".hex()
                    for field in ("bytes","sha256","git_blob"):
                        assert order["actual_published_source"][field]==ident(actual_hia)[field]
                    published,expected_fixtures=passive_order_fixtures(actual_hia)
                    assert order["published_branch_and_jump_lines"]==published
                    assert len(order["fixtures"])==len(expected_fixtures)==5
                    for item,(label,expected_raw,reject) in zip(order["fixtures"],expected_fixtures,strict=True):
                        absolute=PurePosixPath(item["fixture"]["path"])
                        relative=str(absolute.relative_to(PurePosixPath(report["output"])))
                        fixture=raw(relative)
                        assert ident(fixture)=={k:item["fixture"][k] for k in ("bytes","sha256","git_blob")}
                        assert item["name"]==label and fixture==expected_raw
                        assert item["expected_rejection"] is reject and item["actual_rejection"] is reject
                        actual_rejected=False
                        try:passive_order_offsets(fixture)
                        except AssertionError:actual_rejected=True
                        assert actual_rejected is reject
                components[name]=dict(actual_source_files=len(inputs),required_tools=sum(p.startswith("tools/") for p in inputs),
                    prepared_report_original_bytes_verified=True,current_snapshot_equals_all_saved_inputs=True,
                    key_AST_hashes_independently_recomputed=ast_hashes,
                    verified_rounds=observations,separate_source_paths_rounds=path_rounds,
                    initial_source_paths=row["initial_fresh_source_paths"],
                    planned_model_cases=row["planned_model_cases"],model_comparator_rejections=expected_controls)
            result.update(status="SOURCE_ONLY_CI_ARTIFACT_PASS",components=components,
                complete_snapshotted_source_files=len(snapshots),Git_tree_leaves=len(tree),
                recorded_python_before_and_after_equal=True,
                Python_binary_bytes_present_in_artifact=False,
                interpretation="Recorded fresh-runtime checks are bound to the frozen controller; retained source and saved-copy bytes are independently identical. This auditor did not reproduce runtime execution.")
    args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n")
    print(json.dumps(dict(status=result["status"],output=str(args.output),output_identity=ident(args.output.read_bytes())),sort_keys=True))
    return 0 if result["status"]=="SOURCE_ONLY_CI_ARTIFACT_PASS" else 1
if __name__=="__main__":raise SystemExit(main())
