#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual Linux sockets recover from explicitly dropped native HIA TCP frames."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
import net_tcp6_retransmit_linux_support as support
import net_tcp6_retransmit_support as timer
import test_net_irq_coalesced_linux as linux_boundary
from net_ipv6_support import ROOT, CORE_SHA, sha
from test_x86_syscall_capture import tools_identity

peer, device = support.peer, support.device
irq = device.clock.irq


def records_timer(data):
    rows=[]
    while data:
        assert len(data)>=1024
        header=struct.unpack_from("<8Q",data)
        length=0 if header[1] in (0,0xffffffff) else header[1]
        assert length<=586 and len(data)>=1024+length
        rows.append(dict(header=header,owner=data[64:704],before=data[704:864],after=data[864:1024],wire=data[1024:1024+length]))
        data=data[1024+length:]
    return rows


def records_tx(data):
    rows=[]
    while data:
        assert len(data)>=1088
        header=struct.unpack_from("<16Q",data)
        length=header[13]
        assert 14<=length<=1518 and len(data)>=1088+length
        rows.append(dict(header=header,owner=data[128:768],before=data[768:928],after=data[928:1088],wire=data[1088:1088+length]))
        data=data[1088+length:]
    return rows


def inspect_clock(directory, binding, timer_rows):
    events=irq.hardware_events((directory/"hepta.trace.log").read_text())
    assert events
    final=events[-1]
    assert (final["vector"],final["error"],final["software"],final["cpl"],final["rip"]) == (
        6,0,False,0,binding["symbols"]["completion_fault"])
    _,diagnostic,extra,_,_,_,dma=irq.parse_diagnostic(directory/"diag.bin")
    irq.compare_frame(diagnostic[:20],final,"Linux retransmission terminal")
    assert diagnostic[20:25]==(6,0,0,0xfb,0xf7)
    assert diagnostic[27]==0
    raw=(directory/"clock.bin").read_bytes()
    assert len(raw)==5+64+device.clock.CLOCK_BYTES+32 and raw[:5]==b"PCLK1"
    words=struct.unpack_from("<"+"Q"*((len(raw)-69)//8),raw,69)
    assert words[:2]==words[-2:]==(irq.SENTINEL,)*2
    header=words[2:18];count=header[2]
    assert header[1]==3 and 0<count<512 and count==len(events)-1
    rows=[]
    for index,event in enumerate(events[:-1]):
        assert (event["vector"],event["error"],event["software"],event["cpl"],event["rip"]) == (
            32,0,False,0,binding["symbols"]["rt_wait_resume"])
        row=words[18+index*28:46+index*28]
        assert row[:5]==(index+1,index,1,0,0xb0) and 58976<=row[5]<=60000
        irq.compare_frame(row[8:],event,"Linux retransmission PIT IRQ")
        rows.append(row)
    assert words[18+count*28:-2]==(irq.SENTINEL,)*(28*(512-count))
    waits=(directory/"waits.bin").read_bytes();assert len(waits)==144*count
    for index,event in enumerate(events[:-1]):
        row=struct.unpack_from("<18Q",waits,index*144)
        assert row[0]==index+1 and row[1]&512==0
        assert row[2:17]==tuple(event["registers"][name] for name in irq.REGISTERS)
        assert row[17]==event["registers"]["rsp"]
    assert extra[:2]==(count,count)
    samples=(directory/"samples.bin").read_bytes();assert len(samples)%320==0
    admitted=[];sample_rows=[]
    for offset in range(0,len(samples),320):
        row=struct.unpack_from("<40Q",samples,offset)
        tag,result=row[:2];before,after=row[2:18],row[18:34]
        out_before,out_after,irr_before,irr_after,flags,magic=row[34:]
        assert flags&512==0 and magic==0x50495453 and before[2]==after[2]<=count
        expected=list(before)
        if before[1]==3:allowed={timer.MAX_EPOCH+15}
        else:
            assert before[1]==2 and out_before&127==out_after&127==0x30
            allowed=({timer.MAX_EPOCH} if out_before&128 or irr_before&1 else
                     {before[2]} if not(out_after&128 or irr_after&1) else {before[2],timer.MAX_EPOCH})
        assert result in allowed
        if result==timer.MAX_EPOCH:expected[12]+=1
        elif result!=timer.MAX_EPOCH+15:expected[5]+=1;expected[6]=before[2]
        assert tuple(expected)==after
        if tag in (17,18,19) and result<timer.MAX_EPOCH:admitted.append((tag-16,result))
        sample_rows.append(dict(tag=tag,result=result,allowed=sorted(allowed)))
    assert admitted==[struct.unpack_from("<QQ",row["before"]) for row in timer_rows]
    return dict(irqs=count,header=header,records=rows,samples=sample_rows,exact_terminal=final,
                fully_compared_irq_frames=count,wait_gpr_matches=count),diagnostic,dma


def inspect(directory, row, binding):
    assert not row["timed_out"] and row["exits"]=={"hepta":33,"linux":33}, (row["exits"],row["serial"])
    assert not row["forwarding_errors"] and not any(row["pending_bytes"].values())
    assert not any(row["partial_frame_bytes"].values())
    for name in ("hepta", "linux"):
        delivered=(directory/(name+"-delivered.stream")).read_bytes()
        queued=(directory/(name+"-received.stream")).read_bytes()
        assert delivered==queued, (name,"queued bytes were not delivered")
        assert row["delivered_bytes"][name]==len(delivered)
        offset=0
        for receipt in row["relay_lifecycle"]:
            if receipt["event"]!="sent" or receipt["destination"]!=name:continue
            end=offset+receipt["bytes"]
            assert receipt["bytes"]>0 and end<=len(delivered)
            assert sha(delivered[offset:end])==receipt["sha256"]
            offset=end
        assert offset==len(delivered)
    row["complete_relay_delivery_bound"]=True
    assert [event["vm"] for event in row["startup"]]==["hepta","linux"]
    assert bytes.fromhex(row["startup"][1]["target_ready_prefix"])==row["serial"][:10].encode()
    assert row["serial"][0]=="I" and row["serial"][9]=="R"
    observations=[json.loads(line.split(peer.MARKER,1)[1]) for line in (directory/"linux.stdout").read_bytes().splitlines() if peer.MARKER in line]
    linux_boundary.check_linux(observations)
    original={name:peer.frames(directory/(name+"-original.stream")) for name in ("hepta","linux")}
    received={name:peer.frames(directory/(name+"-received.stream")) for name in ("hepta","linux")}
    assert all(partial==0 for frames,partial in [*original.values(),*received.values()])
    actions=row["relay_actions"]
    for name in ("hepta","linux"):
        chosen=[item for item in actions if item["direction"]==name]
        assert [item["index"] for item in chosen]==list(range(len(chosen)))
        assert [bytes.fromhex(item["frame_hex"]) for item in chosen]==original[name][0]
        assert all(sha(bytes.fromhex(item["frame_hex"]))==item["sha256"] for item in chosen)
        assert all(support.tcp_fields(bytes.fromhex(item["frame_hex"]))==item["fields"] for item in chosen)
        other="linux" if name=="hepta" else "hepta"
        assert [bytes.fromhex(item["frame_hex"]) for item in chosen if item["action"]=="forward"]==received[other][0]
    assert all(item["direction"]=="hepta" for item in actions if item["action"]=="drop")
    drops=[item for item in actions if item["action"]=="drop"]
    if row["scenario"]=="syn-loss":
        assert 1<=len(drops)<=support.SYN_DROP_LIMIT and row["drop_counts"]==dict(synack=len(drops),data=0,fin=0)
        assert all(item["fields"]["flags"]==18 and item["fields"]["payload_bytes"]==0
                   and item["fields"]["flow_label"]!=0
                   and item["reasons"]==["connection-synack-nonzero-ipv6-flow-label"] for item in drops)
        client_syn=[item["fields"] for item in actions if item["direction"]=="linux" and item["fields"]
                    and item["fields"]["flags"]&0x12==2]
        assert client_syn and all(item["flow_label"]!=0 for item in client_syn)
        client_identity={key:client_syn[0][key] for key in ("sport","dport","seq","source_ip","destination_ip")}
        assert all(all(item[key]==value for key,value in client_identity.items()) for item in client_syn)
        server_identity={key:drops[0]["fields"][key] for key in ("sport","dport","seq","ack","source_ip","destination_ip")}
        assert server_identity==dict(sport=7,dport=client_identity["sport"],seq=device.ISS,
            ack=(client_identity["seq"]+1)&0xffffffff,source_ip=support.SERVER_IP,destination_ip=support.CLIENT_IP)
        synacks=[item for item in actions if item["direction"]=="hepta" and item["fields"]
                 and item["fields"]["flags"]==18 and item["fields"]["payload_bytes"]==0]
        assert all(all(item["fields"][key]==value for key,value in server_identity.items()) for item in synacks)
        assert all((item["action"]=="drop")==bool(item["fields"]["flow_label"]) for item in synacks)
        assert row["drop_rule"]==dict(scenario="syn-loss",client_syn=client_identity,server_synack=server_identity,
            syn_drop_limit=8,syn_filter="connection-synack-nonzero-ipv6-flow-label",zero_flow_linux_syn_is_failure=True,
            excess_syn_drop_is_failure=True,decision_uses_guest_state=False,decision_uses_host_time=False)
    else:
        assert row["drop_counts"]==dict(synack=0,data=1,fin=1) and len(drops)==2
        assert drops[0]["reasons"]==["first-data"] and drops[0]["fields"]["payload_bytes"]>0
        assert drops[1]["reasons"]==["first-fin"] and drops[1]["fields"]["flags"]&1
    incoming=received["hepta"][0]
    # The qualified RCTL multicast mode uses destination bits [47:36]. Its two
    # admitted MTA bits are 16 (all nodes) and 32 (the target solicited group).
    def selected(frame):
        return frame[:6] in (peer.tcp.MAC,b"\xff"*6) or bool(frame[0]&1) and ((frame[4]>>4)|(frame[5]<<4)) in (16,32)
    selected_frames=[frame for frame in incoming if selected(frame)]
    owner=peer.tcp.model(b"",2048,peer.tcp.fresh(device.ISS))[2]
    owners=[owner];protocol=[]
    for frame in selected_frames:
        result,wire,owner=peer.endpoint.model(frame,2048,owner)
        owners.append(owner);protocol.append(dict(result=result,wire=wire,owner=owner))
    owner_raw=(directory/"owner.bin").read_bytes()
    assert len(owner_raw)==676*len(owners)
    for index,wanted in enumerate(owners):
        record=owner_raw[index*676:(index+1)*676]
        assert record[4:20]==b"\x96"*16 and record[660:]==b"\x69"*16 and record[20:660]==wanted
        assert struct.unpack_from("<I",record)[0]==(0 if index==0 else protocol[index-1]["result"])
    assert owner[4]==peer.tcp.CLOSED
    timer_rows=records_timer((directory/"timer.bin").read_bytes())
    last=bytes(160);rx_count=0;timer_receipts=[];prepared=[]
    for index,item in enumerate(timer_rows):
        before,after=item["before"],item["after"]
        op,epoch,generation,una,nxt=struct.unpack_from("<QQQII",before)
        assert before[32:]==last[32:] and item["header"][0]==index+1
        if op==timer.ACK_SYNC:rx_count+=1
        assert item["owner"]==owners[rx_count]
        wanted,wire,changed=timer.model(item["owner"],before,2048)
        assert (item["header"][1],item["wire"],after)==(wanted,wire,changed),(index,op,epoch)
        if item["wire"]:
            assert op==timer.POLL and before[36]==timer.ARMED and after[36]==timer.AWAITING_TX
            old_gen=int.from_bytes(before[112:120],"little");new_gen=int.from_bytes(after[112:120],"little")
            assert new_gen==old_gen+1
            origin=int.from_bytes(before[40:48],"little");rto=int.from_bytes(before[56:64],"little")
            required=1+(rto*1193182+58975)//58976
            assert epoch-origin>=required
            prepared.append(dict(timer_call=index+1,epoch=epoch,origin=origin,elapsed_epochs=epoch-origin,
                                 required_epochs=required,rto_seconds=rto,old_generation=old_gen,new_generation=new_gen,
                                 bytes=len(wire),wire_sha256=sha(wire)))
        timer_receipts.append(dict(index=index+1,operation=op,epoch=epoch,result=wanted,rx_owner_index=rx_count,
                                   completion_ticket=[generation,una,nxt],header=item["header"],
                                   before_hex=before.hex(),after_hex=after.hex(),owner_sha256=sha(item["owner"])))
        last=after
    assert rx_count==len(selected_frames)
    tx_rows=records_tx((directory/"all-tx.bin").read_bytes())
    assert [item["wire"] for item in tx_rows]==original["hepta"][0]
    tx_receipts=[];tracked_calls=[];original_rx=[]
    for index,item in enumerate(tx_rows):
        h=item["header"]
        magic,number,rx_index,slot,tracked,generation,packed,tdh,tdt,address,command,status,has_rx,length,issued,done=h
        assert magic==0x3658544c and number==index+1 and slot==index%16
        assert tracked in (0,1) and has_rx in (0,1) and tdh==tdt==(slot+1)%16
        assert address==0x40a000+2048*slot and command==0x0b000000|length and status==1
        assert item["owner"]==owners[rx_index+has_rx]
        assert issued>=1 and item["before"]==timer_rows[issued-1]["after"]
        assert done==issued+tracked and item["after"]==timer_rows[done-1]["after"]
        fields=support.tcp_fields(item["wire"])
        has_sequence=fields is not None and fields["payload_bytes"]+bool(fields["flags"]&2)+bool(fields["flags"]&1)>0
        assert tracked==int(has_sequence)
        if has_rx:
            expected=protocol[rx_index]
            assert length==expected["result"] and item["wire"]==expected["wire"]
            original_rx.append(rx_index)
            assert struct.unpack_from("<Q",item["before"])[0]==timer.ACK_SYNC
        else:
            assert tracked and struct.unpack_from("<Q",item["before"])[0]==timer.POLL
            assert item["wire"]==timer_rows[issued-1]["wire"]
        if tracked:
            ticket=timer.ticket(item["before"])
            assert (generation,packed&0xffffffff,packed>>32)==ticket
            completion=timer_rows[done-1]
            assert struct.unpack_from("<Q",completion["before"])[0]==timer.TX_DONE
            assert struct.unpack_from("<QII",completion["before"],16)==ticket
            assert completion["header"][2:]==(slot,tdh,tdt,command,status,number)
            assert fields["seq"]==ticket[1]
            span=fields["payload_bytes"]+bool(fields["flags"]&2)+bool(fields["flags"]&1)
            assert (fields["seq"]+span)&0xffffffff==ticket[2]
            tracked_calls.append(done)
        else:
            assert generation==packed==0 and item["before"]==item["after"]
        tx_receipts.append(dict(tx=number,rx_index=rx_index,slot=slot,tracked=bool(tracked),generation=generation,
                                una=packed&0xffffffff,nxt=packed>>32,has_rx=bool(has_rx),issued_call=issued,done_call=done,
                                bytes=length,descriptor_dd=status,command=command,wire_sha256=sha(item["wire"])))
    assert original_rx==[i for i,item in enumerate(protocol) if item["wire"]]
    assert tracked_calls==[i+1 for i,item in enumerate(timer_rows) if struct.unpack_from("<Q",item["before"])[0]==timer.TX_DONE]
    assert len(prepared)==sum(not item["has_rx"] for item in tx_receipts)
    clock,diagnostic,dma=inspect_clock(directory,binding,timer_rows)
    assert diagnostic[28:32]==(len(selected_frames)%16,(len(selected_frames)-1)%16,len(tx_rows)%16,len(tx_rows)%16)
    assert all(dma[slot*16+8:slot*16+16]==bytes(8) for slot in range(16))
    assert row["serial"][10:-1].count("d")==len(selected_frames) and row["serial"][10:-1].count("t")==len(tx_rows)
    hepta_actions=[action for action in actions if action["direction"]=="hepta"]
    causes=[]
    targets=[drops[0]] if row["scenario"]=="syn-loss" else drops
    for dropped in targets:
        original_tx=tx_receipts[dropped["index"]]
        assert original_tx["has_rx"] and original_tx["tracked"]
        recovered=[]
        for candidate in tx_receipts[dropped["index"]+1:]:
            event=hepta_actions[candidate["tx"]-1]
            if (candidate["has_rx"] or not candidate["tracked"] or event["action"]!="forward"
                    or (candidate["una"],candidate["nxt"])!=(original_tx["una"],original_tx["nxt"])):
                continue
            assert candidate["generation"]>original_tx["generation"]
            earlier_delivery=[prior for prior in tx_receipts[dropped["index"]+1:candidate["tx"]-1]
                if prior["tracked"] and (prior["una"],prior["nxt"])==(candidate["una"],candidate["nxt"])
                and hepta_actions[prior["tx"]-1]["action"]=="forward"]
            assert not earlier_delivery,"a prior RX-driven delivery could explain the later ACK"
            earlier_ack=[ack for ack in actions if ack["direction"]=="linux"
                and dropped["order"]<ack["order"]<event["order"] and ack["fields"]
                and ack["fields"]["flags"]&16 and ack["fields"]["ack"]==candidate["nxt"]
                and ack["fields"]["dport"]==7]
            assert not earlier_ack,"the dropped interval was already acknowledged before the automatic retry"
            matching=[ack for ack in actions if ack["direction"]=="linux" and ack["order"]>event["order"]
                and ack["action"]=="forward" and ack["fields"] and ack["fields"]["flags"]&16
                and ack["fields"]["ack"]==candidate["nxt"] and ack["fields"]["dport"]==7]
            for ack in matching:
                frame=bytes.fromhex(ack["frame_hex"])
                before_frames=[bytes.fromhex(action["frame_hex"]) for action in actions[:ack["order"]+1]
                               if action["direction"]=="linux" and action["action"]=="forward" and selected(bytes.fromhex(action["frame_hex"]))]
                owner_index=len(before_frames)
                assert before_frames[-1]==frame
                if (peer.tcp.get(owners[owner_index-1],12)!=candidate["una"]
                        or peer.tcp.get(owners[owner_index],12)!=candidate["nxt"]):continue
                expired=next(item for item in prepared if item["timer_call"]==candidate["issued_call"])
                recovered.append(dict(drop_order=dropped["order"],drop_tx=original_tx["tx"],drop_sha256=dropped["sha256"],
                    automatic_tx=candidate["tx"],new_generation=candidate["generation"],native_poll=expired,
                    dd_verified=True,linux_ack_order=ack["order"],linux_ack_sha256=ack["sha256"],owner_ack_index=owner_index,
                    acknowledged_nxt=candidate["nxt"],first_forwarded_flight_after_drop=True,
                    no_prior_ack_for_interval=True,ack_actually_advanced_owner=True))
                break
            if recovered:break
        assert recovered,("loss recovered without attributable native timeout",dropped["reasons"])
        causes.extend(recovered)
    pci=irq.observe_pci(directory/"pci.bin",0);mcast=irq.observe_mcast(directory/"mcast.bin")
    assert pci["mismatches"]==0 and mcast["all_match"]
    assert any(not item["tracked"] for item in tx_receipts),"NDP/stateless DD routing missing"
    row.update(status="PASS",linux_observations=observations,selected_rx=len(selected_frames),all_tx=len(tx_rows),
        tracked_tx=sum(item["tracked"] for item in tx_receipts),stateless_or_ack_tx=sum(not item["tracked"] for item in tx_receipts),
        automatic_retransmissions=len(prepared),timer_calls=len(timer_rows),timer_records=timer_receipts,
        tx_records=tx_receipts,clock=clock,loss_causality=causes,pci=pci,multicast=mcast,
        complete_native_owner_oracle=True,complete_native_timer_oracle=True,complete_original_wire_oracle=True,
        linux_socket_success=True,native_closed_after_descriptor_release=True)


def dependencies():
    paths={Path(__file__).resolve(),support.BOOT,support.OBSERVER,support.CHANGES,device.BOOT,device.OBSERVER,
           peer.INIT,peer.device.ADAPTER,peer.ndp.PCI_OBSERVER,peer.ndp.MCAST_OBSERVER,support.LINKER,
           ROOT/"Makefile",ROOT/".github/workflows/net-tcp6-linux-retransmit.yml",
           ROOT/"compatibility/hia-kernel-rf-toolchain-lock.json",ROOT/"compatibility/hia-toolchain-lock.json"}
    paths.update(path for path,names in support.SUBJECTS.values())
    for relative in ("tools/net_tcp6_retransmit_linux.mk","docs/native-tcp6-linux-retransmit.md"):
        path=ROOT/relative
        if path.is_file():paths.add(path)
    for module in tuple(sys.modules.values()):
        name=getattr(module,"__file__",None)
        if name:
            path=Path(name).resolve()
            if path.is_file() and path.is_relative_to(ROOT) and not path.is_relative_to(ROOT/"build"):paths.add(path)
    return paths


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel-build",type=Path,required=True);parser.add_argument("--qemu",type=Path,required=True)
    parser.add_argument("--qemu-binary",type=Path,required=True);parser.add_argument("--core-compiler",type=Path,required=True)
    parser.add_argument("--kernel-rf-compiler-dir",type=Path,required=True);parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--board",choices=("pc","q35"));parser.add_argument("--scenario",choices=support.SCENARIOS)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    paths=dependencies();frozen={str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in sorted(paths)}
    snapshots=out/"inputs"
    for path in paths:
        target=snapshots/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
    report=dict(schema="heptakernel.native-tcp6-linux-retransmission.v1",status="FAIL",full_linux_acceptance="HOLD",
        hepta_socket_syscall_abi=False,nic_completion_polling=True,real_pit_irq=True,linux_real_socket_peer=True,
        explicit_original_packet_drops=True,host_packet_synthesis=False,host_packet_throttling=False,
        host_timeout_computation=False,arbitrary_boot_traffic_qualified=False,linux_starts_after_native_ready=True,
        delayed_dd_ack_race_qualified=False,source_inputs=frozen,runs=[])
    def save():(out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    try:
        kernel=args.kernel_build/"arch/x86/boot/bzImage";config=args.kernel_build/".config"
        assert sha(kernel.read_bytes())==linux_boundary.KERNEL_SHA and sha(config.read_bytes())==linux_boundary.CONFIG_SHA
        assert sha(args.qemu_binary.read_bytes())==peer.linux.QEMU_SHA256 and sha(args.core_compiler.read_bytes())==CORE_SHA
        report["compiler"]=irq.validate_compiler(args.kernel_rf_compiler_dir)
        report["tools"]=tools_identity(args.qemu,args.qemu_binary)
        report["executables"]={str(path.resolve()):sha(path.read_bytes()) for path in (kernel,config,args.qemu,args.qemu_binary,args.core_compiler)}
        report["inheritance"]=support.inherited()
        image,binding=support.build(out/"hepta-image",args.core_compiler,args.kernel_rf_compiler_dir);report["hepta_image"]=binding
        initrd,report["linux_init"]=peer.build_init(out)
        for scenario in ([args.scenario] if args.scenario else support.SCENARIOS):
            for board in ([args.board] if args.board else ("pc","q35")):
                row=dict(status="FAIL",scenario=scenario,board=board);report["runs"].append(row);save()
                directory=out/(scenario+"-"+board)
                try:
                    row.update(support.capture_pair(args.qemu,image,kernel,initrd,board,scenario,directory))
                    inspect(directory,row,binding)
                except Exception as error:row["error"]=repr(error)
                save();print(json.dumps({key:row.get(key) for key in ("scenario","board","status","exits","automatic_retransmissions","error")}),flush=True)
        assert {str(path.relative_to(ROOT)):sha(path.read_bytes()) for path in paths}==frozen
        assert all(sha(Path(path).read_bytes())==digest for path,digest in report["executables"].items())
        assert report["tools"]==tools_identity(args.qemu,args.qemu_binary)
        report["inputs_reread_unchanged"]=True
        assert all(row["status"]=="PASS" for row in report["runs"])
        report["status"]="PASS"
    except Exception as error:report["error"]=repr(error)
    finally:save()
    return 0 if report["status"]=="PASS" else 1


if __name__=="__main__":raise SystemExit(main())
