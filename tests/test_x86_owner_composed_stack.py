#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the eighteen exact linked stacks and reject changes to copied proof inputs."""
import argparse
from pathlib import Path
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import check_x86_owner_composed_stack as stack


def controls(folder):
    report = stack.prove(folder)
    retained = report['profile'] == 'retained'
    gs = report['profile'] == 'gs' or retained
    dispatch = report['profile'] in ('dispatch', 'gs', 'retained')
    peaks = (7520, 12320, 12336) if dispatch else (7520, 9824, 9840)
    if gs:
        peaks = (7520, 13376, 13392)
    stack.require((report['bootstrap'], report['ordinary_irq'], report['diagnostic_irq']) ==
                  peaks, 'unexpected linked bound')
    terminal = report['profile'] in ('terminal', 'reuse', 'transition', 'pmm', 'discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained')
    fresh = report['fresh_work']
    if report['profile'] in ('reuse', 'transition', 'pmm', 'discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        stack.require((fresh['control_peak'], fresh['task_peak_including_retained_frame']) ==
                      (7392 if retained else 6048, 10704 if report['profile'] in ('pmm', 'discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained') else 4832), 'fresh work stack bound')
    else:
        stack.require(not fresh, 'unexpected fresh work')
    if report['profile'] in ('pmm', 'discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        stack.require(fresh['calls']['job']['hia_owner_pmm_page'] == 10544, 'page allocator bound')
    if report['profile'] in ('transition', 'pmm', 'discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        keys = ['hia_owner_irq_route', 'hia_owner_irq_enter', 'hia_owner_capture_commit', 'hia_owner_irq_return']
        if not dispatch:
            stack.require([report['irq_calls'][key] for key in keys] == [3248, 4848, 3888, 3424],
                          'unexpected IRQ transitions')
        stack.require(report['terminal_calls']['hia_owner_release_close'] ==
                      fresh['calls']['control']['hia_owner_release_close'] == 4000, 'lease closure')
    stack.require(report['terminal_peak'] == (5760 if terminal else 0), 'terminal stack bound')
    providers = list(stack.PROVIDERS)[:report['bound_providers']]
    if report['profile'] in ('discovery', 'context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        providers = list(stack.DISCOVERY_PROVIDERS)
        keys = ('hia_owner_map_prepare', 'hia_owner_map_decode', 'hia_owner_map_init')
        stack.require([fresh['calls']['job'][k] for k in keys] == [4688 if report['profile'] in ('registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained') else 4672, 5120, 9904], 'discovery bounds')
    if report['profile'] in ('context', 'registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        providers = list(stack.CONTEXT_PROVIDERS)
        initial = {'hia_owner_boot_prepare': 4704, 'hia_owner_lease_initialize': 7520,
                   'hia_owner_boot_commit': 4368}
        if report['profile'] in ('idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
            initial.update(hia_owner_idt_gate=4464, hia_owner_idt_publish=3616,
                           hia_owner_idt_load=1048, hia_owner_idt_gs=2336)
        if report['profile'] in ('apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
            initial.update(hia_owner_apic_snapshot=4192, hia_owner_mask_pic=968, hia_owner_apic_prepare=2992)
        stack.require(report['initial_calls'] == initial, 'initial context calls')
    if report['profile'] in ('registers', 'live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        providers = list(stack.REGISTER_PROVIDERS)
        keys = ('hia_owner_regs_build', 'hia_owner_regs_consume', 'hia_owner_regs_finish')
        stack.require([fresh['calls']['job'][k] for k in keys] == [6592, 6672, 6336], 'register page bounds')
    if report['profile'] in ('live', 'idt', 'apic', 'contract', 'result', 'quarantine', 'dispatch', 'gs', 'retained'):
        providers = list(stack.LIVE_PROVIDERS)
        stack.require((fresh['temporary_peak'], fresh['temporary_capacity']) == (2320, 3840),
                      'temporary stack bound')
        stack.require(fresh['calls']['temporary'] == {'hia_owner_live_check': 2320} and
                      fresh['calls']['job']['hia_owner_live_arm'] == 4192 and
                      fresh['calls']['job']['hia_owner_live_scrub'] == 5216, 'temporary call placement')
    if report['profile'] == 'idt':
        providers = list(stack.IDT_PROVIDERS)
    if report['profile'] == 'apic':
        providers = list(stack.APIC_PROVIDERS)
    if report['profile'] in ('contract', 'result', 'quarantine'):
        providers = list(stack.CONTRACT_PROVIDERS)
        stack.require(report['irq_calls']['hia_owner_irq_contract'] == 3616 and
                      fresh['calls']['job']['hia_owner_job_contract'] == 3472, 'frame selection bounds')
    if report['profile'] in ('result', 'quarantine'):
        providers = list(stack.RESULT_PROVIDERS)
        stack.require(report['irq_calls']['hia_owner_record_selected'] == 3392 and
                      report['irq_calls']['hia_owner_record_eoi'] == 3008, 'IRQ result bounds')
    if report['profile'] == 'quarantine':
        providers = list(stack.QUARANTINE_PROVIDERS)
        key = 'hia_owner_quarantine'
        stack.require(report['irq_calls'][key] == report['terminal_calls'][key] ==
                      fresh['calls']['job'][key] == fresh['calls']['control'][key] == 3472,
                      'quarantine call on each stack')
    if dispatch:
        providers = list(stack.GS_PROVIDERS if gs else stack.DISPATCH_PROVIDERS)
        stack.require(report['irq_calls'] == {'hia_owner_irq_dispatch': 13184 if gs else 12128, 'hia_owner_quarantine': 3472},
                      'composed dispatch bounds')
        if retained:
            providers = list(stack.RETAINED_PROVIDERS)
            stack.require(fresh['calls']['control']['hia_owner_retained_next'] == 7392 and
                          fresh['calls']['job']['hia_owner_retained_enter'] == 5616, 'retained dispatch bounds')
        else:
            stack.require(fresh['calls']['job']['hia_owner_job_contract'] == 3472, 'job contract bound')
        stack.require(report['terminal_calls']['hia_owner_quarantine'] ==
                      fresh['calls']['job']['hia_owner_quarantine'] ==
                      fresh['calls']['control']['hia_owner_quarantine'] == 3472, 'quarantine stack debt')
    names = ['caller.S', 'caller.o', 'guest.elf', 'guest32.elf'] + [n + '.o' for n in providers]
    base = stack.inspector.load_base(stack.ROOT)
    with tempfile.TemporaryDirectory() as raw:
        work = Path(raw)
        for name in names:
            shutil.copyfile(folder / name, work / name)
        for name in names:
            path = work / name
            original = path.read_bytes()
            altered = bytearray(original)
            if name == 'caller.S':
                at = 10
            else:
                section = '.text.boot' if name == 'caller.o' else '.text'
                text = base.elf(original)['sections'][section]
                at = text['offset'] + text['size'] // 2
            altered[at] ^= 1
            path.write_bytes(altered)
            try:
                stack.prove(work)
            except ValueError:
                pass
            else:
                raise ValueError('accepted changed ' + name)
            finally:
                path.write_bytes(original)
    return report['profile'], len(names)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folders', nargs='+', type=Path)
    args = parser.parse_args()
    for item in args.folders:
        print(controls(item.resolve()))
