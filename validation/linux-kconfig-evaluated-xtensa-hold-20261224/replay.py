#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline replay of genuine cross-compiler Kconfig saved evidence bytes."""
from pathlib import Path
import json
import io
import re
import sys
import tarfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import linux_kconfig_evaluated as fixed
import linux_kconfig_evaluated_cross as cross

HERE = Path(__file__).resolve().parent


def require(ok, message):
    if not ok:
        raise ValueError(message)


def probe(data, base, expected):
    for name, key in [('probe.o', 'compiled_sha256'), ('linked.o', 'linked_sha256')]:
        raw = data[base + '/' + name]
        require(fixed.digest(raw) == expected[key], 'target ELF raw hash')
        require(cross.elf_identity(raw) == (expected['elf_machine'], 2 if expected['bits'] == 64 else 1,
                                           2 if expected['endian'] == 'big' else 1, 1), 'actual target ELF identity')


def replay(directory=HERE):
    manifest = json.loads((directory/'member-sha256.json').read_bytes())
    summary = json.loads((directory/'summary.json').read_bytes())
    parts=[]
    for row in manifest['parts']:
        raw=(directory/row['path']).read_bytes()
        require(len(raw)==row['bytes'] and fixed.digest(raw)==row['sha256'],'archive part hash')
        parts.append(raw)
    archive=b''.join(parts)
    require(fixed.digest(archive) == manifest['archive_sha256'] == summary['archive_sha256'], 'archive identity')
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as t:
        members = t.getmembers()
        require(all(m.isfile() for m in members) and len(members) == len({m.name for m in members}), 'member shape')
        data = {m.name: t.extractfile(m).read() for m in members}
    require(set(data) == set(manifest['members']), 'member roster')
    for path, raw in data.items():
        require(fixed.digest(raw) == manifest['members'][path], 'member hash ' + path)
    total = 0
    for arch in summary['observed_hold_arches']:
        require(arch in cross.ARCH, 'unsupported architecture')
        report = json.loads(data[arch+'/report.json'])
        source = json.loads(data['materialized-source.json'])
        require(report['linux_commit'] == fixed.COMMIT and report['linux_root_tree'] == fixed.TREE, 'source identity')
        require(not report['inventory_complete'] and not report['full_rewrite_complete'], 'scope cannot close')
        require(report['status'] == 'PARTIAL_EVALUATED_XTENSA_CORE_HOLD', 'scope status')
        require(report['requested_arch'] == arch and report['architecture_directory_covered'] == cross.source_arch(arch), 'arch identity')
        require(report['upstream_testconfig']['collected'] == report['upstream_testconfig']['passed'] == 21, 'original oracle denominator')
        require(len(source['rows']) == source['materialized_leaves'] == report['materialized_leaves'], 'source roster')
        require(source['kconfig_candidates'] == 1942 == report['kconfig_candidate_paths_materialized'], 'lexical scope')
        require(fixed.digest(fixed.json_bytes(source['rows'])) == source['materialized_sha256'] == report['source_materialized_sha256'], 'source identity binding')
        index = {x['path']: x['oid'] for x in source['rows']}
        require(len(index) == len(source['rows']), 'duplicate source')
        prefix, triple, machine, cls, symbol, _ = cross.ARCH[arch]
        tp = report['target_toolchain']['default_elf_probe']
        require(tp['elf_machine'] == machine and tp['bits'] == (64 if cls == 2 else 32) and tp['dumpmachine'] == triple, 'target identity')
        require(report['original_defconfig_generated_target']==(arch in cross.GENERATED_DEFCONFIGS),'generated target identity')
        require(report['original_defconfig_target']==cross.ARCH[arch][5],'default target')
        require(all(index[p]==oid for p,oid in report['original_defconfig_input_blobs'].items()),'original defconfig input pin')
        probe(data, arch+'/default-probe', tp)
        require([x['profile'] for x in report['results']] == list(fixed.PROFILES), 'profile roster')
        for x in report['results']:
            base=arch+'/'+x['profile']+'/'
            dot,auto,cmd = (data[base+'initial/'+name] for name in ('config','auto.conf','auto.conf.cmd.normalized'))
            for name,raw,key in [('config',dot,'config_sha256'),('auto.conf',auto,'auto_conf_sha256')]:
                require(raw==data[base+'cold/'+name] and fixed.digest(raw)==x[key]==x['cold_'+key], 'raw cold profile equality')
            require(cmd==data[base+'cold/auto.conf.cmd.normalized'] and x['dependency_cmd_sha256']==x['cold_dependency_cmd_sha256'], 'cold dependency binding')
            require(b'ifneq "$(srctree)" "<LINUX>"' in cmd.splitlines(), 'normalized srctree guard')
            for k,v in [('ARCH',arch),('CC',prefix+'gcc'),('LD',prefix+'ld')]:
                require(f'ifneq "$({k})" "{v}"'.encode() in cmd.splitlines(), 'ARCH/tool binding')
            dotmap,automap=fixed.parse_dotconfig(dot),fixed.parse_autoconf(auto)
            require(dotmap.get(symbol)=='y' and {k:v for k,v in dotmap.items() if v is not None}==automap, 'target symbol map')
            require((64 if dotmap.get('CONFIG_64BIT')=='y' else 32)==x['resolved_bits'], 'resolved bit width')
            require(('big' if dotmap.get('CONFIG_CPU_BIG_ENDIAN')=='y' else 'little')==x['resolved_endian'], 'resolved byte order')
            dep=cross.dependencies(cmd,arch)
            bound=[{'path':p,'oid':index[p]} for p in dep]
            require(fixed.json_bytes(bound)==data[base+'evaluated-dependencies.json'] and fixed.digest(fixed.json_bytes(bound))==x['dependencies_sha256'], 'dependency rows')
            require(fixed.json_bytes(dotmap)==data[base+'resolved-map.json'] and fixed.digest(fixed.json_bytes(dotmap))==x['resolved_map_sha256'], 'symbol rows')
            counts={'serialized_symbols':len(dotmap),'active_assignments':len(automap),'explicit_unset':sum(v is None for v in dotmap.values()),'y':sum(v=='y' for v in automap.values()),'m':sum(v=='m' for v in automap.values()),'parsed_include_files':len(dep)}
            require(counts==x['counts'], 'profile counts')
            tp=x['actual_target_elf_probe']
            expected_machine=93 if arch=='arc' and x.get('resolved_isa')=='arcompact' else machine
            if arch=='arc':
                require(tp['isa']==x['resolved_isa'],'ARC ISA target proof')
            require(tp['elf_machine']==expected_machine and tp['dumpmachine']==triple and tp['bits']==x['resolved_bits'] and tp['endian']==x['resolved_endian'], 'profile target ELF')
            if x['profile']=='defconfig' and arch in cross.GENERATED_DEFCONFIGS:
                log=data[base+'logs/defconfig.log.normalized'].decode()
                actual=[]
                for line in log.splitlines():
                    b=re.fullmatch(r'Using <LINUX>/(.+) as base',line);f=re.fullmatch(r'Merging <LINUX>/(.+)',line)
                    if b or f:
                        path=(b or f).group(1);actual.append({'role':'base' if b else 'merge','path':path,'oid':index[path]})
                require(actual==x['observed_original_defconfig_merges'],'generated defconfig actual merge rows')
                require(data[f'prior/{arch}/r2-actual-config']==dot,'prior actual generated config matches final')
            q=tp['xtensa_core_qualification']
            require(q['resolved_variant']==dotmap['CONFIG_XTENSA_VARIANT_NAME']=='fsf','resolved original core')
            require(q['overlap_macro_count']==40 and len(q['conflicts'])==16 and q['exact_core_match'] is False,'explicit core mismatch HOLD')
            require(fixed.blob(data['source/'+q['core_header_path']])==q['core_header_blob']==index[q['core_header_path']],'pinned exact core header')
            raw=data[base+'target-probe/compiler-macros.txt']
            require(fixed.digest(raw)==q['compiler_macros_sha256'],'actual core macros')
            require(any(z['name']=='HAVE_MUL32' and z['kernel']=='0' and z['compiler']=='1' for z in q['conflicts']),'strong ISA contradiction')
            probe(data, base+'target-probe', tp)
            total += 1
    require(total==3*len(summary['observed_hold_arches']), 'total profile count')
    source=json.loads(data['materialized-source.json']);idx={r['path']:r['oid'] for r in source['rows']}
    require(fixed.blob(data['source/elf-em.h'])==idx['include/uapi/linux/elf-em.h'],'original ELF identity source')
    for version in ['xtensa','xtensa-8.5']:
        require(b'mull\t' in data['independent-compiler/'+version+'/compiler-mul-probe.s'],'real compiler emits unavailable MULL')
        for ins in ('mull','s32c1i','sext'):
            require(data['independent-compiler/'+version+'/asm-'+ins+'.exit']==b'0\n','actual incompatible assembler probe')
    print(json.dumps({'status':'PASS_OFFLINE_PRESERVED_XTENSA_HOLD_PROFILE_BYTES','profiles':total,'members':len(data),'full_rewrite_complete':False}))


if __name__=='__main__':
    replay(Path(sys.argv[1]) if len(sys.argv)==2 else HERE)
