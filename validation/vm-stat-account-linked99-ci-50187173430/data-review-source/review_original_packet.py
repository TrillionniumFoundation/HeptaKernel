"""Complete saved-byte gzip/USTAR and ZIP cross-copy review; no archive execution."""
import base64
import hashlib
import json
from pathlib import Path, PurePosixPath
import zipfile
import zlib

ROOT = Path('/tmp/heptakernel-8180-vm-linked99-recovery')
PREFIX = '__w/_temp/heptakernel-vm-stat-account-linked99-graph/'
LIMIT = 128 * 1024 * 1024
MEMBER = 64 * 1024 * 1024

def need(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(),
            'git_blob': hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()}

def name_checked(name):
    p = PurePosixPath(name)
    need(name and name.isascii() and not p.is_absolute() and p.as_posix() == name, 'canonical member path')
    need('\\' not in name and ':' not in name and all(v not in ('', '.', '..') for v in name.split('/')), 'safe member path')
    need(all(32 <= ord(c) < 127 for c in name), 'ordinary member characters')
    return name

def cstr(raw):
    value, sep, rest = raw.partition(b'\0')
    need(not sep or not any(rest), 'zero terminated USTAR text')
    return value.decode('ascii')

def octal(raw):
    s = raw.strip(b'\0 ')
    need(all(48 <= c <= 55 for c in s), 'ordinary octal USTAR field')
    return int(s or b'0', 8)

def unpack(raw):
    d = zlib.decompressobj(31)
    data = d.decompress(raw, LIMIT + 1)
    need(len(data) <= LIMIT and not d.unconsumed_tail and d.eof and not d.unused_data, 'one bounded complete gzip with checked CRC/ISIZE')
    need(len(data) % 512 == 0, 'complete TAR blocks')
    out = {}
    cursor = 0
    while cursor + 512 <= len(data):
        header = data[cursor:cursor+512]
        if header == b'\0' * 512:
            need(cursor + 1024 <= len(data) and not any(data[cursor:]), 'two EOF blocks and complete zero TAR tail')
            break
        need(header[257:263] == b'ustar\0' and header[263:265] == b'00', 'original USTAR format')
        need(octal(header[148:156]) == sum(header[:148]) + 8*32 + sum(header[156:]), 'whole header checksum')
        need(header[156:157] in (b'0', b'\0') and not any(header[157:257]), 'only ordinary files, no link targets')
        prefix = cstr(header[345:500]); name = cstr(header[:100])
        name = name_checked(prefix + '/' + name if prefix else name)
        need(name not in out, 'unique complete TAR names')
        size = octal(header[124:136]); mode = octal(header[100:108])
        need(size <= MEMBER and mode in (0o600, 0o500), 'original file size and modes')
        begin = cursor + 512; end = begin + size; following = begin + ((size + 511)//512)*512
        need(following <= len(data) and not any(data[end:following]), 'whole member and zero padding')
        payload = data[begin:end]
        out[name] = {'bytes_raw': payload, 'mode': mode, **identity(payload)}
        need(len(out) <= 96, 'original96-member archive bound')
        cursor = following
    else:
        raise ValueError('missing TAR EOF')
    return out, len(data)

def member_meta(row):
    return {k: row[k] for k in ('bytes', 'sha256', 'git_blob', 'mode')}

def main():
    custody = json.loads((ROOT / 'complete-zip-custody.json').read_bytes())
    need(identity((ROOT / 'complete-zip-custody.json').read_bytes())['git_blob'] == '22f070281bc3b557791f126f8d6d0fe145747818', 'fixed original ZIP custody')
    zip_rows = {r['path']: r for r in custody['members']}
    gz = (ROOT / 'original-packet/evidence.tar.gz').read_bytes()
    manifest_raw = (ROOT / 'original-packet/archive-manifest.json').read_bytes()
    manifest = json.loads(manifest_raw)
    need(identity(gz) == manifest['archive'] and manifest['all_regular_members_whole_byte_readback'] is True, 'whole original archive identity')
    outer, tar_bytes = unpack(gz)
    need(len(outer) == 53 and {n: member_meta(v) for n, v in outer.items()} == manifest['members'], 'all original53 outer members and modes')
    zip_matches = 0
    for name, row in outer.items():
        old = zip_rows.get(PREFIX + 'packet/' + name)
        if name == 'report.json':
            need(old is None, 'historical pre-export parent raw copy removed by original failure cleanup')
        else:
            need(old is not None and all(old[k] == row[k] for k in ('bytes', 'sha256', 'git_blob', 'mode')), 'complete outer member equals original ZIP packet copy')
            zip_matches += 1
    parent = json.loads(outer['report.json']['bytes_raw'])
    need(parent['status'] == 'LOCAL_STATIC_LINK_CHECKS_PASS' and parent['remote_artifact_custody_complete'] is False, 'original historical pre-export receipt')
    need(parent['actual_original_static_linker_calls'] == 1 and parent['runtime_activation'] is False, 'original historical scope')
    (ROOT / 'historical-pre-export-parent.json').write_bytes(outer['report.json']['bytes_raw'])
    nodes = []
    def visit(label, raw, members=None, depth=0):
        need(depth <= 6, 'bounded archive nesting')
        if members is None:
            members, plain = unpack(raw)
        else:
            plain = tar_bytes
        child_rows = []
        for name, row in members.items():
            if name.endswith('.tar.gz'):
                child = row['bytes_raw']
            elif name.endswith('.tar.gz.b64'):
                encoded = row['bytes_raw']; text = encoded[:-1] if encoded.endswith(b'\n') else encoded
                child = base64.b64decode(text, validate=True)
                need(base64.b64encode(child) == text, 'complete canonical original base64 archive')
            else:
                continue
            nested, nested_plain = unpack(child)
            sibling_name = name.rsplit('/', 1)[0] + '/archive-manifest.json'
            sibling = members.get(sibling_name)
            if sibling is not None:
                m = json.loads(sibling['bytes_raw'])
                need(m['archive'] == identity(child) and m['members'] == {k: member_meta(v) for k,v in nested.items()}, 'whole nested archive/manifest relation')
            child_rows.append({'path': name, 'archive': identity(child), 'raw_TAR_bytes': nested_plain, 'members': len(nested), 'paired_manifest_checked': sibling is not None})
            visit(label + '::' + name, child, None, depth+1)
        nodes.append({'label': label, 'archive': identity(raw), 'members': len(members), 'raw_TAR_bytes': plain,
                      'member_identities': {name: member_meta(row) for name,row in members.items()}, 'nested_archives': child_rows})
    visit('original-evidence.tar.gz', gz, outer)
    group_labels = ['environment','restored-parent-a','restored-parent-b','restored-other','graph-objects-a','graph-objects-b','graph-other']
    group_matches = []
    retained = ROOT / 'original-graph-transport'; retained.mkdir(mode=0o700)
    for label in group_labels:
        member = outer[label+'/evidence.tar.gz']; inner, _ = unpack(member['bytes_raw'])
        for name, row in inner.items():
            old = zip_rows.get(PREFIX+'run/'+name)
            need(old is not None and all(old[k] == row[k] for k in ('bytes','sha256','git_blob','mode')), 'all original group members match original run files')
        group_matches.append({'label':label,'members':len(inner),'payload_bytes':sum(v['bytes'] for v in inner.values())})
        if label.startswith('graph-'):
            (retained/(label+'.tar.gz')).write_bytes(member['bytes_raw'])
            (retained/(label+'-manifest.json')).write_bytes(outer[label+'/archive-manifest.json']['bytes_raw'])
    need(sum(row['members'] for row in group_matches) == 356, 'complete356 original raw packing duplicates')
    report = {'schema':'heptakernel.linked99-complete-original-packet-custody.v1',
              'status':'COMPLETE_ORIGINAL_PACKET_BYTES_PASS_PARENT_CI_FAILURE_RETAINED',
              'artifact_id':17179078862,'original_CI_conclusion':'failure','ZIP_custody':identity((ROOT/'complete-zip-custody.json').read_bytes()),
              'original_archive':identity(gz),'original_manifest':identity(manifest_raw),'original_outer_members':53,
              'whole_outer_ZIP_copy_matches':zip_matches,'historical_pre_export_parent':identity(outer['report.json']['bytes_raw']),
              'historical_pre_export_status':parent['status'],'historical_parent_promoted_to_CI_success':False,
              'archive_nodes':nodes,'archive_node_count':len(nodes),'all_original_group_to_run_copies':group_matches,
              'duplicate_group_files':356,'duplicate_group_payload_bytes':sum(r['payload_bytes'] for r in group_matches),
              'all_original_gzip_CRC_EOF_TAR_checksums_paths_modes_and_member_bytes_checked':True,
              'original_graph_report':identity((ROOT/'original-graph/report.json').read_bytes()),
              'new_compiler_linker_Inspector_Analyzer_native_calls':0,'archived_code_executed':False,
              'runtime_activation':False,'full_linux_acceptance':'HOLD'}
    (ROOT/'complete-packet-custody.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ('status','archive_node_count','original_outer_members','whole_outer_ZIP_copy_matches','duplicate_group_files','duplicate_group_payload_bytes')}))

if __name__ == '__main__':
    main()
