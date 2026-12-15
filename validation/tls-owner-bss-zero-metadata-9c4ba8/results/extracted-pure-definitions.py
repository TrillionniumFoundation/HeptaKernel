class ProofError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ProofError(message)


def bss_initial_zero(image, address, size):
    """Prove initial zero from PT_LOAD metadata, conditional on loader compliance.

    No file byte or live memory is read here. The caller separately binds both
    complete original images and their physical roots. Actual loading, mappings
    and absence of intervening writes remain runtime premises.
    """
    require(type(image['bits']) is int and image['bits'] in (32, 64) and
            type(image['kind']) is int and image['kind'] == 2,
            'BSS zero proof requires an original ELF32/ELF64 ET_EXEC image')
    limit = 1 << image['bits']
    require(type(address) is int and type(size) is int and
            0 <= address < address + size <= limit,
            'BSS zero target is empty, negative or outside the ELF address width')
    sections, segments = image['sections'], image['segments']
    require(type(sections) is dict and type(segments) is list and '.bss' in sections,
            'BSS zero proof lacks the complete parsed section/load inventory')
    bss = sections['.bss']
    fields = ('type', 'flags', 'address', 'size')
    require(type(bss) is dict and
            all(type(bss.get(name)) is int and 0 <= bss[name] < limit for name in fields) and
            bss['type'] == 8 and bss['flags'] == 3,
            'BSS zero source is not exactly allocated writable SHT_NOBITS')
    first, last = bss['address'], bss['address'] + bss['size']
    require(0 <= first < last <= limit and first <= address < address + size <= last,
            'complete BSS zero target is outside its bounded nonempty section')
    loads = []
    for row in segments:
        require(type(row) is dict and type(row.get('type')) is int,
                'BSS zero proof has an invalid program-header record')
        if row['type'] != 1:
            continue
        fields = ('flags', 'address', 'physical', 'file_bytes', 'memory_bytes')
        require(all(type(row.get(name)) is int and 0 <= row[name] < limit for name in fields),
                'BSS zero load fields are not bounded unsigned ELF integers')
        require(row['address'] == row['physical'] and
                0 <= row['file_bytes'] <= row['memory_bytes'] and
                row['physical'] + row['memory_bytes'] <= limit,
                'BSS zero load is not identity mapped or has invalid file/memory extents')
        loads.append(row)
    owners = [index for index, row in enumerate(loads)
              if row['physical'] <= first < last <= row['physical'] + row['memory_bytes']]
    require(len(owners) == 1, 'complete BSS has no unique identity-mapped load owner')
    owner_index = owners[0]
    owner = loads[owner_index]
    zero_first = owner['physical'] + owner['file_bytes']
    zero_last = owner['physical'] + owner['memory_bytes']
    require(owner['flags'] == 6 and
            zero_first <= first < last <= zero_last and
            zero_first <= address < address + size <= zero_last,
            'complete BSS and target are not entirely in the original RW non-executable zero tail')
    for index, row in enumerate(loads):
        if index != owner_index:
            require(row['physical'] + row['memory_bytes'] <= first or
                    last <= row['physical'],
                    'another PT_LOAD overlaps the complete BSS zero interval')
    for name, row in sections.items():
        fields = ('type', 'flags', 'address', 'size')
        require(type(row) is dict and
                all(type(row.get(field)) is int and 0 <= row[field] < limit for field in fields),
                'BSS zero proof has invalid allocated-section metadata')
        if row['flags'] & 2 and row['type'] != 8 and row['size']:
            lo, hi = row['address'], row['address'] + row['size']
            require(lo < hi <= limit and (hi <= first or last <= lo),
                    'allocated file-backed section overlaps the complete BSS zero interval: ' + name)
    return True
