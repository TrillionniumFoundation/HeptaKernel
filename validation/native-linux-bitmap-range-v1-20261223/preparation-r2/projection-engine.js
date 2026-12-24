(function projectJSON(raw, options, H) {
    function require(ok, message) { if (!ok) throw Error(message); }
    let index = 0;
    function space() { while (index < raw.length && /\s/.test(raw[index])) index++; }
    function string() {
        const start = index;
        require(raw[index++] === '"', "string start");
        while (index < raw.length) {
            const char = raw[index++];
            if (char === "\\") { require(index < raw.length, "escape"); index++; }
            else if (char === '"') {
                const token = raw.slice(start, index);
                return { type: "string", start, end: index, value: JSON.parse(token) };
            }
        }
        throw Error("unterminated JSON string");
    }
    function value(path) {
        space();
        const start = index;
        if (raw[index] === '"') return { ...string(), path };
        if (raw[index] === "{") {
            index++; space(); const entries = [];
            if (raw[index] !== "}") while (true) {
                space(); const key = string(); space(); require(raw[index++] === ":", "object colon");
                const child = value(path.concat(key.value)); entries.push({ key, child }); space();
                if (raw[index] === "}") break;
                require(raw[index++] === ",", "object comma");
            }
            require(raw[index++] === "}", "object close");
            return { type: "object", start, end: index, entries, path };
        }
        if (raw[index] === "[") {
            index++; space(); const items = [];
            if (raw[index] !== "]") while (true) {
                items.push(value(path.concat(items.length))); space();
                if (raw[index] === "]") break;
                require(raw[index++] === ",", "array comma");
            }
            require(raw[index++] === "]", "array close");
            return { type: "array", start, end: index, items, path };
        }
        const token = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(raw.slice(index));
        require(token !== null, "JSON primitive");
        index += token[0].length;
        return { type: /^[tfn]/.test(token[0]) ? "literal" : "number", start, end: index, path };
    }
    const tree = value([]); space(); require(index === raw.length && tree.type === "object", "complete root object");
    const changes = [], withheld = [], originalNumbers = [], keptNumbers = [];
    function tokenIdentity(text) { const pin = H.identity(text); return { bytes: pin.bytes, sha256: pin.sha256, git_blob: pin.git_blob }; }
    function stringChange(node) {
        let replacement = node.value;
        for (const row of options.prefix_map) replacement = replacement.split(row.original).join(row.alias);
        if (replacement !== node.value) changes.push({ start: node.start, end: node.end,
            text: JSON.stringify(replacement), kind: "private-path-string" });
    }
    function traverse(node, suppressed) {
        const blocked = !suppressed && options.withheld_paths.some(path => JSON.stringify(path) === JSON.stringify(node.path));
        if (blocked) {
            const original = raw.slice(node.start, node.end);
            const descriptor = { representation: "OPERATIONAL_NODE_WITHHELD_ORIGINAL_PRIVATE",
                original_fragment_identity: tokenIdentity(original), private_capture: options.private_capture };
            changes.push({ start: node.start, end: node.end, text: JSON.stringify(descriptor), kind: "withheld-operational-node" });
            withheld.push({ path: node.path, original_fragment_identity: tokenIdentity(original) });
        }
        const hidden = suppressed || blocked;
        if (node.type === "number") { originalNumbers.push(raw.slice(node.start, node.end)); if (!hidden) keptNumbers.push(raw.slice(node.start, node.end)); }
        if (node.type === "string" && !hidden) stringChange(node);
        if (node.type === "object") for (const entry of node.entries) {
            if (!hidden) stringChange(entry.key);
            traverse(entry.child, hidden);
        }
        if (node.type === "array") for (const item of node.items) traverse(item, hidden);
    }
    traverse(tree, false);
    changes.sort((a,b) => a.start-b.start);
    for (let i=1;i<changes.length;i++) require(changes[i-1].end <= changes[i].start, "nonoverlapping exact token changes");
    let output="", cursor=0;
    for (const change of changes) { output += raw.slice(cursor,change.start)+change.text; cursor=change.end; }
    output += raw.slice(cursor);
    const originalPin = tokenIdentity(raw);
    const annotation = { representation: "LABELLED_PUBLIC_PROJECTION_NOT_ORIGINAL_BYTES", original_identity: { ...originalPin, mode: options.original_mode },
        private_capture: options.private_capture, path_tokens_replaced: changes.filter(x=>x.kind==="private-path-string").length,
        operational_nodes_withheld: withheld, numeric_preservation: "Every original number token outside explicitly withheld operational nodes is copied lexically; no number is parsed and rewritten.",
        retained_original_numeric_tokens: keptNumbers.length, total_original_numeric_tokens: originalNumbers.length };
    const close = output.lastIndexOf("}");
    require(close >= 0 && output.slice(close+1).trim() === "", "final close");
    output = output.slice(0,close) + ',\n  "_publication_projection": ' + JSON.stringify(annotation,null,2) + "\n}" + output.slice(close+1);
    JSON.parse(output);
    return { projected_text: output, annotation, token_changes: changes.map(change => ({ kind: change.kind, start: change.start, end: change.end,
        original_token_identity: tokenIdentity(raw.slice(change.start,change.end)), projected_token_identity: tokenIdentity(change.text) })),
        original_numeric_tokens: originalNumbers.length, retained_numeric_tokens: keptNumbers.length };
})
