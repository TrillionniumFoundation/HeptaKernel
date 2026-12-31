"""Pure supplied-value reference for the private RLIMIT_DATA/brk admission.

SOURCE_ONLY_UNEXECUTED. This module has no imports, file I/O, CLI, target calls,
or import-time checks. Its functions have not been run for this source delivery.

reference() accepts immutable byte values and full-u64 scalar/length values.
None is an abstract unavailable-payload marker, not a pointer or a NULL test.
A wrong declared shape can refuse before needing either payload. A required
unavailable/inconsistent payload raises ModelDomainError rather than inventing
a target return. Equality of bytes represents values, not real aliases, memory
permissions, access traces, atomic snapshots, current-task acquisition or locks.

Numeric basis: gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d,
include/linux/mm.h lines 4221-4233, blob dd09c438fa23ec8d3980ece2e8d833a3c5598f48.
Order basis: mm/mmap.c lines 130-159, blob 4bf26b0f1e6e36dc089cfa8abd90b015a943fd77.
Private state basis: disk_init_brk_plan.hepta blob
8e21f07008993d3a0522e86b69d9a23bc49e0f21. The original planner is not invoked.
Subject: disk_init_brk_data_rlimit_admission_v1.hepta blob
9af188602afce267a7dfb9418dcb4cc89de6ef26; ABI 58232df858fb88be82ed8dacc09f451a57bde34c.

The equations and predicates below are newly written Python expressions, not
a transcription engine or a call into HIA. All expected case results are
separate literal data. iter_cases() only decodes those data and never calls
reference(), check_data_rlimit(), or a source/candidate checker.
"""

U64_MAX = (1 << 64) - 1
STATE_BYTES = 64
CAPTURE_BYTES = 160
STATE_MAGIC = 3544415723411556680
CAPTURE_MAGIC = 3544408001328793928
PAGE_BYTES = 4096
ARENA_CAPACITY = 262144
TASK_LIMIT = 140737488351232
PID_MAX = 2147483647

PROCEED = 0
MINIMUM_REFUSED = 1
DATA_LIMIT_REFUSED = 2
EINVAL_U64 = 18446744073709551594
EIO_U64 = 18446744073709551611
EAGAIN_U64 = 18446744073709551605
ENOSPC_U64 = 18446744073709551588

RESULT_NAMES = {
    PROCEED: "PROCEED_TO_EXISTING_PLANNER",
    MINIMUM_REFUSED: "MINIMUM_REFUSED",
    DATA_LIMIT_REFUSED: "DATA_LIMIT_REFUSED",
    EINVAL_U64: "CAPTURE_SHAPE_OR_FORMAT_ERROR",
    EIO_U64: "INTEGRITY_ERROR",
    EAGAIN_U64: "STALE_BINDING",
}

CASE_SCHEMA = "heptakernel.disk-init-brk-data-rlimit-admission-v1.cases.v1"
PLAN_IDS = (
    "query-below-minimum",
    "minimum-minus-one",
    "exact-minimum",
    "limit-equality",
    "limit-plus-one-within-same-page",
    "limit-minus-one",
    "decreased-limit-shrink-still-checked",
    "infinity",
    "beyond-old-ceiling",
    "full-width-generation-readable",
    "wrong-captured-pid-zero",
    "wrong-captured-pid-above-intmax",
    "identity-or-generation-mismatch",
    "any-state-byte-mismatch",
    "invalid-existing-state",
    "capture-magic-or-version",
    "exact-shape-no-access",
    "readonly-alias",
)


class ModelDomainError(ValueError):
    """The supplied Python representation is outside this value model."""


def _u64(value, name):
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ModelDomainError(name + " must be an exact int in the u64 domain")
    return value


def _declared_length(payload, declared, name):
    if payload is not None and type(payload) is not bytes:
        raise ModelDomainError(name + " payload must be bytes or None")
    if declared is None:
        if payload is None:
            raise ModelDomainError(name + " unavailable payload needs an explicit length")
        declared = len(payload)
    return _u64(declared, name + " length")


def _resident(payload, width, name):
    if type(payload) is not bytes or len(payload) != width:
        raise ModelDomainError(name + " required payload is unavailable or inconsistent")
    return payload


def _word(payload, offset):
    return int.from_bytes(payload[offset:offset + 8], "little", signed=False)


def _canonical_state(words):
    magic, version, epoch, minimum, current, ceiling, start, end = words
    return (
        magic == STATE_MAGIC
        and version == 1
        and epoch != 0
        and start % PAGE_BYTES == 0
        and end % PAGE_BYTES == 0
        and start >= PAGE_BYTES
        and end > start
        and end <= TASK_LIMIT
        and end - start <= ARENA_CAPACITY
        and start <= minimum <= current <= ceiling <= end
    )


def check_data_rlimit(rlim_cur, requested, start_brk, end_data, start_data):
    """Original unsigned-LP64 relation; result is its full-u64 0/-ENOSPC carrier."""
    args = (rlim_cur, requested, start_brk, end_data, start_data)
    names = ("rlim_cur", "requested", "start_brk", "end_data", "start_data")
    for value, name in zip(args, names):
        _u64(value, name)
    if rlim_cur == U64_MAX:
        return 0
    used = (requested - start_brk + end_data - start_data) % (1 << 64)
    return ENOSPC_U64 if used > rlim_cur else 0


def classify_scalar(status):
    """Private translation, including the otherwise unreachable integrity branch."""
    _u64(status, "scalar status")
    if status == 0:
        return PROCEED
    if status == ENOSPC_U64:
        return DATA_LIMIT_REFUSED
    return EIO_U64


def _result(status, stage, state, capture, scalar_return=None, scalar_calls=0):
    return {
        "kind": "admission",
        "return_u64": status,
        "decision": RESULT_NAMES[status],
        "stage": stage,
        "modeled_scalar_calls": scalar_calls,
        "scalar_return_u64": scalar_return,
        "state_after": state,
        "capture_after": capture,
        "evidence_kind": "SUPPLIED_VALUE_MODEL_ONLY",
    }


def reference(state, capture, requested, *, state_length=None, capture_length=None):
    """Return a private value decision without modifying either immutable input.

    Python representation errors are ModelDomainError, not HIA errno values.
    The length scalars are validated as complete u64 values, never narrowed.
    Only lengths are inferred when omitted; there is no inferred task state.
    """
    _u64(requested, "requested")
    state_length = _declared_length(state, state_length, "state")
    capture_length = _declared_length(capture, capture_length, "capture")

    if state_length != STATE_BYTES or capture_length != CAPTURE_BYTES:
        return _result(EINVAL_U64, "shape", state, capture)

    state_value = _resident(state, STATE_BYTES, "state")
    words = tuple(_word(state_value, offset) for offset in range(0, STATE_BYTES, 8))
    if not _canonical_state(words):
        return _result(EIO_U64, "state", state, capture)

    capture_value = _resident(capture, CAPTURE_BYTES, "capture")
    magic, version, pid, incarnation, generation = (
        _word(capture_value, offset) for offset in (0, 8, 16, 24, 32)
    )
    if not (
        magic == CAPTURE_MAGIC
        and version == 1
        and 1 <= pid <= PID_MAX
        and incarnation != 0
        and generation != 0
    ):
        return _result(EINVAL_U64, "capture", state, capture)

    if (
        (pid, incarnation, generation)
        != tuple(_word(capture_value, offset) for offset in (40, 48, 56))
        or capture_value[96:160] != state_value
    ):
        return _result(EAGAIN_U64, "binding", state, capture)

    minimum = words[3]
    if requested < minimum:
        return _result(MINIMUM_REFUSED, "minimum", state, capture)

    rlim_cur, start_brk, end_data, start_data = (
        _word(capture_value, offset) for offset in (64, 72, 80, 88)
    )
    scalar = check_data_rlimit(rlim_cur, requested, start_brk, end_data, start_data)
    return _result(classify_scalar(scalar), "scalar", state, capture, scalar, 1)


def _decimal(value, name):
    if (
        type(value) is not str
        or not value
        or len(value) > 20
        or not value.isascii()
        or not value.isdecimal()
        or (len(value) > 1 and value[0] == "0")
    ):
        raise ModelDomainError(name + " must be a canonical decimal u64 string")
    return _u64(int(value), name)


def _edited_words(base, edits, count, name):
    if type(base) is not list or len(base) != count or type(edits) is not list:
        raise ModelDomainError(name + " word inventory is malformed")
    words = [_decimal(value, name) for value in base]
    seen = set()
    for edit in edits:
        if type(edit) is not list or len(edit) != 2:
            raise ModelDomainError(name + " edit must be [index, decimal value]")
        index, value = edit
        if type(index) is not int or not 0 <= index < count or index in seen:
            raise ModelDomainError(name + " edit index is invalid or repeated")
        seen.add(index)
        words[index] = _decimal(value, name)
    return b"".join(value.to_bytes(8, "little", signed=False) for value in words)


def _flag(value, name):
    if type(value) is not bool:
        raise ModelDomainError(name + " must be a bool")
    return value


def _expected(raw):
    if type(raw) is not dict:
        raise ModelDomainError("expected value must be a dict")
    if raw.get("kind") == "model-domain-error":
        if raw != {"kind": "model-domain-error", "error": "ModelDomainError"}:
            raise ModelDomainError("invalid model-domain-error expectation")
        return dict(raw)
    keys = {
        "kind", "return_u64", "decision", "stage", "modeled_scalar_calls",
        "scalar_return_u64", "views_preserved",
    }
    if set(raw) != keys or raw["kind"] != "admission":
        raise ModelDomainError("invalid admission expectation")
    result = dict(raw)
    result["return_u64"] = _decimal(raw["return_u64"], "expected return")
    count = raw["modeled_scalar_calls"]
    if type(count) is not int or count not in (0, 1):
        raise ModelDomainError("invalid modeled scalar count")
    scalar = raw["scalar_return_u64"]
    if count == 0:
        if scalar is not None:
            raise ModelDomainError("uncalled scalar cannot have a return")
    else:
        result["scalar_return_u64"] = _decimal(scalar, "expected scalar return")
    if type(raw["decision"]) is not str or type(raw["stage"]) is not str:
        raise ModelDomainError("expected decision/stage must be strings")
    if raw["views_preserved"] is not True:
        raise ModelDomainError("this readonly corpus requires value preservation")
    return result


def iter_cases(dataset):
    """Decode deterministic input recipes and literal expectations; run no model.

    Caller may load the JSON using a separately controlled stdlib reader.
    The returned layout metadata describes intended future native views only.
    The independent immutable bytes returned here prove no address aliasing.
    """
    if type(dataset) is not dict or dataset.get("schema") != CASE_SCHEMA:
        raise ModelDomainError("unexpected case schema")
    base = dataset.get("base")
    groups = dataset.get("families")
    if type(base) is not dict or type(groups) is not list:
        raise ModelDomainError("missing base or families")
    if tuple(group.get("plan_id") for group in groups) != PLAN_IDS:
        raise ModelDomainError("the exact eighteen ordered plan IDs are required")
    seen = set()
    allowed = {
        "id", "requested", "state_length", "capture_length",
        "state_word_edits", "capture_word_edits", "capture_tail_xor",
        "state_unavailable", "capture_unavailable", "expected", "layout", "notes",
    }
    for group in groups:
        vectors = group.get("vectors")
        if type(vectors) is not list or not vectors:
            raise ModelDomainError("each plan family needs explicit vectors")
        for vector in vectors:
            if type(vector) is not dict or not set(vector) <= allowed:
                raise ModelDomainError("invalid vector fields")
            name = vector.get("id")
            if type(name) is not str or not name:
                raise ModelDomainError("vector ID must be a nonempty string")
            case_id = group["plan_id"] + "/" + name
            if case_id in seen:
                raise ModelDomainError("duplicate complete case ID")
            seen.add(case_id)
            state = _edited_words(
                base["state_words"], vector.get("state_word_edits", []), 8, "state"
            )
            header = _edited_words(
                base["capture_header_words"], vector.get("capture_word_edits", []),
                12, "capture"
            )
            tail = bytearray(state)
            edits = vector.get("capture_tail_xor", [])
            if type(edits) is not list:
                raise ModelDomainError("tail edits must be a list")
            edited_bytes = set()
            for edit in edits:
                if type(edit) is not list or len(edit) != 2:
                    raise ModelDomainError("tail edit must be [byte index, xor mask]")
                index, mask = edit
                if (
                    type(index) is not int or not 0 <= index < STATE_BYTES
                    or index in edited_bytes
                    or type(mask) is not int or not 1 <= mask <= 255
                ):
                    raise ModelDomainError("tail edit is invalid or repeated")
                edited_bytes.add(index)
                tail[index] ^= mask
            capture = header + bytes(tail)
            if _flag(vector.get("state_unavailable", False), "state_unavailable"):
                state = None
            if _flag(vector.get("capture_unavailable", False), "capture_unavailable"):
                capture = None
            kwargs = {
                "state": state,
                "capture": capture,
                "requested": _decimal(vector.get("requested", base["requested"]), "requested"),
                "state_length": _decimal(
                    vector.get("state_length", base["state_length"]), "state length"
                ),
                "capture_length": _decimal(
                    vector.get("capture_length", base["capture_length"]), "capture length"
                ),
            }
            yield {
                "id": case_id,
                "plan_id": group["plan_id"],
                "kwargs": kwargs,
                "expected": _expected(vector.get("expected", group["expected"])),
                "layout": vector.get("layout"),
                "notes": vector.get("notes", []),
                "evidence_kind": "PREPARED_LITERAL_EXPECTATION_NOT_OBSERVED",
            }
