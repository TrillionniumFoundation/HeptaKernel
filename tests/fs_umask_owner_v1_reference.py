"""Independent supplied-value reference for fs_umask_owner_v1.

SOURCE_ONLY_UNEXECUTED. This file has no imports, CLI, file access, host access,
target binding, or implicit execution. Its function bodies have not been
parsed, imported, evaluated, or tested during source preparation.

The three inputs are immutable snapshots of caller-supplied private records.
No PID, current->fs pointer, lock, lifetime, alias, mapping, atomic exchange,
physical access order, or Linux syscall execution is represented. The caller
protocol assumes three stable, resident, pairwise-disjoint views and exclusive
coordination covering every access to the private owner. Holding fs->seq alone
is not asserted sufficient to coordinate Linux's existing umask operations.

Only raw_mask is narrowed to the selected C int32 boundary. Context identity,
incarnation, revision, syscall number, record fields, and descriptor lengths
remain full-width u64. Private return status is distinct from the successful
Linux old-mask value placed in the private output record.

None denotes an omitted mathematical payload, not a native NULL pointer.
It is useful only when the source-level decision never needs that payload.
A correct declared length with an omitted or incomplete needed snapshot raises
ModelDomainError; it does not invent a target refusal or a safe native access.
Invalid descriptor shapes return private EINVAL without interpreting payload
bytes. Supplied bytes in that case need not have the invalid declared extent.

All normal-return results retain complete input snapshots, including opaque
bytes. ModelDomainError concerns the Python representation/preconditions and
is not one of the private protocol errors or a Linux errno.
"""

SOURCE_STATUS = "SOURCE_ONLY_UNEXECUTED"
HIA_SOURCE = (
    "src/fs_umask_owner_v1.hepta",
    "72a0fd15cc5be4ab14171f6f58e8f049c00bd81a",
    "83f8d07f01ca7375e8f4c59212ee5f25c011aba2630741c3fe8497c4e2356c0c",
)
ABI_SOURCE = (
    "compatibility/native-fs-umask-owner-v1-abi.json",
    "5d3d75e88a6380465d9a164f4a730fdfd370b07c",
    "73eb0fcba626075b1f91eecbd2efe8443cb276d127d101f22a4fc2bb9ffd0aef",
)
LINUX_SOURCE = (
    "gregkh/linux",
    "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d",
    "kernel/sys.c",
    "755bfa5ccd92c632298a84954e79e662cef0e442",
    "SYSCALL_DEFINE1(umask, int, mask)",
)
LINUX_SOURCE_BASIS = "6bef0d55abfda3fa092aa5ea1ee5f5d4145e8872"

U64_MAX = 18446744073709551615
U32_MODULUS = 4294967296
S32_SIGN = 2147483648
OWNER_MAGIC = 3544415702255487304
SHAPES = (64, 64, 16)

PRIVATE_SUCCESS = 0
PRIVATE_EINVAL = 18446744073709551594
PRIVATE_ENOSYS = 18446744073709551578
PRIVATE_EIO = 18446744073709551611
PRIVATE_EAGAIN = 18446744073709551605
PRIVATE_EOVERFLOW = 18446744073709551541


class ModelDomainError(ValueError):
    """The supplied Python value is outside this ordinary-value model."""


def _u64(value, label):
    if type(value) is not int or not 0 <= value <= U64_MAX:
        raise ModelDomainError(label + " must be an exact int in [0, UINT64_MAX]")
    return value


def _snapshot(value, label):
    if value is not None and type(value) is not bytes:
        raise ModelDomainError(label + " must be exact immutable bytes or None")
    return value


def _needed(value, size, label):
    if value is None or len(value) != size:
        raise ModelDomainError(label + " needs a complete admitted snapshot")
    return value


def _word(data, at):
    return int.from_bytes(data[at:at + 8], "little", signed=False)


def linux_normalized_mask(raw_mask):
    """Selected original int32 mask semantics; this is not an atomic xchg."""
    raw_mask = _u64(raw_mask, "raw_mask")
    low32 = raw_mask % U32_MODULUS
    signed32 = low32 if low32 < S32_SIGN else low32 - U32_MODULUS
    return signed32 & 0o777


def _result(request, owner, output, lengths, status, decision, normalized=None,
            old_mask=None, resulting_revision=None):
    return {
        "schema": "heptakernel.fs-umask-owner-v1.value-result.v1",
        "kind": "PRIVATE_RETURN",
        "private_status_u64": status,
        "decision": decision,
        "normalized_mask_u64": normalized,
        "linux_old_mask_u64": old_mask,
        "resulting_private_revision_u64": resulting_revision,
        "request_after": request,
        "owner_after": owner,
        "output_after": output,
        "declared_lengths_u64": lengths,
        "interpretation": "ordinary supplied values; no native observation",
    }


def reference(request, owner, output, *, lengths=SHAPES):
    """Return an independent byte-complete value result, without mutation.

    The mathematical protocol follows the published refusal precedence. This
    function does not instrument or predict individual native byte loads/stores.
    None in an unneeded input is preserved as None, not claimed as observed
    memory. On success output must be a complete supplied 16-byte snapshot even
    though the native protocol logically overwrites its entire declared view.

    Example consumers may decode literal case data separately. This module
    never loads a case file, synthesizes expected cases, or runs itself.
    """
    if type(lengths) is not tuple or len(lengths) != 3:
        raise ModelDomainError("lengths must be an exact three-element tuple")
    for index, length in enumerate(lengths):
        _u64(length, "lengths[" + str(index) + "]")
    _snapshot(request, "request")
    _snapshot(owner, "owner")
    _snapshot(output, "output")

    if lengths != SHAPES:
        return _result(request, owner, output, lengths, PRIVATE_EINVAL, "shape")

    request_bytes = _needed(request, 64, "request")
    if (_word(request_bytes, 0) != 1 or _word(request_bytes, 48) != 0
            or _word(request_bytes, 56) != 0):
        return _result(request, owner, output, lengths, PRIVATE_EINVAL, "format")

    if _word(request_bytes, 8) != 95:
        return _result(request, owner, output, lengths, PRIVATE_ENOSYS, "number")

    owner_bytes = _needed(owner, 64, "owner")
    magic, version, context, incarnation, revision, old_mask = (
        _word(owner_bytes, offset) for offset in (0, 8, 16, 24, 32, 40)
    )
    if (magic != OWNER_MAGIC or version != 1 or context == 0
            or incarnation == 0 or revision == 0 or old_mask > 511):
        return _result(request, owner, output, lengths, PRIVATE_EIO, "owner")

    expected_binding = (
        _word(request_bytes, 16),
        _word(request_bytes, 24),
        _word(request_bytes, 32),
    )
    if expected_binding != (context, incarnation, revision):
        return _result(request, owner, output, lengths, PRIVATE_EAGAIN, "binding")

    normalized = linux_normalized_mask(_word(request_bytes, 40))
    if normalized == old_mask:
        _needed(output, 16, "output")
        published = (old_mask.to_bytes(8, "little")
                     + revision.to_bytes(8, "little"))
        return _result(request, owner, published, lengths, PRIVATE_SUCCESS,
                       "unchanged", normalized, old_mask, revision)

    if revision == U64_MAX:
        return _result(request, owner, output, lengths, PRIVATE_EOVERFLOW,
                       "revision-exhausted", normalized)

    _needed(output, 16, "output")
    next_revision = revision + 1
    # Revision is below MAX by the preceding branch. No wrap or saturation.
    # Only [32:48] changes; [0:32] and opaque [48:64] retain exact input bytes.
    updated = (owner_bytes[:32] + next_revision.to_bytes(8, "little")
               + normalized.to_bytes(8, "little") + owner_bytes[48:])
    published = (old_mask.to_bytes(8, "little")
                 + next_revision.to_bytes(8, "little"))
    return _result(request, updated, published, lengths, PRIVATE_SUCCESS,
                   "changed", normalized, old_mask, next_revision)
