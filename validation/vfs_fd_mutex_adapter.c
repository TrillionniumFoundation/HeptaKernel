/* SPDX-License-Identifier: GPL-2.0-only */
/* Host-only serialized ownership for the fixed two-table HIA fixture. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef uint32_t (*native)(const void *, size_t, void *, size_t, void *, size_t);
typedef uint64_t words[18];
typedef uint64_t reply[5];

enum { REISSUE, BORROW, RELEASE, CLOSE, OBSERVE };
struct owner {
    pthread_mutex_t mutex;
#ifdef TEST_SPLIT_REISSUE
    pthread_barrier_t split;
#endif
    words state;
    uint64_t sequence;
    native issue, borrow, close, hold;
};

static int call(native fn, const void *req, size_t n, reply rep, void *st, size_t size)
{
    return (int)fn(req, n, rep, sizeof(reply), st, size);
}

static int observe(struct owner *o, const words s, reply result)
{
    return call(o->hold, s, sizeof(words), result, NULL, 0);
}

/* State is exclusively owned after cloning; destroy only after all joins. */
void *fd_owner_create(const words s, native issue, native borrow, native close, native hold)
{
    struct owner *o = calloc(1, sizeof(*o));
    reply validation;
    if (!o || !issue || !borrow || !close || !hold || !s || s[2] != 1 || s[3] != 1) {
        free(o);
        return NULL;
    }
    o->issue = issue;
    o->borrow = borrow;
    o->close = close;
    o->hold = hold;
    if (observe(o, s, validation) || pthread_mutex_init(&o->mutex, NULL)) {
        free(o);
        return NULL;
    }
#ifdef TEST_SPLIT_REISSUE
    if (pthread_barrier_init(&o->split, NULL, 2)) {
        pthread_mutex_destroy(&o->mutex);
        free(o);
        return NULL;
    }
#endif
    memcpy(o->state, s, sizeof(words));
    return o;
}

void fd_owner_destroy(struct owner *o)
{
#ifdef TEST_SPLIT_REISSUE
    pthread_barrier_destroy(&o->split);
#endif
    pthread_mutex_destroy(&o->mutex);
    free(o);
}

static int transition(struct owner *o, words s, unsigned op, const uint64_t *a, reply r)
{
    if (op == REISSUE)
        return call(o->issue, a, 56, r, s, sizeof(words));
    if (op == BORROW || op == RELEASE) {
        uint64_t q[3] = {op == RELEASE, a[0], a[1]};
        return call(o->borrow, q, sizeof(q), r, s + 5, 40);
    }
    if (op == OBSERVE)
        return observe(o, s, r);
    if (op != CLOSE)
        return -EINVAL;
    if ((a[0] != s[0] && a[0] != s[1]) || a[1] != s[5])
        goto bad_fd;

    const unsigned row = a[0] == s[0] ? 10 : 14;
    if (s[row + 1] != a[1])
        goto bad_fd;
    uint64_t q[2] = {0, a[2]};
    int rc = call(o->close, q, sizeof(q), r, s + row, 32);
    if (rc != 0 || r[1] != 0)
        return rc;

#ifdef TEST_OMIT_RECONCILE
    return 0;
#endif
    /* The ledger must never publish a row close without its alias decrement. */
    const uint64_t other = row == 10 ? 14 : 10;
    uint64_t reconcile[3] = {2, a[1], s[other + 1] == a[1]};
    reply ledger;
    if (r[2] != a[1] || r[4] != 0 ||
        call(o->borrow, reconcile, sizeof(reconcile), ledger, s + 5, 40) ||
        ledger[1] != 0)
        return -EIO;
    return 0;
bad_fd:
    r[1] = (uint64_t)-EBADF;
    return 0;
}

/* Receipt is a copy of the committed state, taken before releasing the lock.
 * Inputs and outputs are caller-owned disjoint memory. */
int fd_owner_apply(struct owner *o, unsigned op, const uint64_t *req,
                   reply out, uint64_t *ordinal, words snapshot)
{
    words next;
    reply result = {0}, validation;
    int error = pthread_mutex_lock(&o->mutex);
    if (error)
        return -error;
    memcpy(next, o->state, sizeof(next));
#ifdef TEST_SPLIT_REISSUE
    /* Control: fully synchronized C memory, but state snapshot and commit are
     * split into distinct critical sections, letting both requests read S0. */
    if (op == REISSUE)
        pthread_mutex_unlock(&o->mutex);
#endif
    int rc = transition(o, next, op, req, result);
#ifdef TEST_SPLIT_REISSUE
    if (op == REISSUE) {
        pthread_barrier_wait(&o->split);
        pthread_mutex_lock(&o->mutex);
    }
#endif
    if (rc >= 0 && observe(o, next, validation) != 0)
        rc = -EIO;
    if (o->sequence == UINT64_MAX)
        rc = -EOVERFLOW;
    if (rc >= 0) {
        memcpy(o->state, next, sizeof(next));
        memcpy(out, result, sizeof(result));
        *ordinal = ++o->sequence;
        memcpy(snapshot, o->state, sizeof(words));
    }
    error = pthread_mutex_unlock(&o->mutex);
    return error ? -error : rc;
}
