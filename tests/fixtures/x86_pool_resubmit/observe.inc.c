/* SPDX-License-Identifier: GPL-2.0-only */
extern word owner_submit(word, word, word, word, word, word);

static word observed_submit(word lease, word key, word ptr) {
    word id = id_of(key);
    word *page = slot(id);
    word *record = (word *)(uintptr_t)ptr;
    word prior = pool[447+id];
    word delay = record[3];
    CHECK(!pool[384+CPU] && page[7+id] == key);
    if (lease != key) {
        CHECK(prior == ((key-(1<<24)) | 4));
        CHECK(owner_submit(POOL, key, key, ptr) == 0);
        CHECK(owner_submit(POOL, lease, key-(1<<24), ptr) == 0);
    }
    record[3] = 0;
    CHECK(owner_submit(POOL, lease, key, ptr) == 0);
    CHECK(!pool[384+CPU] && pool[447+id] == prior);
    CHECK(page[7+id] == key && !page[2] && !page[3]);
    record[3] = delay;
    word answer = owner_submit(POOL, lease, key, ptr);
    CHECK(owner_submit(POOL, lease, key, ptr) == 0);
    return answer;
}

static void observe_request(word key) {
    CHECK(pool[384+CPU] == (key | 1));
    CHECK(pool[447+id_of(key)] == (key | 1));
}

static word acknowledged(word key) {
    word id = id_of(key);
    CHECK(!pool[384+CPU] && pool[447+id] == (key | 4));
    return pool[447+id];
}
