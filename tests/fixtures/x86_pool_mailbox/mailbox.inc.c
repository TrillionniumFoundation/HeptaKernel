/* SPDX-License-Identifier: GPL-2.0-only */
extern word mail_post(word, word, word, word);
extern word mail_commit(word, word, word, word, word, word);
#define MAIL (ROOT+3072), 1024

static void publish_request(word key) {
    CHECK(mail_post(MAIL, CPU ^ 1, key) == 0);
    CHECK(mail_post(MAIL, CPU, key) == key);
    CHECK(mail_post(MAIL, CPU, key) == 0);
    CHECK(mail_commit(MAIL, CPU, CPU, key, 1) == 0);
    CHECK(mail_commit(MAIL, CPU, CPU, key, 2) == 0);
    CHECK(arena[384+CPU] == (key | 1));
    CHECK(arena[447+id_of(key)] == (key | 1));
}

static word acknowledged(word key) {
    word id = id_of(key);
    CHECK(mail_commit(MAIL, CPU, CPU, key, 2) == 0);
    CHECK(mail_post(MAIL, CPU, key) == 0);
    CHECK(mail_post(MAIL, CPU, key-(1<<24)) == 0);
    CHECK(!arena[384+CPU] && arena[447+id] == (key | 4));
    return arena[447+id];
}
