#include <stdio.h>
#include <string.h>

#include "unit.h"
#include "../src/desync/dsyvoice.h"

static uint8_t b[2048];

static size_t discovery(uint8_t type) {
    memset(b, 0, sizeof b);
    memcpy(b, "\x00\x01\x00\x46\xde\xad\xbe\xef", 8);
    b[1] = type;
    return 74;
}

static size_t stun(uint8_t hi, uint8_t lo, size_t body) {
    memset(b, 0, sizeof b);
    b[0] = hi;
    b[1] = lo;
    b[2] = (uint8_t)(body >> 8);
    b[3] = (uint8_t)body;
    memcpy(b + 4, "\x21\x12\xa4\x42" "abcdefghijkl", 16);
    memset(b + 20, 0x5a, body);
    return 20 + body;
}

static size_t wireguard(uint8_t type, size_t n, size_t receiver) {
    memset(b, 0x5a, sizeof b);
    memcpy(b, "\0\0\0\0" "ABCD", 8);
    b[0] = type;
    if (receiver) memcpy(b + receiver, "abcd", 4);
    return n;
}

static void a_wireguard_handshake_is_seen(void) {
    size_t n = wireguard(1, 148, 0);
    check("a handshake", DSYV_WIREGUARD, dsyv_asks(b, n));
    check("one byte short", DSYV_NONE, dsyv_asks(b, n - 1));
    check("one byte long", DSYV_NONE, dsyv_asks(b, n + 1));
    for (int i = 0; i < 4; i++) {
        n = wireguard(1, 148, 0);
        b[i] ^= 2;
        check("another byte in the head", DSYV_NONE, dsyv_asks(b, n));
    }
    check("the answer is not a request", DSYV_NONE, dsyv_asks(b, wireguard(2, 92, 0)));
    check("data", DSYV_NONE, dsyv_asks(b, wireguard(4, 148, 0)));
}

static void a_wireguard_answer_names_our_index(void) {
    uint8_t id[DSYV_ID];
    wireguard(1, 148, 4);
    dsyv_id(DSYV_WIREGUARD, b, id);
    check("wireguard: the answer", 1, dsyv_answers(DSYV_WIREGUARD, id, b, wireguard(2, 92, 8)));
    check("wireguard: cut", 0, dsyv_answers(DSYV_WIREGUARD, id, b, 91));
    check("wireguard: longer", 0, dsyv_answers(DSYV_WIREGUARD, id, b, 93));
    for (int i = 8; i < 12; i++) {
        size_t n = wireguard(2, 92, 8);
        b[i] ^= 1;
        check("wireguard: another index", 0, dsyv_answers(DSYV_WIREGUARD, id, b, n));
    }
    check("wireguard: our index as the sender's", 0, dsyv_answers(DSYV_WIREGUARD, id, b, wireguard(2, 92, 4)));
    check("wireguard: a cookie", 1, dsyv_answers(DSYV_WIREGUARD, id, b, wireguard(3, 64, 4)));
    check("wireguard: a cookie of another", 0, dsyv_answers(DSYV_WIREGUARD, id, b, wireguard(3, 64, 0)));
    check("wireguard: a cookie cut", 0, dsyv_answers(DSYV_WIREGUARD, id, b, 63));
    check("wireguard: our handshake back", 0, dsyv_answers(DSYV_WIREGUARD, id, b, wireguard(1, 148, 4)));
    check("wireguard: a stun answer", 0, dsyv_answers(DSYV_WIREGUARD, id, b, stun(1, 1, 72)));
}

static void a_discord_request_is_seen(void) {
    size_t n = discovery(1);
    check("a discovery request", DSYV_DISCORD, dsyv_asks(b, n));
    check("one byte short", DSYV_NONE, dsyv_asks(b, n - 1));
    check("one byte long", DSYV_NONE, dsyv_asks(b, n + 1));
    b[73] = 1;
    check("a port is set", DSYV_DISCORD, dsyv_asks(b, n));
    discovery(1);
    b[8] = 1;
    check("the address is set at its first byte", DSYV_NONE, dsyv_asks(b, n));
    discovery(1);
    b[71] = 1;
    check("the address is set at its last byte", DSYV_NONE, dsyv_asks(b, n));
    for (int i = 0; i < 4; i++) {
        discovery(1);
        b[i] ^= 4;
        check("another byte in the head", DSYV_NONE, dsyv_asks(b, n));
    }
    check("the answer is not a request", DSYV_NONE, dsyv_asks(b, discovery(2)));
}

static void a_stun_request_is_seen(void) {
    check("a binding request", DSYV_STUN, dsyv_asks(b, stun(0, 1, 0)));
    check("with attributes", DSYV_STUN, dsyv_asks(b, stun(0, 1, 88)));
    check("a turn allocate", DSYV_STUN, dsyv_asks(b, stun(0, 3, 8)));
    check("an indication is never answered", DSYV_NONE, dsyv_asks(b, stun(0, 0x11, 0)));
    check("a success", DSYV_NONE, dsyv_asks(b, stun(1, 1, 0)));
    check("an error", DSYV_NONE, dsyv_asks(b, stun(1, 0x11, 0)));
    check("rtp", DSYV_NONE, dsyv_asks(b, stun(0x80, 1, 0)));
    check("turn channel data", DSYV_NONE, dsyv_asks(b, stun(0x40, 1, 0)));
    size_t n = stun(0, 1, 8);
    check("cut", DSYV_NONE, dsyv_asks(b, n - 1));
    check("something after it", DSYV_STUN, dsyv_asks(b, n + 1));
    check("a head cut", DSYV_NONE, dsyv_asks(b, 19));
    check("nothing", DSYV_NONE, dsyv_asks(b, 0));
    check("an odd length", DSYV_NONE, dsyv_asks(b, stun(0, 1, 6)));
    for (int i = 4; i < 8; i++) {
        n = stun(0, 1, 0);
        b[i] ^= 1;
        check("another cookie", DSYV_NONE, dsyv_asks(b, n));
    }
    check("the largest", DSYV_STUN, dsyv_asks(b, stun(0, 1, 1452)));
    check("larger than a packet", DSYV_NONE, dsyv_asks(b, stun(0, 1, 1456)));
}

static void only_the_answer_to_our_request_is_an_answer(void) {
    uint8_t id[DSYV_ID];
    stun(0, 1, 0);
    dsyv_id(DSYV_STUN, b, id);
    check("a success", 1, dsyv_answers(DSYV_STUN, id, b, stun(1, 1, 12)));
    check("an error, as the first of turn", 1, dsyv_answers(DSYV_STUN, id, b, stun(1, 0x13, 40)));
    check("a request of the other side", 0, dsyv_answers(DSYV_STUN, id, b, stun(0, 1, 0)));
    check("an indication", 0, dsyv_answers(DSYV_STUN, id, b, stun(0, 0x11, 0)));
    for (int i = 8; i < 20; i += 11) {
        size_t n = stun(1, 1, 12);
        b[i] ^= 1;
        check("another transaction", 0, dsyv_answers(DSYV_STUN, id, b, n));
    }
    check("a discovery answer", 0, dsyv_answers(DSYV_STUN, id, b, discovery(2)));
    discovery(1);
    dsyv_id(DSYV_DISCORD, b, id);
    check("discord: the answer", 1, dsyv_answers(DSYV_DISCORD, id, b, discovery(2)));
    memset(b + 8, '1', 9);
    b[72] = 0x4b;
    check("discord: with our address in it", 1, dsyv_answers(DSYV_DISCORD, id, b, 74));
    check("discord: cut", 0, dsyv_answers(DSYV_DISCORD, id, b, 73));
    check("discord: the request back", 0, dsyv_answers(DSYV_DISCORD, id, b, discovery(1)));
    for (int i = 4; i < 8; i += 3) {
        discovery(2);
        b[i] ^= 1;
        check("discord: another stream", 0, dsyv_answers(DSYV_DISCORD, id, b, 74));
    }
    check("discord: a stun answer", 0, dsyv_answers(DSYV_DISCORD, id, b, stun(1, 1, 12)));
}

static void the_five_decoys_in_their_order(void) {
    static const struct {
        const char *name;
        int repeats;
        size_t n;
        uint8_t head;
    } want[2][DSYV_N] = {{{"zero64:6", 6, 64, 0}, {"stun:6", 6, 20, 0}, {"quic_initial:6", 6, 1200, 0xc3},
                          {"quic_initial:11", 11, 1200, 0xc3}, {"none", 0, 0, 0}},
                         {{"quic_initial:6", 6, 1200, 0xc3}, {"quic_initial:11", 11, 1200, 0xc3}, {"stun:6", 6, 20, 0},
                          {"quic_initial:2", 2, 1200, 0xc3}, {"none", 0, 20, 0}}};
    for (int k = DSYV_DISCORD; k <= DSYV_STUN; k++)
        for (int i = 0; i < DSYV_N; i++) {
            struct dsyv_decoy d;
            dsyv_decoy(k, i, &d);
            check_str("the name", want[k - DSYV_DISCORD][i].name, d.name);
            check("the copies", want[k - DSYV_DISCORD][i].repeats, d.repeats);
            check("the size", (long)want[k - DSYV_DISCORD][i].n, (long)d.n);
            check("the first byte", want[k - DSYV_DISCORD][i].head & 0xc0, d.d[0] & 0xc0);
        }
}

static void wireguard_has_decoys_of_its_own(void) {
    static const uint8_t zeros[64];
    static const struct {
        const char *name;
        int repeats;
        size_t n;
    } want[DSYV_N] = {{"zero64:6", 6, 64}, {"zero4:6", 6, 4}, {"stun:6", 6, 20}, {"quic_initial:6", 6, 1200}, {"none", 0, 0}};
    for (int i = 0; i < DSYV_N; i++) {
        struct dsyv_decoy d;
        dsyv_decoy(DSYV_WIREGUARD, i, &d);
        check_str("wireguard: the name", want[i].name, d.name);
        check("wireguard: the copies", want[i].repeats, d.repeats);
        if (want[i].repeats) check("wireguard: the size", (long)want[i].n, (long)d.n);
        if (i < 2) check("wireguard: zeros", 0, memcmp(zeros, d.d, d.n));
    }
}

static void a_win_is_first_next_time_for_its_kind_alone(void) {
    check("discord starts with the first", 0, dsyv_first(DSYV_DISCORD));
    dsyv_won(DSYV_DISCORD, 3);
    check("discord starts with the winner", 3, dsyv_first(DSYV_DISCORD));
    check("stun still starts with the first", 0, dsyv_first(DSYV_STUN));
    check_str("discord", "discord", dsyv_name(DSYV_DISCORD));
    check_str("stun", "stun", dsyv_name(DSYV_STUN));
    check("wireguard still starts with the first", 0, dsyv_first(DSYV_WIREGUARD));
    dsyv_won(DSYV_WIREGUARD, 2);
    check("wireguard starts with the winner", 2, dsyv_first(DSYV_WIREGUARD));
    check("discord keeps its own", 3, dsyv_first(DSYV_DISCORD));
    check_str("wireguard", "wireguard", dsyv_name(DSYV_WIREGUARD));
}

static void after_the_winner_the_others_go_in_their_own_order(void) {
    static const int want[DSYV_N][DSYV_N] = {
        {0, 1, 2, 3, 4}, {1, 0, 2, 3, 4}, {2, 0, 1, 3, 4}, {3, 0, 1, 2, 4}, {4, 0, 1, 2, 3}};
    for (int first = 0; first < DSYV_N; first++)
        for (int nth = 0; nth < DSYV_N; nth++) check("the turn", want[first][nth], dsyv_turn(first, nth));
}

int main(void) {
    a_discord_request_is_seen();
    a_stun_request_is_seen();
    only_the_answer_to_our_request_is_an_answer();
    a_wireguard_handshake_is_seen();
    a_wireguard_answer_names_our_index();
    the_five_decoys_in_their_order();
    wireguard_has_decoys_of_its_own();
    a_win_is_first_next_time_for_its_kind_alone();
    after_the_winner_the_others_go_in_their_own_order();
    return unit_done("dsyvoicematch");
}
