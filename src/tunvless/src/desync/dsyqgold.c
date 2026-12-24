#include "dsyqgold.h"

#include <stddef.h>

static const struct dsy_qprofile rows[DSY_QROWS] = {
    {1, QF_GEN, 3, 1, 1, 0, "", 0},
    {2, QF_GEN, 3, 2, 2, 0, "", 0},
    {3, QF_GEN, 3, 3, 3, 0, "", 0},
    {4, QF_GEN, 3, 4, 4, 0, "", 0},
    {5, QF_GEN, 3, 6, 1, 0, "", 0},
    {6, QF_GEN, 0, 1, 1, 0, "", 0},
    {7, QF_GEN, 0, 2, 1, 0, "", 0},
    {8, QF_SNI, 3, 1, 1, 0, "", 0},
    {9, QF_SNI, 3, 2, 1, 0, "", 0},
    {10, QF_SNI, 3, 4, 1, 0, "", 0},
    {11, QF_NONE, 0, 0, 0, 64, "", 0},
    {12, QF_NONE, 0, 0, 0, 256, "", 0},
    {13, QF_NONE, 0, 0, 0, 0, "sni+1", 0},
    {14, QF_NONE, 0, 0, 0, 0, "midsld", 0},
    {15, QF_NONE, 0, 0, 0, 0, "sni+1,endhost-1", 0},
    {16, QF_NONE, 0, 0, 0, 0, "", 1},
    {17, QF_NONE, 0, 0, 0, 0, "", 2},
    {18, QF_NONE, 0, 0, 0, 0, "sni+1", 1},
    {19, QF_NONE, 0, 0, 0, 0, "midsld", 2},
    {20, QF_GEN, 3, 2, 2, 0, "sni+1", 0},
    {21, QF_GEN, 3, 2, 2, 256, "", 0},
    {22, QF_GEN, 3, 4, 4, 0, "midsld", 0},
    {23, QF_SNI, 3, 2, 1, 0, "sni+1", 0},
    {24, QF_SNI, 3, 2, 1, 0, "", 1},
};

int dsy_qgolden(int id, struct dsy_qprofile *out) {
    if (id < 1 || id > DSY_QROWS) return -1;
    *out = rows[id - 1];
    return 0;
}

static const struct dsy_profile google = {
    .proto = DSY_QUIC, .nstages = 1, .stage = {{.kind = DSY_FAKE, .blob = "quic_initial", .repeats = 6}}};

const struct dsy_profile *dsy_qbuiltin(int id) { return id == DSY_QCAT_MAX ? &google : NULL; }
