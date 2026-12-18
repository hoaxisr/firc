#ifndef TUNVLESS_DESYNC2_D2_H
#define TUNVLESS_DESYNC2_D2_H

#include <stddef.h>
#include <stdint.h>

/*
 * Shared Desync2 engine constants and result codes (PR-4/5 plan §2.1).
 * This bootstrap header intentionally contains no socket, policy or JSON code.
 */

/* Child FD number agreed with the supervisor for the inherited snapshot FD. */
#define FIRC_D2_SNAPSHOT_FD 198

#define D2_FLIGHT_MAX ((size_t)64u * 1024u)
#define D2_PLAN_MAX ((size_t)16u * 1024u)
#define D2_STEPS_MAX 256u
#define D2_POOL_BYTES ((size_t)1024u * 1024u)
#define D2_RAW_LEASE_BYTES ((size_t)512u * 1024u)
#define D2_RAW_LEASES 8u
#define D2_RAW_FDS 8u
#define D2_QUANTUM_BYTES ((size_t)32u * 1024u)
#define D2_QUANTUM_FRAMES 16u
#define D2_ADMIT_WAIT_MS 1000u

enum d2_result {
    D2_OK = 0,
    D2_ERR_INVAL = 1,
    D2_ERR_NOMEM = 2,
    D2_ERR_LIMIT = 3,
    D2_ERR_IO = 4,
    D2_ERR_STATE = 5,
    D2_ERR_PROTO = 6
};

#endif /* TUNVLESS_DESYNC2_D2_H */
