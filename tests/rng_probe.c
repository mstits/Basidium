/* RNG differential probe — dumps known-answer values from the C oracle.
 * Self-contained: the three functions below are copied VERBATIM from
 * flood.c:99-154 (xorshift128plus, mix64, rng_init_seed, rng_rand) so the
 * probe links without flood.c's basidium.c-resident globals.  No sockets,
 * no injection, fully offline.  Printed values are the parity anchors in
 * src/rng.rs.  If flood.c's RNG ever changes, re-copy and regenerate. */
#include <stdint.h>
#include <stdio.h>

struct rng_state { uint64_t s[2]; };

/* flood.c:99-106 */
uint64_t xorshift128plus(uint64_t s[2]) {
    uint64_t x = s[0];
    uint64_t const y = s[1];
    s[0] = y;
    x ^= x << 23;
    s[1] = x ^ y ^ (x >> 17) ^ (y >> 26);
    return s[1] + y;
}

/* flood.c:135-139 */
static uint64_t mix64(uint64_t z) {
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

/* flood.c:141-146 */
void rng_init_seed(struct rng_state *rng, uint64_t base, int seed_offset) {
    if (base == 0) base = 0x9E3779B97F4A7C15ULL;
    rng->s[0] = mix64(base + (uint64_t)seed_offset);
    rng->s[1] = mix64(base + (uint64_t)seed_offset + 0xDEADBEEFCAFEBABEULL);
    if (rng->s[0] == 0 && rng->s[1] == 0) rng->s[0] = 1;
}

/* flood.c:152-154 */
uint32_t rng_rand(struct rng_state *rng) {
    return (uint32_t)xorshift128plus(rng->s);
}

int main(void) {
    struct rng_state st;
    for (int off = 0; off < 4; off++) {
        rng_init_seed(&st, 42, off);
        printf("off%d:", off);
        for (int i = 0; i < 8; i++) printf(" %u", rng_rand(&st));
        printf("\n");
    }
    uint64_t s[2] = {0x1111111111111111ULL, 0x2222222222222222ULL};
    printf("raw:");
    for (int i = 0; i < 4; i++)
        printf(" %llu", (unsigned long long)xorshift128plus(s));
    printf("\n");
    rng_init_seed(&st, 0, 0);
    printf("zero-seed s0=%llu s1=%llu\n",
           (unsigned long long)st.s[0], (unsigned long long)st.s[1]);
    return 0;
}
