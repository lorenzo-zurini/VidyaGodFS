/* test_wavseq.c - the WAVSEQ plugin (src/plugins/wavseq.c): RIFF WAVE files back to back (Silent Hill 2's sddata.bin).
 *
 * Synthetic files with a gap of 0, 2 and 3 bytes after every sound (the last one with and without its gap): every sound
 * numbered at its range. Not recognised: one RIFF file alone, a sound that is not WAVE, a size running past the end,
 * bytes after the last sound that are not a gap, gaps of differing lengths. Random damage never crashes it. */
#include "psimple.h"

extern const vg_plugin vg_plugin_wavseq;
static const vg_plugin *P = &vg_plugin_wavseq;

static ptest_buf make(unsigned g, int last_gap, int n, uint64_t *at, uint64_t *len)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < n; ++i) {
        const uint32_t body = 50 + 31u * (uint32_t)i;
        at[i] = b.n; len[i] = 12 + body;
        b_put(&b, "RIFF", 4); b_u32(&b, 4 + body); b_put(&b, "WAVE", 4);
        for (uint32_t k = 0; k < body; ++k) b_u8(&b, (unsigned)(k * 3 + (unsigned)i));
        if (i + 1 < n || last_gap) for (unsigned k = 0; k < g; ++k) b_u8(&b, k ? 0x10 : 0);
    }
    return b;
}

int main(void)
{
    char err[256] = "";
    listing l;
    CHECK(P->decode == NULL && P->nsides == 0);
    for (unsigned g = 0; g < 4; g += (g == 0 ? 2 : 1))
        for (int lg = 0; lg < 2; ++lg) {
            uint64_t at[5], len[5];
            ptest_buf a = make(g, lg, 5, at, len);
            int ok = ps_recognise(P, a.p, a.n) == 1 && ps_list(P, a.p, a.n, &l, err) == VG_OK && l.n == 5 && l.order_ok;
            CHECK(ok);
            if (ok) for (int i = 0; i < 5; ++i) { char nm[16]; snprintf(nm, sizeof nm, "%04d.wav", i); const lmember *m = ps_find(&l, nm); CHECK(m && m->at == at[i] && m->size == len[i]); }
            ps_free_listing(&l);
            free(a.p);
        }
    uint64_t at[5], len[5];
    ptest_buf one = make(2, 1, 1, at, len);
    CHECK(ps_recognise(P, one.p, one.n) == 0);
    free(one.p);
    ptest_buf a = make(2, 1, 5, at, len);
    unsigned char *x = malloc(a.n + 8);
    memcpy(x, a.p, a.n); memcpy(x + at[2] + 8, "AVI ", 4);         CHECK(ps_recognise(P, x, a.n) == 0 && ps_list(P, x, a.n, &l, err) == VG_ERR); ps_free_listing(&l);
    memcpy(x, a.p, a.n); p32(x + at[4] + 4, (uint32_t)len[4]);     CHECK(ps_recognise(P, x, a.n) == 0);
    memcpy(x, a.p, a.n); memset(x + a.n, 0, 5);                    CHECK(ps_recognise(P, x, a.n + 5) == 0);
    memcpy(x, a.p, a.n); p32(x + at[1] + 4, (uint32_t)len[1] - 8 + 1);  CHECK(ps_recognise(P, x, a.n) == 0);   /* (sound 1 one byte longer: the gaps differ) */
    ps_hostile_container(P, a.p, a.n, a.n, 3000);
    free(x); free(a.p);
    return PTEST_DONE();
}
