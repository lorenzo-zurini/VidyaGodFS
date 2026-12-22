/* test_gmswin.c - the GMSWIN plugin (src/plugins/gmswin.c): GameMaker Studio's data.win.
 *
 * Synthetic files as Cursed Castilla's: FORM, GEN8, SOND (two sounds named through STRG, one not embedded), STRG, TXTR
 * (two PNG texture pages, entries of 8 bytes as GameMaker Studio 1.4's and of 12 as GameMaker Studio 2's, padding after
 * each PNG), AUDO (a WAVE and an Ogg sound, padding between them); an audio group file (FORM with AUDO alone). Every
 * texture and sound at its range by its name. Not recognised or refused: a FORM size that is not the rest, chunks that
 * do not end at the file's end, no GEN8 first, a PNG without IEND, a sound running past its chunk, a texture entry
 * pointing at no PNG, two members overlapping. SOND entries that are not 36 bytes apart: the sounds go by number.
 * Random damage never crashes it. Extra arguments: real files (each must list; the members printed). */
#include "psimple.h"

extern const vg_plugin vg_plugin_gmswin;
static const vg_plugin *P = &vg_plugin_gmswin;

static void b_be32(ptest_buf *b, uint32_t v) { for (int i = 3; i >= 0; --i) b_u8(b, (v >> (8 * i)) & 255); }
static void png(ptest_buf *b, int k)
{
    static const unsigned char SIG[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
    b_put(b, SIG, 8);
    b_be32(b, 13); b_put(b, "IHDR", 4); for (int i = 0; i < 13; ++i) b_u8(b, (unsigned)(i + k)); b_u32(b, 0x11223344);
    b_be32(b, (uint32_t)(20 + k)); b_put(b, "IDAT", 4); for (int i = 0; i < 20 + k; ++i) b_u8(b, (unsigned)(i * 7 + k)); b_u32(b, 0x55667788);
    b_be32(b, 0); b_put(b, "IEND", 4); b_u32(b, 0xAE426082);
}

typedef struct made { ptest_buf f; uint64_t png_at[2], png_n[2], snd_at[2], snd_n[2]; size_t txtr_entries, audo_at; } made;

/* stride: 8 or 12 (the texture entries' size); sond_stride 36, or another (no names) */
static made make(unsigned stride, unsigned sond_stride, int audio_group)
{
    made M;
    memset(&M, 0, sizeof M);
    ptest_buf *b = &M.f;
    b_put(b, "FORM", 4); b_u32(b, 0);
    size_t strg_names[2] = { 0, 0 };
    if (!audio_group) {
        b_put(b, "GEN8", 4); b_u32(b, 16); for (int i = 0; i < 16; ++i) b_u8(b, (unsigned)i);
        /* STRG: count 2, pointers, then the strings (length, bytes, NUL) */
        b_put(b, "STRG", 4); const size_t strg_len_at = b->n; b_u32(b, 0);
        const size_t s0 = b->n;
        b_u32(b, 2); b_u32(b, 0); b_u32(b, 0);
        const char *nm[2] = { "snd_jump", "msc_title" };
        for (int i = 0; i < 2; ++i) { p32(b->p + s0 + 4 + 4 * i, (uint32_t)b->n); b_u32(b, (uint32_t)strlen(nm[i])); strg_names[i] = b->n; b_put(b, nm[i], strlen(nm[i])); b_u8(b, 0); }
        while (b->n % 4) b_u8(b, 0);
        p32(b->p + strg_len_at, (uint32_t)(b->n - s0));
        /* SOND: 3 entries (name, flags, type, file, effects, volume, pitch, group, audio id): ids 1, -1 (not embedded), 0 */
        b_put(b, "SOND", 4); const size_t sond_len_at = b->n; b_u32(b, 0);
        const size_t so = b->n;
        b_u32(b, 3); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0);
        const int ids[3] = { 1, -1, 0 }, name[3] = { 1, 0, 0 };
        for (int i = 0; i < 3; ++i) {
            p32(b->p + so + 4 + 4 * i, (uint32_t)b->n);
            b_u32(b, (uint32_t)strg_names[name[i]]); b_u32(b, 101); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0); b_u32(b, 0x3f800000); b_u32(b, 0x3f800000); b_u32(b, 0); b_u32(b, (uint32_t)ids[i]);
            b_zeros(b, sond_stride - 36);
        }
        p32(b->p + sond_len_at, (uint32_t)(b->n - so));
        /* TXTR: 2 entries of `stride` bytes, the PNG's place in the last field */
        b_put(b, "TXTR", 4); const size_t txtr_len_at = b->n; b_u32(b, 0);
        const size_t to = b->n;
        b_u32(b, 2); b_u32(b, 0); b_u32(b, 0);
        size_t ent[2];
        for (int i = 0; i < 2; ++i) { ent[i] = b->n; p32(b->p + to + 4 + 4 * i, (uint32_t)b->n); b_zeros(b, stride); }
        for (int i = 0; i < 2; ++i) {
            while (b->n % 128) b_u8(b, 0);
            M.png_at[i] = b->n;
            p32(b->p + ent[i] + stride - 4, (uint32_t)b->n);
            png(b, i);
            M.png_n[i] = b->n - M.png_at[i];
            b_zeros(b, 5);   /* padding */
        }
        p32(b->p + txtr_len_at, (uint32_t)(b->n - to));
    }
    /* AUDO: 2 sounds: a WAVE (id 0) and an Ogg (id 1), 2 bytes of padding between */
    b_put(b, "AUDO", 4); const size_t audo_len_at = b->n; b_u32(b, 0);
    const size_t ao = b->n;
    M.audo_at = ao;
    b_u32(b, 2); b_u32(b, 0); b_u32(b, 0);
    for (int i = 0; i < 2; ++i) {
        p32(b->p + ao + 4 + 4 * i, (uint32_t)b->n);
        const uint32_t n = i ? 301 : 120;
        b_u32(b, n);
        M.snd_at[i] = b->n; M.snd_n[i] = n;
        b_put(b, i ? "OggS" : "RIFF", 4);
        for (uint32_t k = 4; k < n; ++k) b_u8(b, (unsigned)(k * (i + 5)));
        b_zeros(b, 2);
    }
    p32(b->p + audo_len_at, (uint32_t)(b->n - ao));
    p32(b->p + 4, (uint32_t)(b->n - 8));
    return M;
}

static uint32_t g32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static int lst(const unsigned char *a, size_t n, listing *l, char *err) { return ps_list(P, a, n, l, err); }

static void check_made(const made *M, int named, int audio_group)
{
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, M->f.p, M->f.n) == 1);
    int ok = lst(M->f.p, M->f.n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) { fprintf(stderr, "  %s\n", err); return; }
    CHECK(l.order_ok && l.parents_ok && l.n == (audio_group ? 3u : 6u));
    if (!audio_group)
        for (int i = 0; i < 2; ++i) {
            char nm[32]; snprintf(nm, sizeof nm, "TXTR/%d.png", i);
            const lmember *m = ps_find(&l, nm);
            CHECK(m && m->where == VG_IN_CONTAINER && m->at == M->png_at[i] && m->size == M->png_n[i]);
        }
    const char *sn[2] = { named ? "AUDO/snd_jump.wav" : "AUDO/0.wav", named ? "AUDO/msc_title.ogg" : "AUDO/1.ogg" };
    for (int i = 0; i < 2; ++i) {
        const lmember *m = ps_find(&l, sn[i]);
        CHECK(m && m->at == M->snd_at[i] && m->size == M->snd_n[i]);
        if (!m) fprintf(stderr, "  no %s\n", sn[i]);
    }
    ps_free_listing(&l);
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) {
            size_t n = 0;
            unsigned char *a = ptest_slurp(argv[i], &n);
            CHECK(a != NULL);
            if (!a) continue;
            listing l;
            char err[256] = "";
            int ok = ps_recognise(P, a, n) == 1 && lst(a, n, &l, err) == VG_OK;
            CHECK(ok);
            fprintf(stderr, "  %s: %s\n", argv[i], ok ? "" : err);
            if (ok) { for (size_t k = 0; k < l.n; ++k) fprintf(stderr, "    %10llu %10llu %s\n", (unsigned long long)l.m[k].at, (unsigned long long)l.m[k].size, l.m[k].path); ps_free_listing(&l); }
            free(a);
        }
        return PTEST_DONE();
    }
    CHECK(P->decode == NULL && P->nsides == 0);
    made A = make(8, 36, 0), B = make(12, 36, 0), C = make(8, 40, 0), G = make(8, 36, 1);
    check_made(&A, 1, 0);
    check_made(&B, 1, 0);
    check_made(&C, 0, 0);
    check_made(&G, 0, 1);
    listing l;
    char err[256] = "";
    unsigned char *x = malloc(A.f.n + 16);
    const size_t n = A.f.n;
    #define RESET() memcpy(x, A.f.p, n)
    RESET(); p32(x + 4, (uint32_t)n - 7);                         CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR && strstr(err, "FORM")); ps_free_listing(&l);
    RESET(); memcpy(x + 8, "GEN9", 4);                            CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR && strstr(err, "GEN8")); ps_free_listing(&l);
    RESET(); p32(x + 12, 17);                                     CHECK(ps_recognise(P, x, n) == 0); ps_free_listing(&l);
    RESET(); memcpy(x + A.png_at[1] + A.png_n[1] - 8, "IEMD", 4); CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR && strstr(err, "texture 1")); ps_free_listing(&l);
    RESET(); p32(x + A.snd_at[1] - 4, 301 + 3);                    CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR && strstr(err, "sound 1")); ps_free_listing(&l);
    RESET(); x[A.png_at[0] + 1] = 'X';                            CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR && strstr(err, "PNG")); ps_free_listing(&l);
    RESET(); p32(x + A.audo_at + 8, (uint32_t)(A.snd_at[0] - 4 + 8));  /* sound 1 inside sound 0 */
    CHECK(ps_recognise(P, x, n) == 0 && lst(x, n, &l, err) == VG_ERR); ps_free_listing(&l);
    {   /* texture 1's entry pointing at texture 0's PNG: two members of one range */
        size_t te = 0;
        for (size_t k = 0; k + 4 <= n; ++k) if (g32le(x + k) == (uint32_t)A.png_at[1]) { te = k; break; }
        RESET(); p32(x + te, (uint32_t)A.png_at[0]);
        CHECK(te && ps_recognise(P, x, n) == 0 && ps_list(P, x, n, &l, err) == VG_ERR && strstr(err, "overlap")); ps_free_listing(&l);
    }
    RESET(); p32(x + A.audo_at, 3);                                CHECK(ps_recognise(P, x, n) == 0); ps_free_listing(&l);
    /* random damage: refused or read, never a crash */
    int ok = 0, bad = 0;
    for (int it = 0; it < 4000; ++it) {
        RESET();
        size_t xn = n;
        for (int j = 0; j < 1 + it % 3; ++j) { uint64_t r = ps_rnd(); x[(r >> 8) % n] ^= (unsigned char)(1u << (r % 8)); }
        if (it % 9 == 4) xn = (size_t)(ps_rnd() % n);
        if (ps_recognise(P, x, xn)) { if (lst(x, xn, &l, err) == VG_OK) ok++; else bad++; ps_free_listing(&l); }
    }
    fprintf(stderr, "random damage: %d listed, %d refused (no crash)\n", ok, bad);
    free(x);
    free(A.f.p); free(B.f.p); free(C.f.p); free(G.f.p);
    return PTEST_DONE();
}
