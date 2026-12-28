/* test_dk2wad.c - the DK2WAD plugin, versions 1 and 2 (version 2: the LZ model's bodies): Dungeon Keeper 2 WADs made here, with stored files and RefPack files
 * (from a small RefPack writer below using every opcode: literal runs, the 2-, 3- and 4-byte matches, the end with
 * literals), decode to their files and are made again bit for bit; a RefPack file costs the record only its opcodes;
 * a stream with bytes after its end is kept RAW; paths come from the name block ('\' separating folders, duplicates
 * ~2, a name outside the block by its index); stored files cost nothing; a stream that does not decode, overlapping
 * files and damaged files and records are refused or read without a crash.
 *
 * VERSION 3 (arc-refpack, 12-28): a WAD whose RefPack files are Bullfrog's encoder's streams (refpackx.h's RPX_TOEND)
 * is made again with a record of layout only (record_kept 0, kind 4 RPX); the test writer's streams (another encoder)
 * and a stream with bytes after its end (version 1's RAW) are refused; a WAD of stored files only (version 1's exact
 * path) is version 3's too.
 *
 * Extra arguments are real DK2 WADs to round-trip too (read only), with their record sizes reported.
 */
#include "psimple.h"
#include "refpackx.h"

static int rp_variant;   /* nonzero: refpack() writes refpackx.h's variant's stream instead of the writer's own */

static const vg_plugin *P;

/* ---- a RefPack writer (greedy, hash chains) -------------------------------------------------------------------- */

static unsigned rp_kinds[5];   /* literal runs, 2-, 3-, 4-byte matches, the end */

static void rp_lits(ptest_buf *b, const unsigned char *p, size_t *L)
{
    while (*L > 3) {
        size_t k = *L & ~(size_t)3;
        if (k > 112) k = 112;
        b_u8(b, 0xE0 + (unsigned)((k - 4) / 4));
        b_put(b, p, k);
        p += k;
        *L -= k;
        ++rp_kinds[0];
    }
}

static void refpack(const unsigned char *d, size_t n, ptest_buf *b)
{
    b_u8(b, 0x10); b_u8(b, 0xFB);
    b_u8(b, (unsigned)(n >> 16) & 255); b_u8(b, (unsigned)(n >> 8) & 255); b_u8(b, (unsigned)n & 255);
    if (rp_variant) {
        unsigned char *o = malloc(2 * n + 64);
        size_t m = rpx_encode(d, n, rp_variant, o, 2 * n + 64);
        b_put(b, o, m);
        free(o);
        return;
    }
    enum { HB = 15 };
    int32_t *head = malloc(sizeof *head << HB), *prev = malloc(sizeof *prev * (n + 1));
    for (size_t i = 0; i < (1u << HB); ++i) head[i] = -1;
#define H(p) ((((unsigned)d[p] << 10) ^ ((unsigned)d[(p) + 1] << 5) ^ d[(p) + 2]) & ((1u << HB) - 1))
    size_t i = 0, lit = 0;
    while (i < n) {
        size_t best = 0, bd = 0;
        if (i + 2 < n) {
            int depth = 0;
            for (int32_t c = head[H(i)]; c >= 0 && depth < 64; c = prev[c], ++depth) {
                size_t dist = i - (size_t)c, k = 0;
                if (dist > 131072) break;
                while (i + k < n && k < 1028 && d[c + k] == d[i + k]) ++k;
                if (k > best) { best = k; bd = dist; }
            }
        }
        int ok = best >= 5 || (best >= 4 && bd <= 16384) || (best >= 3 && bd <= 1024);
        if (ok) {
            size_t L = i - lit;
            rp_lits(b, d + lit, &L);
            const unsigned char *lp = d + i - L;
            size_t dd = bd - 1;
            if (best <= 10 && bd <= 1024) { b_u8(b, (unsigned)(((dd >> 8) << 5) | ((best - 3) << 2) | L)); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[1]; }
            else if (best <= 67 && bd <= 16384) { b_u8(b, 0x80 | (unsigned)(best - 4)); b_u8(b, (unsigned)((L << 6) | (dd >> 8))); b_u8(b, (unsigned)(dd & 255)); ++rp_kinds[2]; }
            else { b_u8(b, 0xC0 | (unsigned)(((dd >> 16) << 4) | (((best - 5) >> 8) << 2) | L)); b_u8(b, (unsigned)((dd >> 8) & 255)); b_u8(b, (unsigned)(dd & 255)); b_u8(b, (unsigned)((best - 5) & 255)); ++rp_kinds[3]; }
            b_put(b, lp, L);
            for (size_t k = 0; k < best; ++k) if (i + k + 2 < n) { unsigned h = H(i + k); prev[i + k] = head[h]; head[h] = (int32_t)(i + k); }
            i += best;
            lit = i;
        } else {
            if (i + 2 < n) { unsigned h = H(i); prev[i] = head[h]; head[h] = (int32_t)i; }
            ++i;
        }
    }
    size_t L = n - lit;
    rp_lits(b, d + lit, &L);
    b_u8(b, 0xFC | (unsigned)L);
    b_put(b, d + n - L, L);
    ++rp_kinds[4];
#undef H
    free(head);
    free(prev);
}

/* ---- DK2 WADs ---------------------------------------------------------------------------------------------------- */

typedef struct dfile { const char *name; const unsigned char *data; size_t n; int comp, junk, share; size_t gap; } dfile;

static void make_dk2(ptest_buf *b, const dfile *f, size_t n)
{
    memset(b, 0, sizeof *b);
    b_put(b, "DWFB", 4);
    b_u32(b, 2);
    b_zeros(b, 64);
    b_u32(b, (uint32_t)n);
    b_u32(b, 0); b_u32(b, 0); b_u32(b, 0);
    size_t ents = b->n;
    b_zeros(b, 40 * n);
    uint32_t *at = calloc(n + 1, sizeof *at), *len = calloc(n + 1, sizeof *len);
    for (size_t i = 0; i < n; ++i) {
        if (f[i].share >= 0) { at[i] = at[f[i].share]; len[i] = len[f[i].share]; continue; }
        b_zeros(b, f[i].gap);
        at[i] = (uint32_t)b->n;
        if (f[i].comp) { refpack(f[i].data, f[i].n, b); if (f[i].junk) b_put(b, "JUNK", 4); }
        else b_put(b, f[i].data, f[i].n);
        len[i] = (uint32_t)(b->n - at[i]);
    }
    uint32_t names = (uint32_t)b->n;
    for (size_t i = 0; i < n; ++i) {
        unsigned char *e = b->p + ents + 40 * i;
        size_t s = f[i].share >= 0 ? (size_t)f[i].share : i;
        p32(e, (uint32_t)(4000 + i));
        p32(e + 4, (uint32_t)b->n);
        p32(e + 8, (uint32_t)strlen(f[i].name) + 1);
        p32(e + 12, at[i]);
        p32(e + 16, len[i]);
        p32(e + 20, f[s].comp ? 4 : 0);
        p32(e + 24, f[s].comp ? (uint32_t)f[s].n : 0);
        b_put(b, f[i].name, strlen(f[i].name) + 1);
    }
    p32(b->p + 0x4C, names);
    p32(b->p + 0x50, (uint32_t)(b->n - names));
    /* the last entry's name: outside the block */
    p32(b->p + ents + 40 * (n - 1) + 4, 7);
    free(at);
    free(len);
}

static void case_dk2(void)
{
    unsigned char *t = ps_bytes(300000, 0), *r = ps_bytes(20000, 1), *z = ps_bytes(5000, 2);
    for (size_t i = 150000; i < 300000; ++i) if (i % 13 == 0) t[i] = r[i % 20000];   /* text with noise: every match kind */
    memcpy(t + 200000, t + 60000, 4000);                                               /* far: a 4-byte match */
    dfile f[] = {
        { "MapRock.png", r, 20000, 0, 0, -1, 0 },
        { "Meshes\\Maiden-Torture.kmf", t, 300000, 1, 0, -1, 0 },
        { "Meshes\\zeros.kmf", z, 5000, 1, 0, -1, 3 },
        { "meshes\\junk.kmf", t + 1000, 3000, 1, 1, -1, 0 },   /* bytes after its stream: RAW */
        { "Meshes\\Maiden-Torture.kmf", t + 7, 9, 1, 0, -1, 0 },
        { "Meshes\\alias.kmf", NULL, 0, 0, 0, 2, 0 },
        { "Empty.txt", NULL, 0, 0, 0, -1, 0 },
        { "tiny", (const unsigned char *)"abc", 3, 1, 0, -1, 0 },   /* only the end's literals */
        { "nameless", r + 100, 50, 0, 0, -1, 0 },
    };
    memset(rp_kinds, 0, sizeof rp_kinds);
    ptest_buf b, c, rec;
    make_dk2(&b, f, 9);
    for (int k = 0; k < 5; ++k) CHECK(rp_kinds[k] > 0);
    CHECK(ps_recognise(P, b.p, b.n) == 1);
    ps_later_version(P, vg_plugin_find("DK2WAD", 2), "dk2 v2", b.p, b.n, 3.0);   /* version 2: RefPack by the LZ model */
    if (ps_round_trip(P, "dk2", b.p, b.n, &c, &rec, 80)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, b.p, b.n, &L, err) == VG_OK);
        CHECK(L.order_ok && L.parents_ok);
        CHECK(ps_member_is(&L, "MapRock.png", c.p, r, 20000));
        CHECK(ps_member_is(&L, "Meshes/Maiden-Torture.kmf", c.p, t, 300000));
        CHECK(ps_member_is(&L, "Meshes/Maiden-Torture.kmf~2", c.p, t + 7, 9));
        CHECK(ps_member_is(&L, "Meshes/zeros.kmf", c.p, z, 5000));
        CHECK(ps_member_is(&L, "Meshes/alias.kmf", c.p, z, 5000));
        CHECK(ps_member_is(&L, "meshes/junk.kmf", c.p, t + 1000, 3000));
        CHECK(ps_member_is(&L, "Empty.txt", c.p, NULL, 0));
        CHECK(ps_member_is(&L, "tiny", c.p, "abc", 3));
        CHECK(ps_member_is(&L, "#8", c.p, r + 100, 50));
        const lmember *m = ps_find(&L, "Meshes");
        CHECK(m && m->kind == VG_DIR);
        CHECK(ps_find(&L, "meshes") != NULL);
        ps_free_listing(&L);
        /* the content: every piece decoded once (alias shares); the record: the directory, the names, the opcodes and
         * the RAW stream, far less than the compressed bytes */
        CHECK(c.n == 20000 + 300000 + 5000 + 3000 + 9 + 3 + 50);
        fprintf(stderr, "  %zu bytes, content %zu, record %zu\n", b.n, c.n, rec.n);
        CHECK(rec.n < b.n - 20000 - 50);   /* less than the compressed bytes: no literal is in it */
        ps_hostile_record(P, &c, &rec, b.n, 56 + 60, 400);
        free(c.p); free(rec.p);
    }
    ps_hostile_container(P, b.p, b.n, 0x58 + 40 * 9, 150);
    /* refused: a stream that does not decode (a match before its first byte), overlapping files, an unknown kind */
    unsigned char *x = malloc(b.n);
    char err[256] = "";
    uint32_t at2 = 0;
    memcpy(&at2, b.p + 0x58 + 40 * 2 + 12, 4);   /* zeros.kmf: 3 zero bytes before it */
    memcpy(x, b.p, b.n);
    x[at2 + 5] = 0x00; x[at2 + 6] = 0x10;         /* the first opcode: a 2-byte match 17 back */
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "before"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n);
    p32(x + 0x58 + 40 * 0 + 16, 20000 + 10);       /* MapRock.png runs into the mesh */
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "overlaps"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n);
    p32(x + 0x58 + 40 * 0 + 20, 2);
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "kind"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n);
    x[at2 + 2] = 0x40;                            /* zeros.kmf's head: 4 MiB from a stream of a few bytes */
    CHECK(ps_decode(P, x, b.n, &c, &rec, err) == VG_ERR && strstr(err, "states more"));
    free(c.p); free(rec.p);
    memcpy(x, b.p, b.n);
    x[2] = 'G';
    CHECK(ps_recognise(P, x, b.n) == 0);
    x[2] = 'F';
    p32(x + 0x48, 1000000);
    CHECK(ps_recognise(P, x, b.n) == 0);
    free(x);
    free(b.p);
    free(t);
    free(r);
    free(z);
}

static void real_dk2(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 50)) {
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.order_ok);
        fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu (%.2f%%)\n", path, n, L.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
        ps_free_listing(&L);
    }
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("DK2WAD", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "a DK2 WAD: stored and RefPack files\n");
    case_dk2();
    for (int i = 1; i < argc; ++i) real_dk2(argv[i]);
    if (argc > 1) return PTEST_DONE();
    /* ---- version 3 ---- */
    P = vg_plugin_find("DK2WAD", 3);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "DK2WAD 3\n");
    unsigned char *t = ps_bytes(300000, 0), *r = ps_bytes(20000, 1), *z = ps_bytes(5000, 2);
    for (size_t i = 150000; i < 300000; ++i) if (i % 13 == 0) t[i] = r[i % 20000];
    memcpy(t + 200000, t + 60000, 4000);
    for (int k = 0; k < 4; ++k) {
        dfile f[] = {
            { "MapRock.png", r, 20000, 0, 0, -1, 0 },
            { "Meshes\\Maiden-Torture.kmf", t, k == 3 ? 0 : 300000, k == 3 ? 0 : 1, 0, -1, 0 },
            { "Meshes\\zeros.kmf", z, 5000, k == 3 ? 0 : 1, 0, -1, 3 },
            { "meshes\\junk.kmf", t + 1000, 3000, k == 3 ? 0 : 1, k == 2, -1, 0 },
            { "Meshes\\alias.kmf", NULL, 0, 0, 0, 2, 0 },
            { "tiny", (const unsigned char *)"abc", 3, k == 3 ? 0 : 1, 0, -1, 0 },
            { "nameless", r + 100, 50, 0, 0, -1, 0 },
        };
        rp_variant = k == 1 ? 0 : RPX_TOEND;
        ptest_buf b, c, rec;
        make_dk2(&b, f, 7);
        char err[256] = "";
        if (k == 0 || k == 3) {
            CHECK(ps_round_trip(P, k ? "dk2v3-stored" : "dk2v3", b.p, b.n, &c, &rec, 60));
            ptest_mem m;
            vg_reader rr = ptest_reader(&m, rec.p, rec.n);
            CHECK(P->record_kept(&rr) == 0);
            if (k == 0) { CHECK(rec.n < 1200); ps_hostile_record(P, &c, &rec, b.n, rec.n, 100); ps_hostile_container(P, b.p, b.n, 600, 60); }
        } else {
            CHECK(ps_decode(P, b.p, b.n, &c, &rec, err) != VG_OK);
            CHECK(strstr(err, k == 1 ? "not made again" : "does not end"));
            if (!strstr(err, k == 1 ? "not made again" : "does not end")) fprintf(stderr, "  k %d: %s\n", k, err);
        }
        free(b.p); free(c.p); free(rec.p);
    }
    free(t); free(r); free(z);
    return PTEST_DONE();
}
