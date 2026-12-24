/* test_vfs4a.c - the VFS4A plugin, versions 1, 2 and 3 (src/plugins/vfs4a.c; version 2: QuickLZ chunks by the LZ model; version 3: Metro 2033's update packages, content.upkN, with their own file table): 4A Games .vfs archives with their index as side input 1.
 * Synthetic archives of both kinds: Last Light Redux (.vfx; stored files, LZ4 blocks made by lz4 r117's stream, blocks
 * made by another LZ4 compressor kept as ops, duplicates, an empty file) and Metro 2033 (.vfi; QuickLZ level 3 chunks
 * whose matches reach into earlier chunks, stored chunks); damaged archives and indexes; then real ones given on the
 * command line as pairs: archive index (`--version N` before them: that plugin version, 1 by default). case_upk (version 3):
 * an update package beside a .vfi that names no archive of its size: versions 1 and 2 refuse it, version 3 lists and
 * decodes it with version 2's record layout (version 2's encoder closes it); a .vfs gives version 2's very record;
 * damaged packages (the trailer's GUID, the head's word, sub-chunk 2, the table cut) refused. VFS4A_V3_ONLY runs it alone. */
#include "lz4x.h"

#include "ppc.h"

static unsigned char *TEXT, *MIXED, *RAND;
static const size_t TEXT_N = 300000, MIXED_N = 250000, RAND_N = 40000;
static const unsigned char GUID[16] = { 0x78, 0xb9, 0x8e, 0xf4, 0x7e, 0xaf, 0xb0, 0x42, 0xbf, 0x37, 0xd2, 0x09, 0x7a, 0x92, 0xaf, 0x9a };

static void make_sources(void)
{
    static const char *words[] = { "metro ", "station ", "tunnel ", "ranger ", "artyom ", "filter ", "mask ", "ammo " };
    TEXT = malloc(TEXT_N); MIXED = malloc(MIXED_N); RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < MIXED_N; ++i) MIXED[i] = (unsigned char)(i % 7 ? 'a' + rnd() % 5 : rnd());
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

/* ---- LZ4 blocks ------------------------------------------------------------------------------------------------------ */

/* lz4 r117's linked blocks of d[0, n), blk bytes each, as the format holds them */
static void l117_file(ptest_buf *o, const unsigned char *d, size_t n, size_t blk)
{
    unsigned char *out = malloc(LZ4X_BOUND(blk));
    lz4x *s = lz4x_new();
    lz4x_r117_reset(s, 4u << 20);
    for (size_t at = 0; at < n; at += blk) {
        size_t k = n - at < blk ? n - at : blk;
        long c = lz4x_r117_block(s, d + at, k, out);
        w32(o, (uint32_t)c + 8); w32(o, (uint32_t)k); wbytes(o, out, (size_t)c);
    }
    lz4x_free(s);
    free(out);
}

/* another LZ4 compressor: greedy, the longest match of 4+ bytes among the last 64 places, each block alone */
static void other_lz4_block(ptest_buf *o, const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    size_t anchor = 0, i = 0;
    while (n >= 13 && i + 12 < n) {
        size_t best = 0, bo = 0;
        for (size_t back = 1; back <= 64 && back <= i; ++back) {
            size_t L = 0;
            while (i + L + 5 < n && d[i + L] == d[i - back + L]) ++L;
            if (L > best) { best = L; bo = back; }
        }
        if (best < 4) { ++i; continue; }
        size_t ll = i - anchor, ml = best - 4;
        w8(&b, (unsigned)((ll >= 15 ? 15 : ll) << 4 | (ml >= 15 ? 15 : ml)));
        if (ll >= 15) { size_t x = ll - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
        wbytes(&b, d + anchor, ll);
        w16(&b, (unsigned)bo);
        if (ml >= 15) { size_t x = ml - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
        i += best;
        anchor = i;
    }
    size_t ll = n - anchor;
    w8(&b, (unsigned)((ll >= 15 ? 15 : ll) << 4));
    if (ll >= 15) { size_t x = ll - 15; while (x >= 255) { w8(&b, 255); x -= 255; } w8(&b, (unsigned)x); }
    wbytes(&b, d + anchor, ll);
    w32(o, (uint32_t)b.n + 8); w32(o, (uint32_t)n); wbytes(o, b.p, b.n);
    free(b.p);
}

/* ---- QuickLZ level 3 chunks (a plain greedy compressor: every match form, history across chunks) -------------------- */

static void qlz_chunk(ptest_buf *o, const unsigned char *hist, size_t at, size_t dn)
{
    ptest_buf body = { 0 }, items = { 0 };
    uint32_t cw = 0;
    int nb = 0;
    unsigned char code[4];
    size_t pos = at, end = at + dn;
    #define FLUSH_CW() do { cw |= 1u << 31; w32(&body, cw); wbytes(&body, items.p, items.n); items.n = 0; cw = 0; nb = 0; } while (0)
    while (pos < end) {
        size_t best = 0, bo = 0;
        if (pos + 3 + 11 <= end)
            for (size_t back = 3; back <= 3000 && back <= pos; back += (back < 100 ? 1 : 37)) {
                size_t L = 0;
                while (L < 258 && pos + L + 11 < end && hist[pos + L] == hist[pos - back + L]) ++L;
                if (L > best) { best = L; bo = back; }
            }
        int k;
        if (best >= 3) {
            uint32_t f;
            if (best == 3 && bo < 64) { f = (uint32_t)bo << 2; k = 1; }
            else if (best == 3 && bo < 16384) { f = (uint32_t)bo << 2 | 1; k = 2; }
            else if (best <= 18 && bo < 1024) { f = (uint32_t)bo << 6 | (uint32_t)(best - 3) << 2 | 2; k = 2; }
            else if (best <= 33) { f = (uint32_t)bo << 7 | (uint32_t)(best - 2) << 2 | 3; k = 3; }
            else { f = (uint32_t)bo << 15 | (uint32_t)(best - 3) << 7 | 3; k = 4; }
            for (int j = 0; j < k; ++j) code[j] = (unsigned char)(f >> (8 * j));
            cw |= 1u << nb;
            wbytes(&items, code, (size_t)k);
            pos += best;
        } else {
            w8(&items, hist[pos]);
            pos += 1;
        }
        if (++nb == 31) FLUSH_CW();
    }
    if (nb) FLUSH_CW();
    #undef FLUSH_CW
    size_t cc = body.n + 3;
    if (cc > 255 || dn > 255) { cc = body.n + 9; w8(o, 0x7f); w32(o, (uint32_t)cc); w32(o, (uint32_t)dn); }
    else { w8(o, 0x7d); w8(o, (unsigned)cc); w8(o, (unsigned)dn); }
    wbytes(o, body.p, body.n);
    free(body.p); free(items.p);
}

static void qlz_file(ptest_buf *o, const unsigned char *d, size_t n, size_t chunk, int stored_every)
{
    for (size_t at = 0, i = 0; at < n; at += chunk, ++i) {
        size_t k = n - at < chunk ? n - at : chunk;
        if (stored_every && i % stored_every == 1) {
            if (k + 3 <= 255) { w8(o, 0x7c); w8(o, (unsigned)(k + 3)); w8(o, (unsigned)k); }
            else { w8(o, 0x7e); w32(o, (uint32_t)(k + 9)); w32(o, (uint32_t)k); }
            wbytes(o, d + at, k);
        } else qlz_chunk(o, d, at, k);
    }
}

/* ---- archives ----------------------------------------------------------------------------------------------------- */

enum { M_STORED, M_L117, M_OTHER, M_QLZ, M_QLZS, M_EMPTY };
typedef struct vfile { const char *name; const unsigned char *d; size_t n; int mode; } vfile;

typedef struct built { ptest_buf arc, idx; } built;

static void arc_body(built *B, const vfile *f, int nf, uint32_t *off, uint32_t *cs, int dup)
{
    w32(&B->arc, 0); w32(&B->arc, 0x06225 + (uint32_t)nf);
    for (int i = 0; i < nf + dup; ++i) {
        const vfile *v = &f[i < nf ? i : 0];
        size_t at = B->arc.n;
        if (i >= nf || v->mode == M_STORED) wbytes(&B->arc, v->d, v->n);
        else if (v->mode == M_L117) l117_file(&B->arc, v->d, v->n, 20000);
        else if (v->mode == M_OTHER) { for (size_t a = 0; a < v->n; a += 30000) other_lz4_block(&B->arc, v->d + a, v->n - a < 30000 ? v->n - a : 30000); }
        else if (v->mode == M_QLZ) qlz_file(&B->arc, v->d, v->n, 50000, 0);
        else if (v->mode == M_QLZS) qlz_file(&B->arc, v->d, v->n, 40000, 2);
        off[i] = v->mode == M_EMPTY ? 0 : (uint32_t)at;
        cs[i] = (uint32_t)(B->arc.n - at);
    }
    w32(&B->arc, 3); w32(&B->arc, 16); wbytes(&B->arc, GUID, 16);
}

static void xname(ptest_buf *b, const char *s, unsigned key)
{
    size_t L = strlen(s);
    w8(b, (unsigned)L + 1); w8(b, key);
    for (size_t i = 0; i < L; ++i) w8(b, (unsigned char)s[i] ^ key);
    w8(b, 0);
}

/* a Redux archive and its .vfx: root, folder "content", the files; with dup, a duplicate of the first file */
static built make_vfx(const vfile *f, int nf, int dup)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, dup);
    ptest_buf *x = &B.idx;
    w32(x, 1); w32(x, 1); wbytes(x, GUID, 16); w32(x, 2); w32(x, (uint32_t)nf + 2); w32(x, (uint32_t)dup);
    wbytes(x, "content00.vfs0", 15); w32(x, 2); wbytes(x, "2034\\000", 9); wbytes(x, "2034\\l00", 9); w32(x, (uint32_t)B.arc.n);
    wbytes(x, "content01.vfs0", 15); w32(x, 0); w32(x, (uint32_t)B.arc.n + 1);
    w16(x, 8); w16(x, 1); w32(x, 1); xname(x, "", 0);
    w16(x, 8); w16(x, (unsigned)nf); w32(x, 2); xname(x, "content", 0xA9);
    for (int i = 0; i < nf; ++i) {
        w16(x, 0); w16(x, 0); w32(x, off[i]); w32(x, (uint32_t)f[i].n); w32(x, cs[i]); xname(x, f[i].name, 0x30 + (unsigned)i);
    }
    for (int i = 0; i < dup; ++i) { w16(x, 0); w16(x, 0); w32(x, off[nf + i]); w32(x, (uint32_t)f[0].n); w32(x, cs[nf + i]); w32(x, 2); }
    w32(x, 0); w32(x, 0);
    return B;
}

/* a Metro 2033 archive and its .vfi (two archives: this one, number 1, and another) */
static built make_vfi(const vfile *f, int nf)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, 0);
    ptest_buf *x = &B.idx, files = { 0 };
    w32(x, 0xFFFFFFFFu); w32(x, 20); w32(x, 0); wbytes(x, GUID, 16);
    w32(x, 0); w32(x, 8 + 16 + 8 + 0 + 8 + 4);
    w32(x, 0); w32(x, 16); wbytes(x, "videos.vfs0", 12); w32(x, 5);
    w32(x, 1); w32(x, 0); w32(x, 2); w32(x, 4); w32(x, 0);
    for (int i = 0; i < nf; ++i) {
        char nm[256];
        snprintf(nm, sizeof nm, "content\\%s", f[i].name);
        uint32_t h = 0x9E3779B1u * (uint32_t)(i + 7);
        w32(&files, h); w32(&files, off[i]); w32(&files, (uint32_t)f[i].n); w32(&files, cs[i]);
        size_t L = strlen(nm);
        w32(&files, (uint32_t)L + 1);
        for (size_t k = 0; k < L; ++k) w8(&files, (unsigned char)nm[k] ^ (h & 0xFF));
        w8(&files, 0);
    }
    w32(x, 1); w32(x, (uint32_t)(8 + 17 + 8 + files.n + 8 + 4));
    w32(x, 0); w32(x, 17); wbytes(x, "content.vfs0\0", 13); w32(x, (uint32_t)B.arc.n);
    w32(x, 1); w32(x, (uint32_t)files.n); wbytes(x, files.p, files.n);
    w32(x, 2); w32(x, 4); w32(x, 0);
    free(files.p);
    return B;
}

static void use_side(const built *B) { SIDE = B->idx.p; SIDE_N = B->idx.n; }
static void free_built(built *B) { free(B->arc.p); free(B->idx.p); }

static void expect(const built *B, const vfile *f, int nf, const char *prefix, const char *want_stats)
{
    use_side(B);
    listing l;
    char err[256] = "";
    int ok = do_list(B->arc.p, B->arc.n, &l, err) == VG_OK;
    CHECK(ok);
    if (!ok) fprintf(stderr, "  list: %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip(prefix, B->arc.p, B->arc.n, &c, &r, 60, stats));
    for (int i = 0; i < nf; ++i) {
        char p[256];
        snprintf(p, sizeof p, "content/%s", f[i].name);
        for (char *q = p; *q; ++q) if (*q == '\\') *q = '/';
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    if (want_stats && !strstr(stats, want_stats)) { CHECK(0); fprintf(stderr, "  %s: %s (wanted \"%s\")\n", prefix, stats, want_stats); }
    free_listing(&l);
    free(c.p); free(r.p);
}

static void case_redux(void)
{
    vfile f[] = {
        { "config.bin", TEXT, 5000, M_STORED },
        { "textures\\a.dds", TEXT, TEXT_N, M_L117 },
        { "textures\\b.dds", MIXED, MIXED_N, M_L117 },
        { "other.bin", MIXED, 70000, M_OTHER },
        { "empty.txt", TEXT, 0, M_EMPTY },
        { "rand.bin", RAND, RAND_N, M_L117 },
    };
    built B = make_vfx(f, 6, 1);
    expect(&B, f, 6, "redux", "2 stored, 30 lz4 r117 blocks, 3 LZ4 blocks by ops");
    /* the duplicate: the first file's name again, its own bytes */
    listing l;
    char err[256];
    use_side(&B);
    CHECK(do_list(B.arc.p, B.arc.n, &l, err) == VG_OK && find_member(&l, "content/config.bin~2") != NULL && find_member(&l, "content/empty.txt") != NULL);
    free_listing(&l);
    /* the record costs lz4 r117's blocks nothing: far less than the files it stands for */
    ptest_buf c, r;
    CHECK(do_decode(B.arc.p, B.arc.n, &c, &r, err) == VG_OK && r.n < 5000 + 70000 / 2);
    free(c.p); free(r.p);
    fuzz_archive("redux", B.arc.p, B.arc.n, 150);
    fuzz_record("redux", B.arc.p, B.arc.n, 200);
    /* damaged: an LZ4 block that reaches before its file */
    {
        built D = make_vfx(f + 1, 1, 0);
        use_side(&D);
        D.arc.p[8 + 8 + 2 + 30] ^= 0xFF;
        ptest_buf c2, r2;
        int rc = do_decode(D.arc.p, D.arc.n, &c2, &r2, err);
        CHECK(rc == VG_ERR || (r2.n > 0));   /* either refused, or (a flip inside literals) still bit for bit */
        free(c2.p); free(r2.p);
        D.arc.p[8 + 8 + 2 + 30] ^= 0xFF;
        p32(D.arc.p + 8 + 4, 1u << 30);      /* the first block states a decoded size larger than its file's */
        CHECK(do_decode(D.arc.p, D.arc.n, &c2, &r2, err) == VG_ERR && strstr(err, "fit"));
        free(c2.p); free(r2.p);
        free_built(&D);
    }
    /* the archive's trailer must carry the index's GUID, and the index must name an archive of its size */
    {
        built D = make_vfx(f, 2, 0);
        use_side(&D);
        D.arc.p[D.arc.n - 1] ^= 1;
        listing l2;
        CHECK(do_list(D.arc.p, D.arc.n, &l2, err) == VG_ERR && strstr(err, "GUID"));
        free_listing(&l2);
        D.arc.p[D.arc.n - 1] ^= 1;
        CHECK(do_list(D.arc.p, D.arc.n - 1, &l2, err) == VG_ERR);
        free_listing(&l2);
        free_built(&D);
    }
    SIDE = B.idx.p; SIDE_N = B.idx.n;
    /* the index damaged: refused or read, never a crash */
    for (int k = 0; k < 200; ++k) {
        unsigned char *ix = malloc(B.idx.n);
        memcpy(ix, B.idx.p, B.idx.n);
        size_t m = B.idx.n;
        if (k % 2) m = (size_t)(rnd() % B.idx.n); else ix[rnd() % B.idx.n] ^= (unsigned char)(1 + rnd() % 255);
        SIDE = ix; SIDE_N = m;
        listing l2;
        (void)do_list(B.arc.p, B.arc.n, &l2, err);
        free_listing(&l2);
        ptest_buf c2, r2;
        if (do_decode(B.arc.p, B.arc.n, &c2, &r2, err) == VG_OK) {
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c2.p, c2.n), rr = ptest_reader(&rm, r2.p, r2.n);
            void *e = do_open(&cr, &rr, err);
            unsigned char *o = malloc(B.arc.n);
            CHECK(e && enc_range(e, 0, o, B.arc.n) == VG_OK && memcmp(o, B.arc.p, B.arc.n) == 0);
            if (e) P->encoder_close(e);
            free(o);
        }
        free(c2.p); free(r2.p);
        free(ix);
    }
    free_built(&B);
}

static void case_2033(void)
{
    vfile f[] = {
        { "sounds\\a.ogg", RAND, RAND_N, M_STORED },
        { "shaders\\text.bin", TEXT, TEXT_N, M_QLZ },
        { "maps\\mixed.bin", MIXED, MIXED_N, M_QLZS },
        { "small.txt", TEXT, 40, M_QLZ },
        { "tiny.txt", TEXT, 7, M_QLZ },
    };
    built B = make_vfi(f, 5);
    expect(&B, f, 5, "2033", "1 stored, 0 lz4 r117 blocks, 0 LZ4 blocks by ops, 15 QuickLZ chunks by ops, 0 kept");
    /* version 2: QuickLZ chunks by the LZ model, their history the file's chunks before (fetched at random places) */
    use_side(&B);
    later_version("2033 v2", vg_plugin_find("VFS4A", 2), B.arc.p, B.arc.n, "QuickLZ chunks by the model", 1.5);
    fuzz_archive("2033", B.arc.p, B.arc.n, 150);
    fuzz_record("2033", B.arc.p, B.arc.n, 200);
    /* a chunk that states more decoded bytes than its file's: refused */
    {
        use_side(&B);
        unsigned char *a = malloc(B.arc.n);
        memcpy(a, B.arc.p, B.arc.n);
        size_t at = 8 + RAND_N;     /* text.bin's first chunk: 0x7f, its size, its decoded size */
        CHECK(a[at] == 0x7f);
        p32(a + at + 5, g32(a + at + 5) + 1);
        ptest_buf c, r;
        char err[256];
        CHECK(do_decode(a, B.arc.n, &c, &r, err) == VG_ERR);
        free(c.p); free(r.p); free(a);
    }
    free_built(&B);
}

/* an update package (content.upkN): the files' data, then its own sub-chunk 1, sub-chunk 2 and the trailer */
static void make_upk(ptest_buf *o, const vfile *f, int nf)
{
    built B = { { 0 }, { 0 } };
    uint32_t off[16], cs[16];
    arc_body(&B, f, nf, off, cs, 0);
    size_t data_end = B.arc.n - 24;
    p32(B.arc.p + 4, (uint32_t)(data_end - 8));
    ptest_buf files = { 0 };
    for (int i = 0; i < nf; ++i) {
        char nm[256];
        snprintf(nm, sizeof nm, "content\\%s", f[i].name);
        uint32_t h = f[i].mode == M_EMPTY ? 0 : 0x85EBCA6Bu * (uint32_t)(i + 3);
        w32(&files, h); w32(&files, f[i].mode == M_EMPTY ? (uint32_t)data_end : off[i]); w32(&files, (uint32_t)f[i].n); w32(&files, cs[i]);
        size_t L = strlen(nm);
        w32(&files, (uint32_t)L + 1);
        for (size_t k = 0; k < L; ++k) w8(&files, (unsigned char)nm[k] ^ (h & 0xFF));
        w8(&files, 0);
    }
    wbytes(o, B.arc.p, data_end);
    w32(o, 1); w32(o, (uint32_t)files.n); wbytes(o, files.p, files.n);
    w32(o, 2); w32(o, 4); w32(o, 0);
    w32(o, 3); w32(o, 16); wbytes(o, GUID, 16);
    free(files.p); free(B.arc.p);
}

static void case_upk(void)
{
    const vg_plugin *P1 = vg_plugin_find("VFS4A", 1), *P2 = vg_plugin_find("VFS4A", 2), *P3 = vg_plugin_find("VFS4A", 3);
    CHECK(P1 && P2 && P3 && P3->nsides == 1);
    if (!P1 || !P2 || !P3) return;
    vfile f[] = {
        { "scripts.bin", TEXT, TEXT_N, M_QLZ },
        { "maps\\l01\\level.bin", RAND, RAND_N, M_STORED },
        { "maps\\l01\\nav_map.pc", TEXT, 0, M_EMPTY },
        { "textures\\mixed.512", MIXED, MIXED_N, M_QLZS },
    };
    vfile g[] = { { "other.bin", TEXT, 9000, M_QLZ } };
    built S = make_vfi(g, 1);              /* the folder's index: its archives are videos.vfs0 and content.vfs0, not this */
    ptest_buf u = { 0 };
    make_upk(&u, f, 4);
    use_side(&S);
    char err[256] = "";
    listing l;
    /* versions 1 and 2: no archive of the index has its size */
    P = P1;
    CHECK(do_list(u.p, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
    free_listing(&l);
    P = P2;
    CHECK(do_list(u.p, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
    free_listing(&l);
    /* version 3: its own table */
    P = P3;
    int ok = do_list(u.p, u.n, &l, err) == VG_OK;
    size_t nfiles = 0;
    for (size_t k = 0; k < l.n; ++k) nfiles += l.m[k].kind == VG_FILE;
    CHECK(ok && nfiles == 4 && l.n == 8 && l.order_ok && l.parents_ok);   /* (and its four folders) */
    if (!ok) fprintf(stderr, "  upk: list: %s\n", err);
    else if (nfiles != 4 || !l.order_ok || !l.parents_ok) { fprintf(stderr, "  upk: %zu members, order %d, parents %d\n", l.n, l.order_ok, l.parents_ok); for (size_t k = 0; k < l.n; ++k) fprintf(stderr, "    %s\n", l.m[k].path); }
    ptest_buf c, r;
    char stats[256] = "";
    CHECK(round_trip("upk v3", u.p, u.n, &c, &r, 60, stats));
    check_member(&l, &c, "content/scripts.bin", TEXT, TEXT_N);
    check_member(&l, &c, "content/maps/l01/level.bin", RAND, RAND_N);
    check_member(&l, &c, "content/textures/mixed.512", MIXED, MIXED_N);
    const lmember *e = find_member(&l, "content/maps/l01/nav_map.pc");
    CHECK(e && e->size == 0);
    CHECK(c.n == TEXT_N + RAND_N + MIXED_N);
    CHECK(strstr(stats, "1 stored") != NULL);
    free_listing(&l);
    /* the record is version 2's layout: version 2's encoder makes the package again from it */
    P = P2;
    {
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n);
        void *en = do_open(&cr, &rr, err);
        unsigned char *o = malloc(u.n);
        CHECK(en && do_size(&cr, &rr, err) == u.n && enc_range(en, 0, o, u.n) == VG_OK && memcmp(o, u.p, u.n) == 0);
        if (en) P->encoder_close(en);
        free(o);
    }
    free(c.p); free(r.p);
    /* a .vfs of the index: version 3's record is version 2's, byte for byte */
    {
        use_side(&S);
        ptest_buf c2, r2, c3, r3;
        P = P2;
        CHECK(do_decode(S.arc.p, S.arc.n, &c2, &r2, err) == VG_OK);
        P = P3;
        CHECK(do_decode(S.arc.p, S.arc.n, &c3, &r3, err) == VG_OK);
        CHECK(r2.n == r3.n && memcmp(r2.p, r3.p, r2.n) == 0 && c2.n == c3.n && memcmp(c2.p, c3.p, c2.n) == 0);
        free(c2.p); free(r2.p); free(c3.p); free(r3.p);
    }
    /* damaged packages: refused, never a made-up table */
    P = P3;
    {
        unsigned char *a = malloc(u.n);
        memcpy(a, u.p, u.n);
        a[u.n - 1] ^= 1;                                   /* the trailer's GUID is not the index's */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "GUID"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + 4, g32(a + 4) + 1);                        /* the head's word misses sub-chunk 1 */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + u.n - 36 + 8, 7);                          /* sub-chunk 2's zero word */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "no archive of the index has this container's size"));
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + u.n - 36, 5);                              /* sub-chunk 2's id */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR);
        free_listing(&l);
        memcpy(a, u.p, u.n);
        size_t t1 = 8 + g32(a + 4);                        /* sub-chunk 1 a byte longer than the tail leaves it */
        p32(a + t1 + 4, g32(a + t1 + 4) + 1);
        CHECK(do_list(a, u.n, &l, err) == VG_ERR);
        free_listing(&l);
        memcpy(a, u.p, u.n);
        p32(a + t1 + 8 + 16, 0x7FFFFFFF);                  /* the first name's length past the table */
        CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "own file table"));
        free_listing(&l);
        {
            /* the table's last entry (mixed.512, the last file's bytes) 7 bytes longer: its bytes reach into the table */
            memcpy(a, u.p, u.n);
            size_t r2 = t1 + 8, fend = t1 + 8 + g32(a + t1 + 4);
            while (r2 < fend) {
                uint32_t L2 = g32(a + r2 + 16);
                if (r2 + 20 + L2 >= fend) break;
                r2 += 20 + L2;
            }
            p32(a + r2 + 12, g32(a + r2 + 12) + 7);
            CHECK(do_list(a, u.n, &l, err) == VG_ERR && strstr(err, "runs into the table"));
            free_listing(&l);
            /* sub-chunk 1 short by exactly its last entry (the rest still reads as whole entries): refused, never a
             * table with a file left out */
            memcpy(a, u.p, u.n);
            p32(a + t1 + 4, (uint32_t)(r2 - (t1 + 8)));
            CHECK(do_list(a, u.n, &l, err) == VG_ERR);
            free_listing(&l);
        }
        free(a);
    }
    use_side(&S);
    fuzz_archive("upk v3", u.p, u.n, 150);
    fuzz_record("upk v3", u.p, u.n, 150);
    P = P1;
    free(u.p);
    free_built(&S);
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("VFS4A", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 1 && P->decode_sides && P->encoder_open_sides && !P->decode);
    make_sources();
    if (!getenv("VFS4A_V3_ONLY")) {
        fprintf(stderr, "Last Light Redux (.vfx, LZ4)\n");
        case_redux();
        fprintf(stderr, "Metro 2033 (.vfi, QuickLZ)\n");
        case_2033();
    }
    fprintf(stderr, "Metro 2033 update packages (version 3)\n");
    case_upk();
    for (int i = 1; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "--version") == 0) {   /* the real files after it: that plugin version */
            P = vg_plugin_find("VFS4A", (uint32_t)atoi(argv[i + 1]));
            CHECK(P != NULL);
            if (!P) break;
            fprintf(stderr, "real files with VFS4A %u\n", P->version);
            continue;
        }
        real_file(argv[i], argv[i + 1]);
    }
    free(TEXT); free(MIXED); free(RAND);
    return PTEST_DONE();
}
