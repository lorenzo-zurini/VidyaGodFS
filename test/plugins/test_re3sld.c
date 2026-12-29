/* test_re3sld.c - the RE3SLD plugin, version 1: mask files made here as Resident Evil 3's are (empty entries, entries of
 * TIM-like images compressed by this test's own writer, padding of zeros or junk) list their masks, decode to them and
 * are made again bit for bit (whole, in pieces, at random places); once with the writer following the model's rule (the
 * record then holds no exception at all) and once choosing at random among the copies, sometimes a shorter or nearer one,
 * sometimes a literal where a copy exists (exceptions of every kind); a stream that does not fill its entry, an entry past
 * the end and a file of empty entries only are refused; damaged records are refused; damaged files never crash it.
 *
 * Extra arguments are real .SLD files (read only): each must list, decode and be made again.
 */
#include "psimple.h"

static const vg_plugin *P;

/* data[0, n) compressed as the game reads it: the count and the items, into out; its size */
static size_t lzw(const unsigned char *d, size_t n, unsigned char *out, int wild)
{
    size_t w = 4, run = 0, items = 0;
    for (size_t pos = 0; pos < n;) {
        unsigned want = n - pos < 17 ? (unsigned)(n - pos) : 17, best = 1, bd = 0, cand[2048], nc = 0;
        for (size_t dist = pos < 2051 ? pos : 2051; dist >= 4; --dist) {    /* farthest first */
            unsigned k = 0;
            while (k < want && d[pos + k] == d[pos + k - dist]) ++k;
            if (k > best) { best = k; bd = (unsigned)dist; nc = 0; }
            if (k == best && k >= 2) cand[nc++] = (unsigned)dist;
        }
        unsigned l = best >= (run && out[run] != 0xFF ? 3u : 2u) ? best : 0;   /* (3 while a run of fewer than 127 is open) */
        if (wild && l) {
            if (ps_rnd() % 29 == 0) l = 0;                         /* a literal where a copy exists */
            else {
                bd = cand[ps_rnd() % nc];
                if (l > 2 && ps_rnd() % 7 == 0) --l;                /* a shorter copy */
            }
        }
        if (!l) {
            if (!run || out[run] == 0xFF) { run = w++; out[run] = 0x80; ++items; }
            out[run]++;
            out[w++] = d[pos++];
        } else {
            unsigned v = (l - 2) << 11 | (bd - 4);
            out[w++] = (unsigned char)(v >> 8);
            out[w++] = (unsigned char)v;
            ++items;
            run = 0;
            pos += l;
        }
    }
    p32(out, (uint32_t)items);
    return w;
}

/* a mask-like image: a TIM header, a CLUT, rows of runs and a 12-byte tail */
static unsigned char *mask(size_t rows, size_t *n)
{
    size_t m = 20 + 512 + 12 + rows * 256 + 12;
    unsigned char *p = calloc(1, m);
    p32(p, 0x10);
    p32(p + 4, 9);
    p32(p + 8, 524);
    for (size_t i = 20; i < 532; ++i) p[i] = (unsigned char)(i * 7);
    p32(p + 532, (uint32_t)(rows * 256 + 12));
    for (size_t r = 0; r < rows; ++r)
        for (size_t x = 0; x < 256; ++x) p[544 + r * 256 + x] = (unsigned char)((x / 16 + r / 3) % 5 == 0 ? ps_rnd() % 4 : (x + r) % 3);
    *n = m;
    return p;
}

/* a file of entries: rows[i] 0 for an empty entry; pad junk when junk */
static unsigned char *sld(const size_t *rows, unsigned ne, int wild, int junk, size_t *outn, unsigned char ***imgs, size_t *imgn)
{
    ptest_buf f = { 0 };
    *imgs = calloc(ne, sizeof **imgs);
    for (unsigned i = 0; i < ne; ++i) {
        if (!rows[i]) { b_zeros(&f, 8); continue; }
        size_t n;
        unsigned char *img = mask(rows[i], &n), *z = malloc(2 * n + 64);
        (*imgs)[i] = img;
        imgn[i] = n;
        size_t zn = lzw(img, n, z, wild), pad = (4 - zn % 4) % 4;
        b_u32(&f, 1);
        b_u32(&f, (uint32_t)(8 + zn + pad));
        b_put(&f, z, zn);
        for (size_t k = 0; k < pad; ++k) b_u8(&f, junk ? 0xA5 + (unsigned)k : 0);
        free(z);
    }
    *outn = f.n;
    return f.p;
}

static void case_made(void)
{
    size_t rows[] = { 0, 12, 0, 0, 40, 3, 0 }, imgn[7];
    unsigned ne = 7;
    for (int wild = 0; wild < 2; ++wild) {
        size_t n;
        unsigned char **imgs;
        unsigned char *a = sld(rows, ne, wild, wild, &n, &imgs, imgn);
        CHECK(ps_recognise(P, a, n) == 1);
        listing L;
        char err[256] = "";
        CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.n == 3 && L.order_ok);
        ptest_buf c, r;
        int ok = ps_round_trip(P, wild ? "wild" : "model", a, n, &c, &r, 80);
        CHECK(ok);
        const char *names[] = { "01.tim", "04.tim", "05.tim" };
        unsigned idx[] = { 1, 4, 5 };
        for (int k = 0; ok && k < 3; ++k) {
            const lmember *m = ps_find(&L, names[k]);
            CHECK(m && m->size == imgn[idx[k]] && memcmp(c.p + m->at, imgs[idx[k]], imgn[idx[k]]) == 0);
        }
        if (ok && !wild) {                     /* no exception: the head, 7 kinds, 3 * (13 bytes, no padding, a zero count) */
            size_t pads = 0;
            for (size_t p = 0; p < n;) {
                uint32_t fl = a[p] | a[p + 1] << 8, sz = a[p + 4] | a[p + 5] << 8 | (uint32_t)a[p + 6] << 16;
                if (!fl) { p += 8; continue; }
                uint32_t cnt = a[p + 8] | a[p + 9] << 8 | (uint32_t)a[p + 10] << 16;
                size_t q = p + 12;
                for (uint32_t i = 0; i < cnt; ++i) q += a[q] & 0x80 ? 1 + (a[q] & 0x7F) : 2;
                pads += p + sz - q;
                p += sz;
            }
            CHECK(r.n == 12 + 7 + 3 * (13 + 1) + pads);
        }
        if (ok && wild) {
            ps_hostile_container(P, a, n, 400, 60);
            ps_hostile_record(P, &c, &r, n, 64, 120);
            ptest_mem cm, rm;
            vg_reader cr = ptest_reader(&cm, c.p, c.n), rd = ptest_reader(&rm, r.p, r.n - 1);
            CHECK(P->encoded_size(&cr, &rd, err, sizeof err) == UINT64_MAX);
            cr = ptest_reader(&cm, c.p, c.n - 1);
            rd = ptest_reader(&rm, r.p, r.n);
            CHECK(P->encoder_open(&cr, &rd, err, sizeof err) == NULL);
        }
        if (ok) fprintf(stderr, "  %s: file %zu bytes, content %zu, record %zu\n", wild ? "wild" : "model", n, c.n, r.n);
        ps_free_listing(&L);
        free(c.p);
        free(r.p);
        for (unsigned i = 0; i < ne; ++i) free(imgs[i]);
        free(imgs);
        free(a);
    }
}

static void case_refused(void)
{
    size_t rows[] = { 0, 6 }, imgn[2];
    size_t n;
    unsigned char **imgs;
    unsigned char *a = sld(rows, 2, 0, 0, &n, &imgs, imgn);
    listing L;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    CHECK(ps_recognise(P, a, n - 4) == 0);                   /* the entry passes the end */
    a[8 + 9] ^= 0x04;                                        /* its item count 1024 off: the stream does not fill it */
    CHECK(ps_list(P, a, n, &L, err) == VG_ERR);
    ps_free_listing(&L);
    a[8 + 9] ^= 0x04;
    a[8] = 2;                                                /* a flag other than 0 and 1 */
    CHECK(ps_recognise(P, a, n) == 0);
    unsigned char e0[16] = { 1, 0, 0, 0, 16, 0, 0, 0, 2, 0, 0, 0, 0x80, 0x81, 'A', 0 };   /* a run of no bytes (the game's loop would never end) */
    CHECK(ps_list(P, e0, 16, &L, err) == VG_ERR);
    ps_free_listing(&L);
    e0[8] = 1;
    e0[12] = 0x81;
    e0[13] = 'A';
    e0[14] = 0;
    CHECK(ps_list(P, e0, 16, &L, err) == VG_OK && L.n == 1);   /* (one literal and 2 bytes of padding: taken) */
    ps_free_listing(&L);
    unsigned char z[24] = { 0 };                             /* empty entries only */
    CHECK(ps_recognise(P, z, 24) == 0);
    free(imgs[1]);
    free(imgs);
    free(a);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    int ok = ps_round_trip(P, path, a, n, &c, &r, 10);
    fprintf(stderr, "  %s: %zu bytes, %zu masks, content %zu bytes, record %zu bytes, made again: %s\n", path, n, L.n, c.n, r.n, ok ? "yes" : "NO");
    ps_free_listing(&L);
    free(c.p);
    free(r.p);
    free(a);
}

/* ---- version 2 (arc-capcom): the masks with no exception, or the file is refused ---- */
static void case_v2(void)
{
    const vg_plugin *P1 = vg_plugin_find("RE3SLD", 1), *P2 = vg_plugin_find("RE3SLD", 2);
    CHECK(P1 && P2 && P2->record_kept && P2->nsides == 0);
    if (!P1 || !P2) return;
    size_t rows[] = { 0, 12, 0, 0, 40, 3, 0 }, imgn[7];
    unsigned ne = 7;
    char err[256] = "";
    for (int wild = 0; wild < 2; ++wild) {
        size_t n;
        unsigned char **imgs;
        unsigned char *a = sld(rows, ne, wild, 1, &n, &imgs, imgn);
        ptest_buf c, r, c1, r1;
        if (!wild) {
            /* version 1's exact path carried: the model's own masks, junk padding as layout */
            CHECK(ps_round_trip(P2, "v2 model", a, n, &c, &r, 60));
            ptest_mem cm, rm;
            vg_reader rd = ptest_reader(&rm, r.p, r.n), cr = ptest_reader(&cm, c.p, c.n);
            CHECK(P2->record_kept(&rd) == 0);
            CHECK(P1->encoder_open(&cr, &rd, err, sizeof err) == NULL);
            CHECK(ps_decode(P1, a, n, &c1, &r1, err) == VG_OK);
            vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rd1 = ptest_reader(&rm, r1.p, r1.n);
            CHECK(P2->encoder_open(&cr1, &rd1, err, sizeof err) == NULL);
            CHECK(P2->record_kept(&rd1) == UINT64_MAX);
            free(c1.p); free(r1.p);
        } else {
            /* exceptions needed: version 1 keeps them, version 2 refuses the file */
            CHECK(ps_decode(P1, a, n, &c1, &r1, err) == VG_OK);
            /* version 1's record with version 2's magic still holds exceptions: refused */
            memcpy(r1.p, "VGRE3SL2", 8);
            ptest_mem cm, rm;
            vg_reader cr1 = ptest_reader(&cm, c1.p, c1.n), rd1 = ptest_reader(&rm, r1.p, r1.n);
            CHECK(P2->encoder_open(&cr1, &rd1, err, sizeof err) == NULL);
            CHECK(P2->record_kept(&rd1) == UINT64_MAX);
            free(c1.p); free(r1.p);
            CHECK(ps_decode(P2, a, n, &c, &r, err) == VG_ERR && strstr(err, "the model does not make"));
        }
        free(c.p); free(r.p);
        for (unsigned i = 0; i < ne; ++i) free(imgs[i]);
        free(imgs);
        free(a);
    }
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("RE3SLD", getenv("RE3SLD_VER") ? atoi(getenv("RE3SLD_VER")) : 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    fprintf(stderr, "masks made here\n");
    case_made();
    fprintf(stderr, "refused\n");
    case_refused();
    fprintf(stderr, "version 2\n");
    case_v2();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
