/* test_qtm.c - Quantum (qtm.h): frames we make (qtm_compress over a greedy parse: literals, matches of 3, 4 and more,
 * near and far, raw bits of every width) decode back to their bytes, give back their parse, and their parse and tail make
 * them again bit for bit, frame after frame with the models carried over; a cut payload, bytes after a frame, a parse
 * that does not fit and a damaged payload are refused, never a crash.
 *
 * Extra arguments are real cabinets: every Quantum folder's frames decoded and made again from their parse and tail. Only
 * real frames tell the models' constants (+8 a use, the order of the sort) from others the encoder and decoder here share:
 * mutation runs pass Internet Explorer 4's cabinets.
 */
#include "psimple.h"
#include "qtm.h"

static size_t pv(uint8_t *p, uint64_t v) { size_t i = 0; while (v >= 128) { p[i++] = (uint8_t)(v | 128); v >>= 7; } p[i++] = (uint8_t)v; return i; }

/* a greedy parse of frame d[f0, f0 + fs) (the folder's bytes before it reachable) into ops; its length */
static size_t parse(const uint8_t *d, uint32_t f0, uint32_t fs, uint32_t maxd, uint8_t *ops)
{
    size_t on = 0;
    uint32_t run = 0;
    for (uint32_t p = 0; p < fs;) {
        uint32_t best = 0, bd = 0;
        uint64_t abs = (uint64_t)f0 + p;
        for (uint32_t dist = 1; dist <= maxd && dist <= abs; dist = dist < 64 ? dist + 1 : dist + 61) {
            uint32_t l = 0;
            while (p + l < fs && l < 600 && d[abs + l] == d[abs + l - dist]) l++;
            if (l > best) { best = l; bd = dist; }
        }
        if (best > 259) best = 259;                      /* Quantum's longest match */
        if ((best == 3 && bd > 4096) || (best == 4 && bd > 163840)) best = 0;   /* (their position models' reach) */
        if (best >= 3) { on += pv(ops + on, run); on += pv(ops + on, best); on += pv(ops + on, bd); run = 0; p += best; }
        else { run++; p++; }
    }
    on += pv(ops + on, run);
    return on;
}

static void case_frames(uint32_t wbits)
{
    uint32_t n = 230000;
    uint8_t *d = malloc(n);
    for (uint32_t i = 0; i < n; ++i) d[i] = (i % 5000 < 2500) ? (uint8_t)"quantum frames of text "[i % 23] : (uint8_t)ps_rnd();
    for (uint32_t i = 7000; i < n; i += 7) d[i] = d[i - 6000];
    for (uint32_t i = 120000; i < 125000; ++i) d[i] = d[i - 100000];   /* far matches */
    qtm *c = qtm_new(wbits), *dd = qtm_new(wbits), *e = qtm_new(wbits);
    CHECK(c && dd && e);
    uint8_t *ops = malloc(40 * QTM_FRAME), *ops2 = malloc(40 * QTM_FRAME), *pay = malloc(80000), *out = malloc(QTM_FRAME), *re = malloc(80000);
    uint32_t maxd = (1u << wbits) - 1;
    int ok = 1, frames = 0;
    for (uint32_t f0 = 0; f0 < n && ok; f0 += QTM_FRAME, frames++) {
        uint32_t fs = n - f0 < QTM_FRAME ? n - f0 : QTM_FRAME;
        size_t on = parse(d, f0, fs, maxd, ops);
        size_t pn = qtm_compress(c, d + f0, fs, ops, on, pay, 80000);
        CHECK(pn != (size_t)-1);
        if (pn == (size_t)-1) { ok = 0; break; }
        size_t on2, ta;
        const char *why = qtm_decode(dd, pay, pn, out, fs, ops2, &on2, &ta);
        CHECK(why == NULL && !memcmp(out, d + f0, fs));
        CHECK(on2 == on && !memcmp(ops, ops2, on));
        CHECK(ta <= pn && pn - ta < 16);
        int made = qtm_encode(e, out, fs, ops2, on2, pay + ta, pn - ta, ta, re, 80000) == 0 && !memcmp(re, pay, pn);
        CHECK(made);
        if (why || !made) ok = 0;
        /* the same frame cut short, or followed by a byte that is not zero: refused (on copies of the models) */
        qtm *x = qtm_new(wbits);
        uint8_t *p2 = malloc(pn + 1);
        memcpy(p2, pay, pn); p2[pn] = 0x5A;
        if (f0 == 0) {
            CHECK(qtm_decode(x, pay, pn / 2, out, fs, NULL, NULL, NULL) != NULL);
            qtm_free(x); x = qtm_new(wbits);
            CHECK(qtm_decode(x, p2, pn + 1, out, fs, NULL, NULL, NULL) != NULL);
        }
        free(p2); qtm_free(x);
    }
    CHECK(ok && frames == 8);
    /* a parse that does not fit its frame, or names a distance past the window: not made */
    qtm *z = qtm_new(wbits);
    uint8_t bad[32];
    size_t bn = pv(bad, 2); bn += pv(bad + bn, 10); bn += pv(bad + bn, 1u << 22); bn += pv(bad + bn, 0);
    CHECK(qtm_compress(z, d, 12, bad, bn, pay, 80000) == (size_t)-1);
    bn = pv(bad, 5); bn += pv(bad + bn, 100);
    CHECK(qtm_compress(z, d, 12, bad, bn, pay, 80000) == (size_t)-1);
    qtm_free(z);
    CHECK(qtm_new(9) == NULL && qtm_new(22) == NULL);
    qtm_free(c); qtm_free(dd); qtm_free(e);
    free(d); free(ops); free(ops2); free(pay); free(out); free(re);
}

/* damage: a decoder never crashes, and refuses or decodes */
static void case_damage(void)
{
    uint32_t n = 40000;
    uint8_t *d = malloc(n), *ops = malloc(40 * QTM_FRAME), *pay = malloc(80000), *out = malloc(QTM_FRAME);
    for (uint32_t i = 0; i < n; ++i) d[i] = (uint8_t)"damage "[i % 7] ^ (uint8_t)(i / 900);
    qtm *c = qtm_new(15);
    size_t on = parse(d, 0, QTM_FRAME, 32767, ops);
    size_t pn = qtm_compress(c, d, QTM_FRAME, ops, on, pay, 80000);
    qtm_free(c);
    int refused = 0;
    for (int k = 0; k < 300; ++k) {
        uint8_t *x = malloc(pn);
        memcpy(x, pay, pn);
        x[ps_rnd() % pn] ^= (uint8_t)(1u << (ps_rnd() % 8));
        qtm *q = qtm_new(15);
        refused += qtm_decode(q, x, pn, out, QTM_FRAME, ops, &on, NULL) != NULL;
        qtm_free(q);
        free(x);
    }
    fprintf(stderr, "  damaged frames: %d of 300 refused\n", refused);
    CHECK(refused > 0);
    free(d); free(ops); free(pay); free(out);
}

static uint32_t r32(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t r16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }

static void real(const char *path)
{
    size_t n;
    uint8_t *A = ptest_slurp(path, &n);
    if (!A || n < 36) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); free(A); return; }
    uint32_t nf = r16(A + 26), fl = r16(A + 30), cbf = 0, cbd = 0;
    size_t p = 36;
    if (fl & 4) { cbf = A[38]; cbd = A[39]; p = 40 + r16(A + 36); }
    if (fl & 1) { p += strlen((char *)A + p) + 1; p += strlen((char *)A + p) + 1; }
    if (fl & 2) { p += strlen((char *)A + p) + 1; p += strlen((char *)A + p) + 1; }
    uint8_t *out = malloc(QTM_FRAME), *ops = malloc(40 * QTM_FRAME), *re = malloc(80000);
    int blocks = 0, made = 0;
    for (uint32_t f = 0; f < nf; ++f) {
        size_t fp = p + f * (8 + cbf);
        uint32_t off = r32(A + fp), nb = r16(A + fp + 4), tc = r16(A + fp + 6);
        if ((tc & 15) != 2) continue;
        qtm *d = qtm_new((tc >> 8) & 31), *e = qtm_new((tc >> 8) & 31);
        size_t q = off;
        for (uint32_t b = 0; b < nb; ++b) {
            uint32_t cs = r16(A + q + 4), us = r16(A + q + 6);
            const uint8_t *pl = A + q + 8 + cbd;
            size_t on, ta;
            blocks++;
            if (qtm_decode(d, pl, cs, out, us, ops, &on, &ta)) break;
            made += qtm_encode(e, out, us, ops, on, pl + ta, cs - ta, ta, re, 80000) == 0 && !memcmp(re, pl, cs);
            q += 8 + cbd + cs;
        }
        qtm_free(d); qtm_free(e);
    }
    CHECK(blocks == made);
    fprintf(stderr, "  %s: %d Quantum frames, %d made again\n", path, blocks, made);
    free(out); free(ops); free(re); free(A);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "frames of a 64 KiB window\n");
    case_frames(16);
    fprintf(stderr, "frames of a 2 MiB window\n");
    case_frames(21);
    fprintf(stderr, "damaged frames\n");
    case_damage();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
