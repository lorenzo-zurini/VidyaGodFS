/* test_pgr2pak.c - the PGR2PAK plugin (src/plugins/pgr2pak.c): Project Gotham Racing 2's INDX chunk packs.
 *
 * A synthetic pack as the game's: the INDX table (offsets counted from byte 12), a stored chunk, a compressed chunk (a
 * rounded-up size, then a zlib stream at level 9 left open by a sync flush, as the game's), padding between them, the END
 * entry and trailer: members, their bytes (the compressed one inflated), decode + encode bit for bit, reads across the
 * stream. Refused or not recognised: another magic, a chunk past the end, chunks overlapping, a tag of other bytes, a
 * compressed chunk with no zlib head, one whose stream is finished (not left open), one cut short. A damaged record:
 * refused or made again, never a crash. */
#include "ptest.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_pgr2pak;
static const vg_plugin *P = &vg_plugin_pgr2pak;

static void w32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

typedef struct mem { char path[32]; uint64_t size, at; size_t nx; } mem;
typedef struct lst { mem m[16]; size_t n; } lst;
static int on_member(void *u, const vg_member *m)
{
    lst *L = u;
    if (L->n >= 16) return VG_OK;
    mem *x = &L->m[L->n++];
    snprintf(x->path, sizeof x->path, "%s", m->path);
    x->size = m->size; x->nx = m->nextents; x->at = m->nextents ? m->extents[0].at : 0;
    return VG_OK;
}
static const mem *find(const lst *L, const char *p) { for (size_t i = 0; i < L->n; i++) if (!strcmp(L->m[i].path, p)) return &L->m[i]; return NULL; }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }

static unsigned char A[65536], RAWD[20000];
static size_t ZAT, ZN;
/* the table (3 entries: SKY stored 100 bytes, WMSH compressed, END), the chunks at 4-byte boundaries */
static size_t make(int finish)
{
    memset(A, 0, sizeof A);
    for (size_t k = 0; k < sizeof RAWD; ++k) RAWD[k] = (unsigned char)((k / 7) * 13 + (k % 5));
    const size_t T = 16 + 16 * 3;
    size_t at = T;
    const size_t sky = at;
    for (int k = 0; k < 100; ++k) A[at + k] = (unsigned char)(k + 3);
    at += 100;
    at += 3;   /* (3 bytes of padding the tool left) */
    A[at - 1] = 0x7f;
    ZAT = at;
    z_stream z; memset(&z, 0, sizeof z);
    deflateInit2(&z, 9, Z_DEFLATED, 15, 8, Z_DEFAULT_STRATEGY);
    z.next_in = RAWD; z.avail_in = sizeof RAWD; z.next_out = A + at + 4; z.avail_out = (uInt)(sizeof A - at - 4 - 64);
    deflate(&z, finish ? Z_FINISH : Z_SYNC_FLUSH);
    const size_t zn = (sizeof A - at - 4 - 64) - z.avail_out;
    deflateEnd(&z);
    w32(A + at, (uint32_t)sizeof RAWD + 3);   /* (the size rounded up) */
    ZN = 4 + zn;
    at += ZN;
    const size_t end = (at + 3) & ~(size_t)3;
    memcpy(A, "INDX", 4); w32(A + 8, (uint32_t)(end - 12)); w32(A + 12, 3);
    memcpy(A + 16, "SKY\0", 4); w32(A + 24, 100 | 0x40000000u);   /* (bit 30 alone: stored) */ w32(A + 28, (uint32_t)(sky - 12));
    memcpy(A + 32, "WMSH", 4); w32(A + 40, (uint32_t)ZN | 0x80000000u);   /* (bit 31 alone: compressed) */ w32(A + 44, (uint32_t)(ZAT - 12));
    memcpy(A + 48, "END\0", 4); w32(A + 60, (uint32_t)(end - 12));
    memcpy(A + end, "END\0", 4);   /* (the trailer: "END" and 8 zero bytes) */
    return end + 12;
}

int main(void)
{
    char err[256] = "";
    lst L;
    const mem *m;
    size_t n = make(0);
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 2);
    CHECK((m = find(&L, "SKY")) && m->size == 100 && m->at == 0);
    CHECK((m = find(&L, "WMSH")) && m->size == sizeof RAWD && m->at == 100);
    ptest_mem cm; vg_reader c = ptest_reader(&cm, A, n);
    ptest_buf C = { 0 }, R = { 0 };
    vg_writer cw = ptest_writer(&C), rw = ptest_writer(&R);
    err[0] = 0;
    CHECK(P->decode(&c, &cw, &rw, err, sizeof err) == VG_OK);
    fprintf(stderr, "  decode: %s\n", err);
    CHECK(C.n == 100 + sizeof RAWD && !memcmp(C.p + 100, RAWD, sizeof RAWD));
    ptest_mem m1, m2;
    vg_reader cr = ptest_reader(&m1, C.p, C.n), rr = ptest_reader(&m2, R.p, R.n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    void *E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(E != NULL);
    if (E) {
        unsigned char *o = malloc(n);
        CHECK(P->encode(E, 0, o, n, err, sizeof err) == VG_OK && !memcmp(o, A, n));
        int ok = 1;
        for (size_t a = ZAT - 50; a + 200 < n; a += 331) { unsigned char b[200]; if (P->encode(E, a, b, 200, err, sizeof err) != VG_OK || memcmp(b, A + a, 200)) ok = 0; }
        CHECK(ok);
        free(o);
        P->encoder_close(E);
    }
    unsigned char *x = malloc(sizeof A);
    memcpy(x, A, sizeof A); x[0] = 'J';                         CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); w32(x + 24, 70000 | 0x40000000u);               CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "outside"));
    memcpy(x, A, sizeof A); w32(x + 24, 120 | 0x40000000u);                CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "overlap"));
    memcpy(x, A, sizeof A); x[16] = '-';                        CHECK(recog(x, n) == 0);
    memcpy(x, A, sizeof A); x[ZAT + 4] = 0x79;                  CHECK(recog(x, n) == 0 && strstr((list(x, n, &L, err, sizeof err), err), "zlib head"));
    memcpy(x, A, sizeof A); w32(x + 40, (uint32_t)(ZN - 9) | 0xC0000000u);   /* (the stream cut 9 bytes short: it lists, it does not decode) */
    { ptest_mem xm; vg_reader xr = ptest_reader(&xm, x, n); ptest_buf C2 = { 0 }, R2 = { 0 }; vg_writer c2 = ptest_writer(&C2), r2 = ptest_writer(&R2);
      CHECK(P->decode(&xr, &c2, &r2, err, sizeof err) == VG_ERR && strstr(err, "left open")); free(C2.p); free(R2.p); }
    /* a finished stream (Z_FINISH: a last block and the Adler-32): not left open, refused */
    size_t n2 = make(1);
    CHECK(list(A, n2, &L, err, sizeof err) == VG_ERR && strstr(err, "left open"));
    /* a damaged record: refused or made again, never a crash */
    unsigned seed = 7;
    for (int it = 0; it < 300; ++it) {
        unsigned char *r = malloc(R.n);
        memcpy(r, R.p, R.n);
        for (int k = 0; k < 3; ++k) { seed = seed * 1103515245u + 12345u; r[(seed >> 8) % R.n] ^= (unsigned char)(1 + (seed >> 3) % 255); }
        ptest_mem q; vg_reader rq = ptest_reader(&q, r, R.n);
        void *E2 = P->encoder_open(&cr, &rq, err, sizeof err);
        if (E2) { unsigned char b[512]; (void)P->encode(E2, ZAT, b, sizeof b, err, sizeof err); P->encoder_close(E2); }
        free(r);
    }
    free(x); free(C.p); free(R.p);
    return PTEST_DONE();
}
