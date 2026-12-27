/* test_gtastrm.c - the GTASTRM plugin (src/plugins/gtastrm.c): GTA San Andreas's audio/STREAMS files.
 *
 * A synthetic stream file as the game's: three tracks (8,068-byte headers, the used length in slot 0, slot 1 and slot
 * 0; "OggS" files of odd sizes so the key's phase differs per track), the whole XORed with the key. Members and their
 * decrypted bytes, decode + encode bit for bit, reads at every offset of a window. Refused or not recognised: two used
 * slots, no 01 00 CD CD tail, no OggS, a track past the end, a stray byte after the last track. Random damage of the
 * record: refused or made again, never a crash. */
#include "ptest.h"

extern const vg_plugin vg_plugin_gtastrm;
static const vg_plugin *P = &vg_plugin_gtastrm;
static const unsigned char KEY[16] = { 0xEA, 0x3A, 0xC4, 0xA1, 0x9A, 0xA8, 0x14, 0xF3, 0x48, 0xB0, 0xD7, 0x23, 0x9D, 0xE8, 0xFF, 0xF1 };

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

static unsigned char PLAIN[40000], A[40000];
static const uint32_t OGG[3] = { 1001, 2502, 777 };
static const int SLOT[3] = { 0, 1, 0 };
static size_t make(void)
{
    size_t at = 0;
    for (int t = 0; t < 3; ++t) {
        unsigned char *h = PLAIN + at;
        for (int b = 0; b < 1000; ++b) { w32(h + 8 * b, b < 5 ? (uint32_t)(b * 1000 + t) : 0xFFFFFFFFu); w32(h + 8 * b + 4, b < 5 ? 4 : 0); }
        memset(h + 8000, 0xCD, 64);
        w32(h + 8000 + 8 * SLOT[t], OGG[t]); w32(h + 8004 + 8 * SLOT[t], 48000);
        memcpy(h + 8064, "\x01\x00\xCD\xCD", 4);
        memcpy(h + 8068, "OggS", 4);
        for (uint32_t k = 4; k < OGG[t]; ++k) h[8068 + k] = (unsigned char)(k * 13 + t);
        at += 8068 + OGG[t];
    }
    for (size_t i = 0; i < at; ++i) A[i] = (unsigned char)(PLAIN[i] ^ KEY[i & 15]);
    return at;
}
static int recog(const unsigned char *a, size_t n) { ptest_mem m; vg_reader r = ptest_reader(&m, a, n); return P->recognise(&r); }
static int list(const unsigned char *a, size_t n, lst *L, char *err, size_t errlen)
{
    ptest_mem m; vg_reader r = ptest_reader(&m, a, n);
    memset(L, 0, sizeof *L);
    return P->list(&r, on_member, L, err, errlen);
}

int main(void)
{
    char err[256] = "";
    size_t n = make();
    lst L;
    CHECK(recog(A, n) == 1);
    CHECK(list(A, n, &L, err, sizeof err) == VG_OK && L.n == 3);
    ptest_mem cm; vg_reader c = ptest_reader(&cm, A, n);
    ptest_buf C = { 0 }, R = { 0 };
    vg_writer cw = ptest_writer(&C), rw = ptest_writer(&R);
    CHECK(P->decode(&c, &cw, &rw, err, sizeof err) == VG_OK);
    CHECK(C.n == OGG[0] + OGG[1] + OGG[2]);
    size_t at = 0, ct = 0;
    for (int t = 0; t < 3; ++t) {
        char nm[16]; snprintf(nm, sizeof nm, "%04d.ogg", t);
        const mem *m = find(&L, nm);
        CHECK(m && m->size == OGG[t] && m->at == ct);
        CHECK(!memcmp(C.p + ct, PLAIN + at + 8068, OGG[t]));   /* the member is the decrypted Ogg file */
        at += 8068 + OGG[t]; ct += OGG[t];
    }
    ptest_mem m1, m2;
    vg_reader cr = ptest_reader(&m1, C.p, C.n), rr = ptest_reader(&m2, R.p, R.n);
    CHECK(P->encoded_size(&cr, &rr, err, sizeof err) == n);
    void *E = P->encoder_open(&cr, &rr, err, sizeof err);
    CHECK(E != NULL);
    if (E) {
        unsigned char *o = malloc(n);
        CHECK(P->encode(E, 0, o, n, err, sizeof err) == VG_OK && !memcmp(o, A, n));
        int ok = 1;
        for (size_t a = 8000; a < 12000; a += 37) { unsigned char b[300]; if (P->encode(E, a, b, 300, err, sizeof err) != VG_OK || memcmp(b, A + a, 300)) ok = 0; }
        CHECK(ok);
        free(o);
        P->encoder_close(E);
    }
    /* damage: refused */
    unsigned char *x = malloc(n + 1);
    const size_t t1 = 8068 + OGG[0];
    memcpy(x, A, n); x[t1 + 8000] ^= 1;          CHECK(list(x, n, &L, err, sizeof err) == VG_ERR && strstr(err, "no stream header"));   /* slot 0 also used */
    memcpy(x, A, n); x[t1 + 8064] ^= 1;          CHECK(list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, n); x[t1 + 8068] ^= 1;          CHECK(list(x, n, &L, err, sizeof err) == VG_ERR);
    memcpy(x, A, n); x[8068] ^= 1;               CHECK(recog(x, n) == 0);
    memcpy(x, A, n); x[8066] ^= 4;               CHECK(recog(x, n) == 0);
    memcpy(x, A, n);                            CHECK(list(x, n - 1, &L, err, sizeof err) == VG_ERR && strstr(err, "past"));
    memcpy(x, A, n); x[n] = 0x55;                CHECK(list(x, n + 1, &L, err, sizeof err) == VG_ERR && strstr(err, "cut short"));
    memcpy(x, A, n); w32(x + 8000, (OGG[0] + 100000) ^ KEY[0] ^ (uint32_t)KEY[1] << 8 ^ (uint32_t)KEY[2] << 16 ^ (uint32_t)KEY[3] << 24);
    CHECK(recog(x, n) == 0);   /* the first track's length past the end */
    CHECK(recog(A, 100) == 0);
    /* a damaged record: refused or made again, never a crash */
    unsigned seed = 7;
    for (int it = 0; it < 500; ++it) {
        unsigned char *r = malloc(R.n);
        memcpy(r, R.p, R.n);
        for (int k = 0; k < 3; ++k) { seed = seed * 1103515245u + 12345u; r[(seed >> 8) % R.n] ^= (unsigned char)(1 + (seed >> 3) % 255); }
        ptest_mem q; vg_reader rq = ptest_reader(&q, r, R.n);
        void *E2 = P->encoder_open(&cr, &rq, err, sizeof err);
        if (E2) { unsigned char b[512]; (void)P->encode(E2, 0, b, sizeof b, err, sizeof err); P->encoder_close(E2); }
        free(r);
    }
    free(x); free(C.p); free(R.p);
    return PTEST_DONE();
}
