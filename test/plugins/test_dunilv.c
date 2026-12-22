/* test_dunilv.c - the DUNILV plugin (src/plugins/dunilv.c): Far Cry 2's interleaved streamed sounds. Synthetic sounds of
 * 2 and 3 streams (a first block of 4096-byte pieces, then small blocks whose head names the next block's size, empty
 * pieces, a short last block): each member's extents, joined, are its stream's bytes; refusals (another format word or
 * head size, a type other than 3, a next-size word that is not the next block's, a stream size not the header's, a byte
 * after the last block, a block count not the header's); damaged sounds list ranges inside the file or refuse. Then real
 * files given on the command line (the sound data, the DUNSND member "data.raw"): each stream joined is checked to be a
 * whole Ogg file (its pages' CRCs, its last page the end of the stream, ending exactly at the stream's end). */
#include "ppc.h"

static unsigned char D[400000];

typedef struct got { char path[32][16]; ptest_buf data[16]; size_t n; uint64_t size[16]; int bad; const unsigned char *src; size_t srcn; } got;

static int take(void *user, const vg_member *m)
{
    got *g = user;
    if (g->n >= 16) return VG_ERR;
    snprintf(g->path[g->n], sizeof g->path[g->n], "%s", m->path);
    memset(&g->data[g->n], 0, sizeof g->data[g->n]);
    uint64_t sum = 0;
    for (size_t i = 0; i < m->nextents; ++i) {
        if (m->extents[i].at > g->srcn || m->extents[i].n > g->srcn - m->extents[i].at || !m->extents[i].n) { g->bad = 1; continue; }
        if (g->src) wbytes(&g->data[g->n], g->src + m->extents[i].at, (size_t)m->extents[i].n);
        sum += m->extents[i].n;
    }
    if (sum != m->size || m->where != VG_IN_CONTAINER || m->kind != VG_FILE) g->bad = 1;
    g->size[g->n] = m->size;
    g->n++;
    return VG_OK;
}

static void got_free(got *g) { for (size_t i = 0; i < g->n; ++i) free(g->data[i].p); memset(g, 0, sizeof *g); }

static int list(const unsigned char *a, size_t n, got *g)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a, n);
    memset(g, 0, sizeof *g);
    g->src = a;
    g->srcn = n;
    char err[256];
    return P->list(&r, take, g, err, sizeof err);
}

static int refused(const ptest_buf *a)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    got g;
    int no = !P->recognise(&r) && list(a->p, a->n, &g) == VG_ERR;
    got_free(&g);
    return no;
}

/* a sound of S streams: stream k is D + 1000 k, len[k] bytes long, starting "OggS"; the first block takes `first`
 * bytes of each, the others `step` (step2 for stream 1: pieces of unequal sizes), the last ones what is left */
static ptest_buf make(unsigned S, const size_t *len, size_t first, size_t step, size_t step2, ptest_buf *streams)
{
    for (unsigned k = 0; k < S; ++k) {
        memset(&streams[k], 0, sizeof streams[k]);
        wbytes(&streams[k], "OggS", 4);
        wbytes(&streams[k], D + 1000 * k, len[k] - 4);
    }
    const size_t hs = 8 + 4 * S;
    size_t at[8] = { 0 };
    ptest_buf blocks = { 0 };
    size_t nblk = 0, lastsize_at = 0, prev_head = 0;
    for (int first_block = 1;; first_block = 0) {
        size_t piece[8], sum = 0, done = 1;
        for (unsigned k = 0; k < S; ++k) {
            size_t want = first_block ? first : (k == 1 ? step2 : step);
            piece[k] = len[k] - at[k] < want ? len[k] - at[k] : want;
            sum += piece[k];
            if (at[k] < len[k]) done = 0;
        }
        if (done && !first_block) break;
        if (nblk >= 2) p32(blocks.p + prev_head + 4, (uint32_t)(hs + sum));   /* (the block before names this one's size) */
        prev_head = blocks.n;
        w32(&blocks, first_block ? 0 : 3); w32(&blocks, 0);
        for (unsigned k = 0; k < S; ++k) w32(&blocks, (uint32_t)piece[k]);
        for (unsigned k = 0; k < S; ++k) { wbytes(&blocks, streams[k].p + at[k], piece[k]); at[k] += piece[k]; }
        ++nblk;
        lastsize_at = prev_head;
    }
    (void)lastsize_at;
    ptest_buf a = { 0 };
    w32(&a, 0x00100009u); w32(&a, 0); w32(&a, S); w32(&a, (uint32_t)(nblk - 1)); w32(&a, (uint32_t)hs);
    w32(&a, (uint32_t)(hs + first * S)); w32(&a, (uint32_t)(hs + step * S));
    for (unsigned k = 0; k < S; ++k) w32(&a, (uint32_t)(len[k] - (len[k] < first ? len[k] : first)));
    while (a.n < 84) w8(&a, 0);
    wbytes(&a, blocks.p, blocks.n);
    free(blocks.p);
    return a;
}

static void check_streams(const char *label, ptest_buf *a, unsigned S, ptest_buf *streams)
{
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a->p, a->n);
    CHECK(P->recognise(&r));
    got g;
    CHECK(list(a->p, a->n, &g) == VG_OK && g.n == S && !g.bad);
    for (unsigned k = 0; k < S && k < g.n; ++k) {
        char want[16];
        snprintf(want, sizeof want, "%u.ogg", k);
        CHECK(strcmp(g.path[k], want) == 0);
        CHECK(g.data[k].n == streams[k].n && memcmp(g.data[k].p, streams[k].p, streams[k].n) == 0);
    }
    if (g.n != S || g.bad) fprintf(stderr, "  %s: %zu members%s\n", label, g.n, g.bad ? ", bad extents" : "");
    got_free(&g);
}

static void damage(const char *label, ptest_buf *a, int rounds)
{
    int still = 0;
    for (int k = 0; k < rounds; ++k) {
        ptest_buf b = { 0 };
        wbytes(&b, a->p, a->n);
        if (k % 3 == 2) b.n = (size_t)(rnd() % b.n);
        else for (int j = 0; j < 4; ++j) b.p[rnd() % b.n] ^= (unsigned char)(1 + rnd() % 255);
        got g;
        if (list(b.p, b.n, &g) == VG_OK) { ++still; CHECK(!g.bad); }
        got_free(&g);
        free(b.p);
    }
    fprintf(stderr, "  %s: %d of %d damaged sounds still listed\n", label, still, rounds);
}

static void case_dunilv(void)
{
    P = vg_plugin_find("DUNILV", 1);
    CHECK(P && !P->decode && P->nsides == 0);
    ptest_buf st[3];
    const size_t len2[2] = { 30000, 29000 };
    ptest_buf a = make(2, len2, 4096, 142, 143, st);
    check_streams("dunilv 2 streams", &a, 2, st);
    damage("dunilv", &a, 300);
    /* refusals, each undone */
    const size_t b1 = 84 + 16 + 2 * 4096;            /* (the second block's head) */
    const size_t b2 = b1 + 16 + 142 + 143;           /* (the third's) */
    p32(a.p, 0x00100008u); CHECK(refused(&a)); p32(a.p, 0x00100009u);
    p32(a.p + 16, 20); CHECK(refused(&a)); p32(a.p + 16, 16);                         /* (a head size not 8 + 4 S) */
    p32(a.p + b1, 2); CHECK(refused(&a)); p32(a.p + b1, 3);                            /* (a type other than 3) */
    p32(a.p + b1 + 4, 300); CHECK(refused(&a)); p32(a.p + b1 + 4, 301);                /* (a next size not the next block's) */
    p32(a.p + 28, 25903); CHECK(refused(&a)); p32(a.p + 28, 25904);                    /* (a stream size not the header's) */
    p32(a.p + 12, g32(a.p + 12) + 1); CHECK(refused(&a)); p32(a.p + 12, g32(a.p + 12) - 1);   /* (a block count) */
    p32(a.p + 84, 3); CHECK(refused(&a)); p32(a.p + 84, 0);                            /* (a first block of type 3) */
    a.p[60] = 1; CHECK(refused(&a)); a.p[60] = 0;                                      /* (a header not zero after its words) */
    w8(&a, 0); CHECK(refused(&a)); a.n--;                                              /* (a byte after the last block) */
    (void)b2;
    check_streams("dunilv restored", &a, 2, st);
    free(a.p);
    for (int k = 0; k < 2; ++k) free(st[k].p);
    /* three streams, one shorter than the first block (its later pieces empty) */
    const size_t len3[3] = { 20000, 3000, 21000 };
    ptest_buf c = make(3, len3, 4096, 300, 200, st);
    check_streams("dunilv 3 streams", &c, 3, st);
    free(c.p);
    for (int k = 0; k < 3; ++k) free(st[k].p);
    /* a DUNSND object's other sounds are not this format's */
    ptest_buf o = { 0 };
    wbytes(&o, "OggS", 4); wbytes(&o, D, 5000);
    CHECK(refused(&o));
    free(o.p);
}

/* ---- real files ---------------------------------------------------------------------------------------------------- */

static uint32_t crc_ogg(const unsigned char *p, size_t n)
{
    uint32_t c = 0;
    for (size_t i = 0; i < n; ++i) { c ^= (uint32_t)p[i] << 24; for (int k = 0; k < 8; ++k) c = c & 0x80000000u ? c << 1 ^ 0x04C11DB7u : c << 1; }
    return c;
}

/* a whole Ogg file: pages with right CRCs, the last one the end of the stream, ending exactly at n. Its page count, or 0 */
static size_t whole_ogg(unsigned char *s, size_t n)
{
    size_t p = 0, pages = 0;
    while (n - p >= 27 && memcmp(s + p, "OggS", 4) == 0) {
        size_t ns = s[p + 26], L = 27 + ns;
        if (n - p < L) return 0;
        for (size_t i = 0; i < ns; ++i) L += s[p + 27 + i];
        if (n - p < L) return 0;
        uint32_t want = g32(s + p + 22);
        p32(s + p + 22, 0);
        uint32_t got_ = crc_ogg(s + p, L);
        p32(s + p + 22, want);
        if (got_ != want) return 0;
        ++pages;
        int eos = s[p + 5] & 4;
        p += L;
        if (eos) return p == n ? pages : 0;
    }
    return 0;
}

int main(int argc, char **argv)
{
    for (size_t i = 0; i < sizeof D; ++i) D[i] = (unsigned char)rnd();
    fprintf(stderr, "DUNILV\n");
    case_dunilv();
    for (int i = 1; i < argc; ++i) {
        size_t n;
        unsigned char *d = ptest_slurp(argv[i], &n);
        got g;
        int rc = d ? list(d, n, &g) : VG_ERR;
        CHECK(rc == VG_OK && !g.bad);
        if (rc == VG_OK)
            for (size_t k = 0; k < g.n; ++k) {
                size_t pages = whole_ogg(g.data[k].p, g.data[k].n);
                CHECK(pages > 0);
                fprintf(stderr, "  %s: %s %llu bytes, %s (%zu pages)\n", argv[i], g.path[k], (unsigned long long)g.size[k],
                        pages ? "a whole Ogg file" : "NOT a whole Ogg file", pages);
            }
        else fprintf(stderr, "  %s: not listed\n", argv[i]);
        got_free(&g);
        free(d);
    }
    return PTEST_DONE();
}
