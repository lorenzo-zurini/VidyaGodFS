/* test_lzo1y.c - LZO1Y streams as their ops (src/plugins/lztok.c: lzt_lzo1y_split, lzt_lzo1y_build). A small LZO1Y
 * writer of this test's own (from the instruction set: a first literal run, literal runs with extensions, M2 of 3 to 14
 * bytes up to 1024 back, M3 and M4 with extensions, the 2-byte match after a match's 1 to 3 literals and the 3-byte one
 * 1025 to 2048 back after a literal run, the end marker) makes streams of six kinds of data at many sizes: each is split
 * into its decoded bytes and ops and built again bit for bit; a hand-assembled stream pins what each instruction means
 * (LZO1Y's M2 is not LZO1X's: the same bytes decode otherwise as LZO1X); cut and damaged streams are refused. With file
 * arguments (Interstate '76's I76.ZFS): every method-4 entry (LZO1Y) and method-2 entry (LZO1X) split and built again. */
#include "lztok.h"

#include "pcodec.h"
#include "ptest.h"

typedef struct wr { unsigned char *p; size_t n; size_t litpatch; int patch_kind; } wr;   /* patch_kind: where the last match keeps its literal count */

static uint32_t g32le(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static void put(wr *w, unsigned v) { w->p[w->n++] = (unsigned char)v; }
static void ext(wr *w, size_t v) { while (v > 255) { put(w, 0); v -= 255; } put(w, (unsigned)v); }

/* literals d[0, L) after whatever came before (first: the stream's start); the last match's 2 bits patched */
static int emit_lits(wr *w, const unsigned char *d, size_t L, int first)
{
    int state;
    if (first) {
        if (L == 0) return 0;
        if (L <= 238) put(w, (unsigned)(L + 17));
        else { put(w, 0); ext(w, L - 18); }
    } else if (L <= 3) {
        w->p[w->litpatch] |= (unsigned char)L;
        memcpy(w->p + w->n, d, L);
        w->n += L;
        return (int)L;
    } else {
        if (L <= 18) put(w, (unsigned)(L - 3));
        else { put(w, 0); ext(w, L - 18); }
    }
    memcpy(w->p + w->n, d, L);
    w->n += L;
    state = L >= 4 ? 4 : (int)L;
    return state;
}

/* an LZO1Y stream of d[0, n) */
static size_t lzo1y_write(const unsigned char *d, size_t n, unsigned char *out)
{
    static int32_t h3[1 << 14], h2[1 << 16];
    for (size_t i = 0; i < (1u << 14); ++i) h3[i] = -1;
    for (size_t i = 0; i < (1u << 16); ++i) h2[i] = -1;
    wr w = { out, 0, 0, 0 };
    size_t i = 0, lit0 = 0;
    int first = 1, state = 0;
    while (i + 3 <= n) {
        unsigned k3 = (unsigned)((d[i] * 2654435761u ^ d[i + 1] * 40503u ^ d[i + 2] * 977u) >> 18) & ((1u << 14) - 1), k2 = (unsigned)d[i] | (unsigned)d[i + 1] << 8;
        int32_t c = h3[k3], c2 = h2[k2];
        h3[k3] = (int32_t)i;
        h2[k2] = (int32_t)i;
        size_t len = 0, dist = 0;
        if (c >= 0 && i - (size_t)c <= 49151) {
            dist = i - (size_t)c;
            while (i + len < n && len < 300 && d[c + len] == d[i + len]) ++len;
        }
        size_t L = i - lit0;
        if (len >= 3) {
            state = emit_lits(&w, d + lit0, L, first);
            first = 0;
            if (state == 4 && len == 3 && dist >= 1025 && dist <= 2048) {
                w.litpatch = w.n;
                put(&w, ((unsigned)(dist - 1025) & 3) << 2);
                put(&w, (unsigned)((dist - 1025) >> 2));
            } else if (len <= 14 && dist <= 1024) {
                w.litpatch = w.n;
                put(&w, (unsigned)((len + 1) << 4 | ((dist - 1) & 3) << 2));
                put(&w, (unsigned)((dist - 1) >> 2));
            } else if (dist <= 16384) {
                size_t l2 = len - 2;
                if (l2 <= 31) put(&w, (unsigned)(32 | l2)); else { put(&w, 32); ext(&w, l2 - 31); }
                w.litpatch = w.n;
                put(&w, (unsigned)(((dist - 1) << 2) & 0xFF));
                put(&w, (unsigned)((dist - 1) >> 6));
            } else {
                size_t dd = dist - 0x4000, l2 = len - 2;
                if (l2 <= 7) put(&w, (unsigned)(16 | ((dd >> 11) & 8) | l2)); else { put(&w, (unsigned)(16 | ((dd >> 11) & 8))); ext(&w, l2 - 7); }
                w.litpatch = w.n;
                put(&w, (unsigned)((dd << 2) & 0xFF));
                put(&w, (unsigned)((dd >> 6) & 0xFF));
            }
            i += len;
            lit0 = i;
            state = 0;
            continue;
        }
        /* a 2-byte match after a match's 1 to 3 literals */
        if (!first && L >= 1 && L <= 3 && c2 >= 0 && i - (size_t)c2 <= 1024 && i + 2 <= n && d[c2] == d[i] && d[c2 + 1] == d[i + 1] && i - (size_t)c2 >= 1 && (size_t)c2 != i) {
            size_t d2 = i - (size_t)c2;
            emit_lits(&w, d + lit0, L, 0);
            w.litpatch = w.n;
            put(&w, (unsigned)(((d2 - 1) & 3) << 2));
            put(&w, (unsigned)((d2 - 1) >> 2));
            i += 2;
            lit0 = i;
            continue;
        }
        ++i;
    }
    emit_lits(&w, d + lit0, n - lit0, first);
    put(&w, 0x11); put(&w, 0); put(&w, 0);
    return w.n;
}

static int split_build(int y, const unsigned char *s, size_t sn, const unsigned char *want, size_t dn)
{
    unsigned char *out = malloc(dn + 16), *ops = malloc(sn + 16), *b = malloc(sn + 16);
    size_t on = 0, used = 0;
    uint64_t made = 0;
    char err[200];
    int ok = (y ? lzt_lzo1y_split : lzt_lzo1x_split)(s, sn, out, 0, dn + 16, ops, &on, &made, &used, err, sizeof err) == 0 &&
             made == dn && used == sn && (dn == 0 || memcmp(out, want, dn) == 0);
    if (ok) ok = (y ? lzt_lzo1y_build : lzt_lzo1x_build)(ops, on, out, made, b, sn) == 0 && memcmp(b, s, sn) == 0;
    free(out); free(ops); free(b);
    return ok;
}

static void case_writer(void)
{
    static const size_t sizes[] = { 0, 1, 3, 4, 17, 18, 19, 238, 239, 300, 1100, 4096, 20000, 70000, 300000 };
    unsigned char *d = malloc(300000), *s = malloc(400000);
    int bad = 0;
    for (int kind = 0; kind < 6; ++kind)
        for (size_t k = 0; k < sizeof sizes / sizeof sizes[0]; ++k) {
            size_t n = sizes[k];
            pc_data(kind, d, n);
            size_t m = lzo1y_write(d, n, s);
            if (!split_build(1, s, m, d, n)) { ++bad; fprintf(stderr, "  kind %d size %zu\n", kind, n); }
        }
    CHECK(bad == 0);
    free(d); free(s);
}

static void case_known(void)
{
    /* "abcdabcdabcdXabcdabcdabcd" by hand: a first run of 4, an M2 of 8 at distance 4 (t = (8 + 1) << 4 | 3 << 2 = 0x9C,
     * next byte 0, 1 literal "X"), an M2 of 12 at distance 13 (12 + 1 = 13: t = 0xD0, (13 - 1) & 3 = 0, 12 >> 2 = 3),
     * the end */
    static const unsigned char s[] = { 21, 'a', 'b', 'c', 'd', 0x9D, 0x00, 'X', 0xD0, 0x03, 0x11, 0, 0 };
    static const char want[] = "abcdabcdabcdXabcdabcdabcd";
    CHECK(split_build(1, s, sizeof s, (const unsigned char *)want, 25));
    /* as LZO1X the same bytes mean something else (M2 0x9D: 5 + 0 bytes at distance 8): not this text */
    unsigned char out[64], ops[64];
    size_t on = 0, used = 0;
    uint64_t made = 0;
    char err[200];
    int x = lzt_lzo1x_split(s, sizeof s, out, 0, sizeof out, ops, &on, &made, &used, err, sizeof err);
    CHECK(x != 0 || made != 25 || memcmp(out, want, 25) != 0);
    /* the 3-byte match after a literal run reaches 1025 back (LZO1X: 2049) */
    unsigned char big[1100];
    for (int i = 0; i < 1100; ++i) big[i] = (unsigned char)(i * 7 + (i >> 3));
    memcpy(big + 1060, big + 35, 3);   /* the 3 bytes at 1060 are those 1025 back */
    unsigned char st[1200];
    size_t n = 0;
    st[n++] = 0;
    { size_t v = 1060 - 18; while (v > 255) { st[n++] = 0; v -= 255; } st[n++] = (unsigned char)v; }
    memcpy(st + n, big, 1060); n += 1060;
    st[n++] = 0x00 | 0; st[n++] = 0x00;            /* t < 16 after a run: 3 bytes, distance 1025 + 0 */
    st[n++] = 0x11; st[n++] = 0; st[n++] = 0;
    CHECK(split_build(1, st, n, big, 1063));
    CHECK(!split_build(0, st, n, big, 1063));     /* (LZO1X: 2049 back, before the start) */
}

static void case_damage(void)
{
    unsigned char *d = malloc(20000), *s = malloc(30000), *o = malloc(30000), *ops = malloc(30000);
    pc_data(1, d, 20000);
    size_t m = lzo1y_write(d, 20000, s), on, used;
    uint64_t made;
    char err[200];
    int refused = 0;
    for (size_t cut = 1; cut < m; cut += m / 50 + 1) {
        on = 0;
        if (lzt_lzo1y_split(s, cut, o, 0, 30000, ops, &on, &made, &used, err, sizeof err) != 0) ++refused;
    }
    CHECK(refused >= 45);
    /* ops that do not give the stream: refused by build */
    on = 0;
    CHECK(lzt_lzo1y_split(s, m, o, 0, 30000, ops, &on, &made, &used, err, sizeof err) == 0);
    unsigned char *b = malloc(m);
    CHECK(lzt_lzo1y_build(ops, on, o, made, b, m) == 0);
    CHECK(lzt_lzo1y_build(ops, on - 1, o, made, b, m) != 0);
    CHECK(lzt_lzo1y_build(ops, on, o, made - 1, b, m) != 0);
    CHECK(lzt_lzo1y_build(ops, on, o, made, b, m - 1) != 0);
    free(b);
    free(d); free(s); free(o); free(ops);
}

/* Interstate '76's ZFS: method 4 entries LZO1Y, method 2 LZO1X */
static void real_zfs(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a || n < 24 || memcmp(a, "ZFSF", 4)) { CHECK(0); free(a); return; }
    uint32_t per = g32le(a + 12), nf = g32le(a + 16), b = 0x18, seen = 0;
    size_t ok[5] = { 0 }, all[5] = { 0 };
    while (b && b + 4 <= n && seen < nf) {
        uint32_t next = g32le(a + b);
        for (uint32_t k = 0; k < per && seen < nf; ++k, ++seen) {
            size_t e = b + 4 + 36 * (size_t)k;
            if (e + 36 > n) break;
            uint32_t off = g32le(a + e + 16), ss = g32le(a + e + 24), md = g32le(a + e + 32), dn = md >> 8;
            unsigned meth = md & 0xFF;
            if ((meth != 2 && meth != 4) || off > n || ss > n - off) continue;
            all[meth]++;
            unsigned char *o = malloc(dn + 16), *ops = malloc(ss + 16), *bb = malloc(ss + 1);
            size_t on = 0, used = 0;
            uint64_t made = 0;
            char err[200];
            int y = meth == 4;
            if ((y ? lzt_lzo1y_split : lzt_lzo1x_split)(a + off, ss, o, 0, dn + 16, ops, &on, &made, &used, err, sizeof err) == 0 && made == dn &&
                used == ss && (y ? lzt_lzo1y_build : lzt_lzo1x_build)(ops, on, o, made, bb, ss) == 0 && memcmp(bb, a + off, ss) == 0)
                ok[meth]++;
            free(o); free(ops); free(bb);
        }
        b = next;
    }
    fprintf(stderr, "  %s: LZO1Y (method 4) %zu of %zu, LZO1X (method 2) %zu of %zu split and built again\n", path, ok[4], all[4], ok[2], all[2]);
    CHECK(ok[4] == all[4]);
    free(a);
}

int main(int argc, char **argv)
{
    if (argc > 1) { for (int i = 1; i < argc; ++i) real_zfs(argv[i]); return PTEST_DONE(); }
    fprintf(stderr, "LZO1Y ops\n");
    case_writer();
    case_known();
    case_damage();
    return PTEST_DONE();
}
