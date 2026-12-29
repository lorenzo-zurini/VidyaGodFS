/* test_hpi.c - the HPI plugin (src/plugins/hpi.c), versions 1 and 2 (version 2 at the end: Info-ZIP's deflate and the
 * Iron Plague's setting, no fallback, damaged chunks as shipped, archives cut short). Cavedog's HAPI archives. Synthetic archives:
 *   version 1 (Total Annihilation), with and without a header key: nested folders, stored files, LZ77 chunks (made by
 *   lzsst.c's lzsst_nel_ta, whose decisions are pinned by a known answer below, with the byte Cavedog's packer wrote after
 *   the end marker), zlib chunks (zlib levels 9 and 1), scrambled and plain chunks, a file of three chunks, a chunk of
 *   literals only (no packer makes it: kept whole), two files sharing their data;
 *   version 2 (Kingdoms): zlib chunks, its directory a chunk and its names as they are.
 * Damaged archives and records, a chunk that decodes to fewer bytes than it states, a file whose chunks do not add up to
 * its size; then real archives given on the command line. */
#include "dizip.h"
#include "lzsst.h"
#include "sha256.h"

#include <zlib.h>

#include "ppc.h"

static unsigned char *TEXT, *RAND;
static const size_t TEXT_N = 200000, RAND_N = 20000;

static void make_sources(void)
{
    static const char *words[] = { "[UNITINFO]\r\n", "\tUnitName=ARMFARK;\r\n", "\tSide=ARM;\r\n", "corpse=armfark_dead;\r\n", "0", "1;\r\n", "\t}\r\n", "ARM" };
    TEXT = malloc(TEXT_N);
    RAND = malloc(RAND_N);
    for (size_t i = 0; i < TEXT_N;) { const char *w = words[rnd() % 8]; for (size_t k = 0; w[k] && i < TEXT_N; ++k) TEXT[i++] = (unsigned char)w[k]; }
    for (size_t i = 0; i < RAND_N; ++i) RAND[i] = (unsigned char)rnd();
}

static void sha_hex(const unsigned char *p, size_t n, char out[65])
{
    unsigned char h[32];
    vg_sha256_of(p, n, h);
    for (int i = 0; i < 32; ++i) sprintf(out + 2 * i, "%02x", h[i]);
}

enum { F_STORED = 0, F_LZ = 1, F_ZLIB = 2, F_LZLIT = 3, F_IZ6H = 4, F_IZ9 = 5, F_SHARE = 9 };

/* (version 2) a zlib stream (78 9C, deflate, Adler-32) of d[0, n) made by Info-ZIP's deflate (dizip.h) with these
 * parameters: F_IZ6H the Iron Plague packer's (level 6, hash bits 15, lit bits 14), F_IZ9 level 9 of SMALL_MEM with
 * DEFL_UNDETERM (one of Info-ZIP's settings the zlib family does not make) */
static const unsigned char *IZ_SRC; static size_t IZ_N, IZ_AT;
static int iz_pull(void *ctx, uint8_t *b, size_t n) { (void)ctx; if (IZ_AT + n > IZ_N) return -1; memcpy(b, IZ_SRC + IZ_AT, n); IZ_AT += n; return 0; }
static void iz_stream(ptest_buf *s, const unsigned char *d, size_t n, int how)
{
    dizip_params q = { how == F_IZ6H ? 6u : 9u, how == F_IZ6H ? 15u : 13u, how == F_IZ6H ? 14u : 13u, how == F_IZ6H ? 0u : 1u, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    IZ_SRC = d; IZ_N = n; IZ_AT = 0;
    dizip *e = dizip_new(&q, n, NULL, iz_pull, NULL);
    CHECK(e != NULL);
    unsigned char h[2] = { 0x78, 0x9C };
    ptest_buf_write(s, h, 2);
    const uint8_t *o; size_t k; int r;
    while (e && (r = dizip_more(e, &o, &k)) == 1) if (k) ptest_buf_write(s, o, k);
    if (e) dizip_free(e);
    uLong ad = adler32(adler32(0, Z_NULL, 0), d, (uInt)n);
    unsigned char t[4] = { (unsigned char)(ad >> 24), (unsigned char)(ad >> 16), (unsigned char)(ad >> 8), (unsigned char)ad };
    ptest_buf_write(s, t, 4);
}
typedef struct hfile { const char *dir, *name; const unsigned char *d; size_t n; int how; int scramble; int level; } hfile;

/* one chunk's stored bytes (its 19-byte header and data), from d[0, n) */
static void chunk(ptest_buf *o, const unsigned char *d, size_t n, int how, int scramble, int level)
{
    ptest_buf s = { 0 };
    if (how == F_LZ) {
        lzsst *w = lzsst_new();
        s.cap = n + n / 4 + 64;
        s.p = malloc(s.cap);
        s.n = lzsst_nel_ta(w, d, n, s.p, s.cap);
        lzsst_free(w);
        w8(&s, 0x84);                                   /* the byte after the end marker */
    } else if (how == F_LZLIT) {
        for (size_t i = 0; i < n; i += 8) { w8(&s, 0); wbytes(&s, d + i, n - i < 8 ? n - i : 8); }
        if (n % 8 == 0) w8(&s, 1); else s.p[(n / 8) * 9] |= (unsigned char)(1u << (n % 8));
        w8(&s, 0); w8(&s, 0); w8(&s, 0x84);
    } else if (how == F_IZ6H || how == F_IZ9) {
        iz_stream(&s, d, n, how);
    } else {
        uLongf l = compressBound((uLong)n);
        s.p = malloc(l);
        compress2(s.p, &l, d, (uLong)n, level);
        s.n = l;
    }
    if (scramble) for (size_t x = 0; x < s.n; ++x) s.p[x] = (unsigned char)((unsigned char)(s.p[x] ^ (unsigned char)x) + (unsigned char)x);
    uint32_t sum = 0;
    for (size_t x = 0; x < s.n; ++x) sum += s.p[x];
    wbytes(o, "SQSH", 4); w8(o, 2); w8(o, how == F_ZLIB || how == F_IZ6H || how == F_IZ9 ? 2 : 1); w8(o, scramble ? 1 : 0);
    w32(o, (uint32_t)s.n); w32(o, (uint32_t)n); w32(o, sum);
    wbytes(o, s.p, s.n);
    free(s.p);
}

/* a version 1 archive: files in folder order (one level of folders under the root, "" the root's own files) */
static ptest_buf make_v1(const hfile *f, int nf, uint32_t hkey)
{
    ptest_buf a = { 0 }, dir = { 0 };
    uint32_t off[16];
    /* the data first (after the 20-byte header and the directory: laid out below, so data goes after) */
    /* directory: root {count, list} -> entries; per folder {count, list} -> entries; per file {off, size, flag} */
    /* count the folders */
    const char *dirs[8];
    int nd = 0;
    for (int i = 0; i < nf; ++i) {
        if (!*f[i].dir) continue;
        int k = 0;
        while (k < nd && strcmp(dirs[k], f[i].dir)) ++k;
        if (k == nd) dirs[nd++] = f[i].dir;
    }
    int nroot = nd;
    for (int i = 0; i < nf; ++i) if (!*f[i].dir) ++nroot;
    /* sizes: root header 8, root entries 9 * nroot, per folder 8 + 9 * files, per file 9, names */
    size_t at = 20 + 8 + 9 * (size_t)nroot;
    size_t fold_at[8];
    for (int k = 0; k < nd; ++k) {
        int c = 0;
        for (int i = 0; i < nf; ++i) if (!strcmp(f[i].dir, dirs[k])) ++c;
        fold_at[k] = at;
        at += 8 + 9 * (size_t)c;
    }
    size_t file_at[16];
    for (int i = 0; i < nf; ++i) { file_at[i] = at; at += 9; }
    size_t dname_at[8], fname_at[16];
    for (int k = 0; k < nd; ++k) { dname_at[k] = at; at += strlen(dirs[k]) + 1; }
    for (int i = 0; i < nf; ++i) { fname_at[i] = at; at += strlen(f[i].name) + 1; }
    const size_t dir_end = at;
    /* the data */
    ptest_buf data = { 0 };
    for (int i = 0; i < nf; ++i) {
        if (f[i].how == F_SHARE) { off[i] = off[i - 1]; continue; }
        off[i] = (uint32_t)(dir_end + data.n);
        if (f[i].how == F_STORED) { wbytes(&data, f[i].d, f[i].n); continue; }
        size_t nc = (f[i].n + 65535) / 65536;
        size_t tab = data.n;
        for (size_t j = 0; j < nc; ++j) w32(&data, 0);
        for (size_t j = 0; j < nc; ++j) {
            size_t s0 = data.n, m = f[i].n - j * 65536 < 65536 ? f[i].n - j * 65536 : 65536;
            chunk(&data, f[i].d + j * 65536, m, f[i].how, f[i].scramble, f[i].level);
            p32(data.p + tab + 4 * j, (uint32_t)(data.n - s0));
        }
    }
    /* the directory */
    w32(&dir, (uint32_t)nroot); w32(&dir, 20 + 8);
    for (int k = 0; k < nd; ++k) { w32(&dir, (uint32_t)dname_at[k]); w32(&dir, (uint32_t)fold_at[k]); w8(&dir, 1); }
    for (int i = 0; i < nf; ++i) if (!*f[i].dir) { w32(&dir, (uint32_t)fname_at[i]); w32(&dir, (uint32_t)file_at[i]); w8(&dir, 0); }
    for (int k = 0; k < nd; ++k) {
        int c = 0;
        for (int i = 0; i < nf; ++i) if (!strcmp(f[i].dir, dirs[k])) ++c;
        w32(&dir, (uint32_t)c); w32(&dir, (uint32_t)(fold_at[k] + 8));
        for (int i = 0; i < nf; ++i) if (!strcmp(f[i].dir, dirs[k])) { w32(&dir, (uint32_t)fname_at[i]); w32(&dir, (uint32_t)file_at[i]); w8(&dir, 0); }
    }
    for (int i = 0; i < nf; ++i) {
        int how = f[i].how == F_SHARE ? f[i - 1].how : f[i].how;
        w32(&dir, off[i]); w32(&dir, (uint32_t)f[i].n); w8(&dir, how == F_STORED ? 0 : how == F_ZLIB || how == F_IZ6H || how == F_IZ9 ? 2 : 1);
    }
    for (int k = 0; k < nd; ++k) wbytes(&dir, dirs[k], strlen(dirs[k]) + 1);
    for (int i = 0; i < nf; ++i) wbytes(&dir, f[i].name, strlen(f[i].name) + 1);
    CHECK(20 + dir.n == dir_end);
    wbytes(&a, "HAPI", 4); w32(&a, 0x00010000); w32(&a, (uint32_t)dir_end); w32(&a, hkey); w32(&a, 20);
    wbytes(&a, dir.p, dir.n);
    wbytes(&a, data.p, data.n);
    if (hkey) {
        unsigned char K = (unsigned char)~((hkey * 4) | (hkey >> 6));
        for (size_t p = 20; p < a.n; ++p) a.p[p] = (unsigned char)~(((p) ^ K) ^ a.p[p]);
    }
    free(dir.p);
    free(data.p);
    return a;
}

static void case_known_answer(void)
{
    unsigned char d[9000];
    uint64_t s = 777;
    for (size_t i = 0; i < sizeof d; ++i) { s = s * 6364136223846793005ull + 1442695040888963407ull; d[i] = (unsigned char)("\x80\x01\xff ab\r\n"[(s >> 33) % 8]); }
    lzsst *w = lzsst_new();
    unsigned char o[12000], back[9000];
    size_t n = lzsst_nel_ta(w, d, sizeof d, o, sizeof o), dn = 0;
    lzsst_free(w);
    char h[65];
    sha_hex(o, n, h);
    if (strcmp(h, "537bf647b7f387d05829d1c3766cc6ae9e56875296e3225aa59c3f27d5463e94") || n != 5459) { CHECK(0); fprintf(stderr, "  lzsst_nel_ta: %zu bytes, sha256 %s\n", n, h); }
    CHECK(lzsst_nel_ta_decode(o, n, back, sizeof back, &dn) == n && dn == sizeof d && memcmp(back, d, dn) == 0);
    CHECK(lzsst_nel_ta_decode(o, n - 1, back, sizeof back, &dn) == SIZE_MAX);
    /* a hand-made stream: literals 'a' 'b', a match at place 1 (the 'a') of 2 + 2 bytes, the end */
    const unsigned char st[] = { 0x0C, 'a', 'b', 0x12, 0x00, 0x00, 0x00 };
    CHECK(lzsst_nel_ta_decode(st, sizeof st, back, sizeof back, &dn) == sizeof st && dn == 6 && memcmp(back, "ababab", 6) == 0);
}

static void case_v1(uint32_t hkey)
{
    hfile f[] = {
        { "", "readme.txt", TEXT, 3000, F_STORED, 0, 0 },
        { "units", "ARMFARK.FBI", TEXT + 100, 9000, F_LZ, 1, 0 },
        { "units", "big.fbi", TEXT, 150000, F_LZ, 1, 0 },            /* three chunks */
        { "units", "plain.fbi", TEXT + 7, 5000, F_LZ, 0, 0 },
        { "scripts", "ARMFARK.COB", TEXT + 333, 70000, F_ZLIB, 1, 9 },
        { "scripts", "fast.cob", TEXT + 999, 30000, F_ZLIB, 0, 1 },
        { "scripts", "noise.cob", RAND, RAND_N, F_ZLIB, 1, 6 },
        { "scripts", "copy.cob", RAND, RAND_N, F_SHARE, 1, 6 },
        { "anims", "literal.gaf", TEXT + 5000, 3001, F_LZLIT, 1, 0 },
        { "anims", "empty.gaf", TEXT, 0, F_STORED, 0, 0 },
    };
    int nf = 10;
    ptest_buf a = make_v1(f, nf, hkey);
    ptest_mem m;
    vg_reader r = ptest_reader(&m, a.p, a.n);
    CHECK(P->recognise(&r));
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, rec;
    char stats[256] = "", want[256];
    CHECK(round_trip(hkey ? "v1 keyed" : "v1", a.p, a.n, &c, &rec, 80, stats));
    snprintf(want, sizeof want, "%s: %d stored, %d keyed, 5 LZ77 chunks made again (5 bytes after their ends kept), ", hkey ? "(keyed)" : "1", hkey ? 0 : 1, hkey ? 1 : 0);
    if (!strstr(stats, want) || !strstr(stats, "1 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    for (int i = 0; i < nf; ++i) {
        char p[256];
        snprintf(p, sizeof p, "%s%s%s", f[i].dir, *f[i].dir ? "/" : "", f[i].name);
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("v1", a.p, a.n, 120);
    fuzz_record("v1", a.p, a.n, 200);
    /* a chunk stating one more decoded byte than it makes; a file whose chunks do not add up to it */
    {
        hfile g[] = { { "", "a.fbi", TEXT, 4000, F_LZ, 0, 0 } };
        ptest_buf x = make_v1(g, 1, 0);
        size_t ch = g32(x.p + 8) + 4;   /* the chunk (after its table) */
        p32(x.p + ch + 11, 4001);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "decode to"));
        p32(x.p + ch + 11, 4000);
        unsigned char *fe = x.p + 20 + 8 + 9;   /* the file's entry: offset, size, flag */
        p32(fe + 4, 3999);
        CHECK(do_list(x.p, x.n, &l, err) == VG_ERR && strstr(err, "decode to"));
        p32(fe + 4, 4000);
        x.p[ch + 11] ^= 1;   /* the chunk decodes to its 4000 bytes but states 4001: the sums differ */
        ptest_buf c2, r2;
        CHECK(do_decode(x.p, x.n, &c2, &r2, err) == VG_ERR);
        free(c2.p); free(r2.p);
        x.p[ch + 11] ^= 1;
        x.p[ch + 19 + 1] ^= 0x40;   /* the stream damaged: refused (it does not decode to its size) or kept whole */
        if (do_decode(x.p, x.n, &c2, &r2, err) == VG_OK) CHECK(strstr(err, "1 kept") != NULL);
        free(c2.p); free(r2.p);
        free(x.p);
    }
    free(a.p);
}

static void case_v2(void)
{
    /* the data: two zlib chunks, then the names as they are, then the directory as a zlib chunk */
    ptest_buf a = { 0 }, dir = { 0 }, names = { 0 };
    wbytes(&a, "HAPI", 4); w32(&a, 0x00020000);
    for (int k = 0; k < 6; ++k) w32(&a, 0);
    const size_t f1 = a.n;
    chunk(&a, TEXT, 60000, F_ZLIB, 0, 9);
    const size_t f2 = a.n;
    chunk(&a, TEXT + 4000, 100000, F_ZLIB, 0, 6);
    const size_t f3 = a.n;
    wbytes(&a, TEXT + 50, 500);                             /* a stored file */
    w8(&names, 0); wbytes(&names, "anims", 6); wbytes(&names, "a.gaf", 6); wbytes(&names, "b.pcx", 6); wbytes(&names, "c.txt", 6);
    const size_t na = a.n;
    wbytes(&a, names.p, names.n);
    /* root: name 0, 1 folder at 20, 1 file at 60; folder anims: name 1, no folders, 2 files at 84 */
    w32(&dir, 0); w32(&dir, 20); w32(&dir, 1); w32(&dir, 40); w32(&dir, 1);
    w32(&dir, 1); w32(&dir, 0); w32(&dir, 0); w32(&dir, 64); w32(&dir, 2);
    w32(&dir, 19); w32(&dir, (uint32_t)f3); w32(&dir, 500); w32(&dir, 0); w32(&dir, 0); w32(&dir, 0);
    w32(&dir, 7); w32(&dir, (uint32_t)f1); w32(&dir, 60000); w32(&dir, (uint32_t)(f2 - f1)); w32(&dir, 0); w32(&dir, 0);
    w32(&dir, 13); w32(&dir, (uint32_t)f2); w32(&dir, 100000); w32(&dir, (uint32_t)(f3 - f2)); w32(&dir, 0); w32(&dir, 0);
    const size_t da = a.n;
    chunk(&a, dir.p, dir.n, F_ZLIB, 1, 9);
    p32(a.p + 8, (uint32_t)da); p32(a.p + 12, (uint32_t)(a.n - da)); p32(a.p + 16, (uint32_t)na); p32(a.p + 20, (uint32_t)names.n);
    p32(a.p + 24, 32);
    listing l;
    char err[256];
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
    ptest_buf c, rec;
    char stats[256] = "";
    CHECK(round_trip("v2", a.p, a.n, &c, &rec, 60, stats));
    if (!strstr(stats, "version 2: 1 stored") || !strstr(stats, "0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    check_member(&l, &c, "anims/a.gaf", TEXT, 60000);
    check_member(&l, &c, "anims/b.pcx", TEXT + 4000, 100000);
    check_member(&l, &c, "c.txt", TEXT + 50, 500);
    free_listing(&l);
    free(c.p); free(rec.p);
    fuzz_archive("v2", a.p, a.n, 120);
    /* a file whose entry states another chunk size: refused */
    unsigned char *x = malloc(a.n);
    memcpy(x, a.p, a.n);
    /* (the directory is compressed: damage the file's chunk instead) */
    p32(x + f1 + 7, g32(x + f1 + 7) + 1);
    CHECK(do_list(x, a.n, &l, err) == VG_ERR);
    free_listing(&l);
    free(x);
    free(a.p); free(dir.p); free(names.p);
}


/* ---- version 2 ------------------------------------------------------------------------------------------------------ */

static const vg_plugin *P1, *P2;

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

/* data Info-ZIP's deflate makes otherwise than the zlib family: sections of 9000 bytes (words, rows like the one 300 bytes
 * before, six-symbol noise: its blocks are cut early, at a multiple of 4096 symbols, where zlib's are not), 300,000 bytes
 * of them, so that the Iron Plague's hash bits 15 and lit bits 14 both count (no other Info-ZIP setting makes the stream) */
static unsigned char IZDATA[300000];
static void make_izdata(void)
{
    static const char *W[] = { "[UNITINFO]\r\n", "\tUnitName=ARMFARK;\r\n", "\tSide=ARM;\r\n", "corpse=armfark_dead;\r\n", "0", "1;\r\n", "\t}\r\n", "ARM" };
    uint32_t x = 12346u;
#define IR() (x ^= x << 13, x ^= x >> 17, x ^= x << 5, x)
    for (size_t i = 0; i < sizeof IZDATA;) {
        const int sec = (int)((i / 9000) % 3);
        if (sec == 0) { const char *w = W[IR() % 8]; while (*w && i < sizeof IZDATA) IZDATA[i++] = (unsigned char)*w++; }
        else if (sec == 1) { IZDATA[i] = (unsigned char)(i > 300 && IR() % 3 ? IZDATA[i - 300] + (IR() % 3) - 1 : IR()); i++; }
        else IZDATA[i++] = (unsigned char)(IR() % 6);
    }
#undef IR
}

/* a Kingdoms archive (version 2 layout) of three files: a.gaf (chunk of `how`: zlib's TEXT, Info-ZIP's IZDATA), b.pcx
 * (zlib level 6), c.txt stored; lie: a.gaf's chunk and entry state that many bytes more than its stream makes */
static ptest_buf make_v2l(int how, size_t *f1_out, size_t *f1_n, int lie);
static ptest_buf make_v2(int how, size_t *f1_out, size_t *f1_n) { return make_v2l(how, f1_out, f1_n, 0); }
static ptest_buf make_v2l(int how, size_t *f1_out, size_t *f1_n, int lie)
{
    const int iz = how == F_IZ6H || how == F_IZ9;
    const unsigned char *ad = iz ? IZDATA : TEXT;
    const uint32_t an = iz ? (uint32_t)sizeof IZDATA : 60000u;
    ptest_buf a = { 0 }, dir = { 0 }, names = { 0 };
    wbytes(&a, "HAPI", 4); w32(&a, 0x00020000);
    for (int k = 0; k < 6; ++k) w32(&a, 0);
    const size_t f1 = a.n;
    chunk(&a, ad, an, how, 0, 9);
    if (lie) p32(a.p + f1 + 11, an + (uint32_t)lie);
    const size_t f2 = a.n;
    chunk(&a, TEXT + 4000, 100000, F_ZLIB, 0, 6);
    const size_t f3 = a.n;
    wbytes(&a, TEXT + 50, 500);
    w8(&names, 0); wbytes(&names, "anims", 6); wbytes(&names, "a.gaf", 6); wbytes(&names, "b.pcx", 6); wbytes(&names, "c.txt", 6);
    const size_t na = a.n;
    wbytes(&a, names.p, names.n);
    w32(&dir, 0); w32(&dir, 20); w32(&dir, 1); w32(&dir, 40); w32(&dir, 1);
    w32(&dir, 1); w32(&dir, 0); w32(&dir, 0); w32(&dir, 64); w32(&dir, 2);
    w32(&dir, 19); w32(&dir, (uint32_t)f3); w32(&dir, 500); w32(&dir, 0); w32(&dir, 0); w32(&dir, 0);
    w32(&dir, 7); w32(&dir, (uint32_t)f1); w32(&dir, an + (uint32_t)lie); w32(&dir, (uint32_t)(f2 - f1)); w32(&dir, 0); w32(&dir, 0);
    w32(&dir, 13); w32(&dir, (uint32_t)f2); w32(&dir, 100000); w32(&dir, (uint32_t)(f3 - f2)); w32(&dir, 0); w32(&dir, 0);
    const size_t da = a.n;
    chunk(&a, dir.p, dir.n, F_ZLIB, 1, 9);
    p32(a.p + 8, (uint32_t)da); p32(a.p + 12, (uint32_t)(a.n - da)); p32(a.p + 16, (uint32_t)na); p32(a.p + 20, (uint32_t)names.n);
    p32(a.p + 24, 32);
    free(dir.p); free(names.p);
    if (f1_out) *f1_out = f1;
    if (f1_n) *f1_n = f2 - f1;
    return a;
}

/* Info-ZIP's two settings: version 2 makes them again (record_kept 0), version 1 keeps a model */
static void case_v2_infozip(void)
{
    static const int HOW[2] = { F_IZ6H, F_IZ9 };
    for (int k = 0; k < 2; ++k) {
        ptest_buf a = make_v2(HOW[k], NULL, NULL), c, rec;
        char stats[256] = "", label[64];
        snprintf(label, sizeof label, "v2 Info-ZIP %s", k ? "level 9" : "Iron Plague");
        P = P2;
        CHECK(round_trip(label, a.p, a.n, &c, &rec, 40, stats));
        if (!strstr(stats, "1 zlib chunks by zlib's setting, 1 by their units otherwise, 0 kept")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        CHECK(kept_of(P2, &rec) == 0);
        listing l;
        char err[256];
        CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.n == 4);
        check_member(&l, &c, "anims/a.gaf", IZDATA, sizeof IZDATA);
        free_listing(&l);
        /* the versions read only their own records */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P1->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        CHECK(P1->record_kept(&rr) == UINT64_MAX);
        if (!k) fuzz_record("v2 Info-ZIP", a.p, a.n, 150);
        free(c.p); free(rec.p);
        P = P1;
        CHECK(round_trip("v1 Info-ZIP", a.p, a.n, &c, &rec, 5, stats));
        CHECK(kept_of(P1, &rec) > 0);   /* (version 1: a model or tokens) */
        cr = ptest_reader(&cm, c.p, c.n); rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P2->encoder_open(&cr, &rr, err, sizeof err) == NULL);
        CHECK(P2->record_kept(&rr) == UINT64_MAX);
        free(c.p); free(rec.p);
        free(a.p);
    }
}

/* version 1's exact cases: Total Annihilation's archives (keyed and not), LZ77 and zlib, kept nothing; the chunk no packer
 * makes (literals only) refuses the archive */
static void case_v2_inherited(uint32_t hkey)
{
    hfile f[] = {
        { "", "readme.txt", TEXT, 3000, F_STORED, 0, 0 },
        { "units", "ARMFARK.FBI", TEXT + 100, 9000, F_LZ, 1, 0 },
        { "units", "big.fbi", TEXT, 150000, F_LZ, 1, 0 },
        { "units", "plain.fbi", TEXT + 7, 5000, F_LZ, 0, 0 },
        { "scripts", "ARMFARK.COB", TEXT + 333, 70000, F_ZLIB, 1, 9 },
        { "scripts", "fast.cob", TEXT + 999, 30000, F_ZLIB, 0, 1 },
        { "scripts", "noise.cob", RAND, RAND_N, F_ZLIB, 1, 6 },
        { "scripts", "copy.cob", RAND, RAND_N, F_SHARE, 1, 6 },
        { "anims", "iz.gaf", TEXT + 70, 40000, F_IZ6H, 0, 0 },
        { "anims", "empty.gaf", TEXT, 0, F_STORED, 0, 0 },
    };
    P = P2;
    ptest_buf a = make_v1(f, 10, hkey), c, rec;
    char stats[256] = "", want[256], err[256];
    CHECK(round_trip(hkey ? "v2 TA keyed" : "v2 TA", a.p, a.n, &c, &rec, 60, stats));
    snprintf(want, sizeof want, "%d stored, %d keyed, 5 LZ77 chunks made again (5 bytes after their ends kept), ", hkey ? 0 : 1, hkey ? 1 : 0);
    if (!strstr(stats, want) || !strstr(stats, "0 kept, 0 damaged")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
    CHECK(kept_of(P2, &rec) == 0);
    listing l;
    CHECK(do_list(a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    for (int i = 0; i < 10; ++i) {
        char p[256];
        snprintf(p, sizeof p, "%s%s%s", f[i].dir, *f[i].dir ? "/" : "", f[i].name);
        check_member(&l, &c, p, f[i].d, f[i].n);
    }
    free_listing(&l);
    free(c.p); free(rec.p);
    if (!hkey) fuzz_archive("v2 TA", a.p, a.n, 100);
    free(a.p);
    hfile g[] = { { "anims", "literal.gaf", TEXT + 5000, 3001, F_LZLIT, 1, 0 } };
    a = make_v1(g, 1, hkey);
    CHECK(do_decode(a.p, a.n, &c, &rec, err) == VG_ERR && strstr(err, "a plugin gap"));
    free(c.p); free(rec.p);
    free(a.p);
    P = P1;
}

/* damaged as shipped: a chunk's checksum, a chunk that does not decode to its size */
static void case_v2_damaged(void)
{
    P = P2;
    size_t f1, f1n;
    ptest_buf a = make_v2(F_ZLIB, &f1, &f1n), lied = make_v2l(F_ZLIB, NULL, NULL, 1), c, rec;
    char err[256], stats[256] = "";
    listing l;
    for (int k = 0; k < 3; ++k) {
        unsigned char *x = malloc(a.n);
        if (k == 0) { memcpy(x, a.p, a.n); x[f1 + 19 + 100] ^= 0x01; }   /* a byte of the stream: the checksum differs */
        else if (k == 1) memcpy(x, lied.p, a.n);                         /* chunk and entry say 60001: the stream makes 60000 */
        else { memcpy(x, a.p, a.n); x[f1 + 15] ^= 0x01; }                 /* the checksum alone (the stream decodes) */
        CHECK(do_list(x, a.n, &l, err) == VG_OK && l.order_ok && l.n == 4);
        const lmember *m = NULL;
        for (size_t i = 0; i < l.n; ++i) if (!strcmp(l.m[i].path, "anims/a.gaf.sqsh")) m = &l.m[i];
        CHECK(m != NULL && m->size == f1n - 19);
        int found_plain = 0;
        for (size_t i = 0; i < l.n; ++i) found_plain |= !strcmp(l.m[i].path, "anims/a.gaf");
        CHECK(!found_plain);
        CHECK(round_trip(k == 1 ? "v2 damaged size" : "v2 damaged checksum", x, a.n, &c, &rec, 30, stats));
        if (!strstr(stats, "1 damaged as shipped")) { CHECK(0); fprintf(stderr, "  %s\n", stats); }
        if (m && c.p) CHECK(memcmp(c.p + m->at, x + f1 + 19, f1n - 19) == 0);
        CHECK(kept_of(P2, &rec) == 0);
        free_listing(&l);
        free(c.p); free(rec.p);
        P = P1;
        CHECK(do_decode(x, a.n, &c, &rec, err) == VG_ERR || strstr(err, "kept") != NULL);   /* (version 1: refused, or the chunk kept) */
        free(c.p); free(rec.p);
        P = P2;
        free(x);
    }
    free(a.p); free(lied.p);
    P = P1;
}

/* cut short */
static void case_v2_cut_short(void)
{
    P = P2;
    size_t f1, f1n;
    ptest_buf a = make_v2(F_ZLIB, &f1, &f1n), c, rec;
    char err[256], want[160];
    listing l;
    const uint32_t says = g32(a.p + 8) + g32(a.p + 12);   /* the directory's end (it is last) */
    const size_t cuts[3] = { a.n - 3, f1 + 10, 24 };
    for (int k = 0; k < 3; ++k) {
        snprintf(want, sizeof want, "cut short: the format says %u bytes, the file has %zu", k == 2 ? 32u : says, cuts[k]);
        ptest_mem m;
        vg_reader r = ptest_reader(&m, a.p, cuts[k]);
        CHECK(P2->recognise(&r) == 1);
        CHECK(P1->recognise(&r) == 0);
        CHECK(do_decode(a.p, cuts[k], &c, &rec, err) == VG_ERR && strcmp(err, want) == 0);
        if (strcmp(err, want)) fprintf(stderr, "  cut %zu: %s\n", cuts[k], err);
        free(c.p); free(rec.p);
        CHECK(do_list(a.p, cuts[k], &l, err) == VG_ERR && strcmp(err, want) == 0);
        free_listing(&l);
    }
    /* Total Annihilation's layout: its data cut inside a chunk (the directory is whole): the chunk's end */
    hfile g[] = { { "", "a.fbi", TEXT, 4000, F_LZ, 0, 0 }, { "", "b.fbi", TEXT + 9, 4000, F_LZ, 0, 0 } };
    ptest_buf t = make_v1(g, 2, 0);
    const size_t ch = g32(t.p + 8) + 4 + 19 + 2;   /* inside the first chunk's data */
    const uint32_t cend = (uint32_t)(g32(t.p + 8) + 4 + 19 + g32(t.p + g32(t.p + 8) + 4 + 7));
    snprintf(want, sizeof want, "cut short: the format says %u bytes, the file has %zu", cend, ch);
    CHECK(do_list(t.p, ch, &l, err) == VG_ERR && strcmp(err, want) == 0);
    if (strcmp(err, want)) fprintf(stderr, "  TA cut: %s (wanted %s)\n", err, want);
    free_listing(&l);
    free(t.p);
    free(a.p);
    P = P1;
}

int main(int argc, char **argv)
{
    P = P1 = vg_plugin_find("HPI", 1);
    P2 = vg_plugin_find("HPI", 2);
    CHECK(P != NULL && P2 != NULL && P2->record_kept != NULL);
    if (!P || !P2) return PTEST_DONE();
    if (argc > 1 && !strcmp(argv[1], "--v2")) {
        make_sources();
        P = P2;
        for (int i = 2; i < argc; ++i) real_file(argv[i], NULL);
        free(TEXT); free(RAND);
        return PTEST_DONE();
    }
    CHECK(P->nsides == 0 && P->decode && P->encoder_open);
    make_sources();
    make_izdata();
    fprintf(stderr, "Cavedog HAPI archives\n");
    case_known_answer();
    case_v1(0);
    case_v1(0xBF);
    case_v2();
    fprintf(stderr, "version 2: Info-ZIP's deflate, version 1's exact cases, no fallback\n");
    case_v2_infozip();
    case_v2_inherited(0);
    case_v2_inherited(0xBF);
    fprintf(stderr, "version 2: damaged as shipped, cut short\n");
    case_v2_damaged();
    case_v2_cut_short();
    for (int i = 1; i < argc; ++i) real_file(argv[i], NULL);
    free(TEXT); free(RAND);
    return PTEST_DONE();
}
