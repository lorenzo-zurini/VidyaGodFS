/* test_dwarfs.c - the DWARFS plugin: images made here (a Thrift compact schema of frozen layouts of our own choosing, the
 * metadata laid out by it: chunks, folders, inodes, the chunk table, links, modes, folder entries, a shared file, names
 * and link targets as string tables), two blocks (one zstd, one stored), bare and after an ELF runtime: the members are
 * the files by path (a file of two chunks in two blocks, a hard link sharing its chunks, a link), every image is made
 * again bit for bit; an LZ4 section is refused by name, damaged images and records never crash.
 *
 * Extra arguments are real DwarFS images or AppImages to round-trip too (read only), their numbers printed.
 */
#include "psimple.h"

#include <zstd.h>

#include "zsengine.h"

extern const vg_plugin vg_plugin_dwarfs, vg_plugin_dwarfs2;
static const vg_plugin *P = &vg_plugin_dwarfs;
static int mk22;   /* (version 2's tests) zstd sections made by zs157 at level 22: 1 without, 2 with a checksum */
static const unsigned char *extra; static size_t nextra;   /* (version 2's tests) a third block, of no file's */

/* ---- Thrift compact ---------------------------------------------------------------------------------------------- */
static void t_varint(ptest_buf *b, uint64_t v) { while (v >= 0x80) { b_u8(b, (unsigned)(v & 0x7F) | 0x80); v >>= 7; } b_u8(b, (unsigned)v); }
static void t_zz(ptest_buf *b, int64_t v) { t_varint(b, ((uint64_t)v << 1) ^ (uint64_t)(v >> 63)); }

typedef struct tfield { int id, layout, offset; } tfield;
typedef struct tlayout { int size, bits; tfield f[12]; int nf; } tlayout;

static void t_layout(ptest_buf *b, const tlayout *l)
{
    b_u8(b, 0x15); t_zz(b, l->size);             /* 1: i32 */
    b_u8(b, 0x14); t_zz(b, l->bits);             /* 2: i16 */
    if (l->nf) {
        b_u8(b, 0x1B);                            /* 3: map */
        t_varint(b, (uint64_t)l->nf);
        b_u8(b, 0x4C);                            /* i16 -> struct */
        for (int i = 0; i < l->nf; ++i) {
            t_zz(b, l->f[i].id);
            b_u8(b, 0x14); t_zz(b, l->f[i].layout);
            b_u8(b, 0x14); t_zz(b, l->f[i].offset);
            b_u8(b, 0);
        }
    }
    b_u8(b, 0);
}

/* layouts (ids are the indexes) */
enum { U32, BOOL, LIST_U32, CHUNK, LIST_CHUNK, DIR, LIST_DIR, INODE, LIST_INODE, DENT, LIST_DENT, OPT_LIST_DENT, OPT_LIST_U32,
       STRING, STRTAB, OPT_STRTAB, ROOT, NLAYOUTS };
static const tlayout LAYOUTS[NLAYOUTS] = {
    [U32] = { 0, 32, { { 0 } }, 0 },
    [BOOL] = { 0, 1, { { 0 } }, 0 },
    [LIST_U32] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, U32, 0 } }, 3 },
    [CHUNK] = { 12, 96, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, U32, -64 } }, 3 },
    [LIST_CHUNK] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, CHUNK, 0 } }, 3 },
    [DIR] = { 4, 32, { { 2, U32, 0 } }, 1 },
    [LIST_DIR] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, DIR, 0 } }, 3 },
    [INODE] = { 4, 32, { { 2, U32, 0 } }, 1 },
    [LIST_INODE] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, INODE, 0 } }, 3 },
    [DENT] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 } }, 2 },
    [LIST_DENT] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 }, { 3, DENT, 0 } }, 3 },
    [OPT_LIST_DENT] = { 9, 72, { { 1, BOOL, 0 }, { 2, LIST_DENT, 1 } }, 2 },
    [OPT_LIST_U32] = { 9, 72, { { 1, BOOL, 0 }, { 2, LIST_U32, 1 } }, 2 },
    [STRING] = { 8, 64, { { 1, U32, 0 }, { 2, U32, -32 } }, 2 },
    [STRTAB] = { 17, 136, { { 1, STRING, 0 }, { 3, LIST_U32, 8 }, { 4, BOOL, 16 } }, 3 },
    [OPT_STRTAB] = { 18, 144, { { 1, BOOL, 0 }, { 2, STRTAB, 1 } }, 2 },
    [ROOT] = { 102, 816, { { 1, LIST_CHUNK, 0 }, { 2, LIST_DIR, -64 }, { 3, LIST_INODE, 16 }, { 4, LIST_U32, 24 }, { 6, LIST_U32, 32 },
                           { 9, LIST_U32, 40 }, { 19, OPT_LIST_DENT, 48 }, { 20, OPT_LIST_U32, 57 }, { 24, OPT_STRTAB, 66 },
                           { 25, OPT_STRTAB, 84 } }, 10 },
};

static ptest_buf schema_bytes(void)
{
    ptest_buf b = { 0 };
    b_u8(&b, 0x2B);                               /* 2: map<i16, Layout> */
    t_varint(&b, NLAYOUTS);
    b_u8(&b, 0x4C);
    for (int i = 0; i < NLAYOUTS; ++i) { t_zz(&b, i); t_layout(&b, &LAYOUTS[i]); }
    b_u8(&b, 0x14); t_zz(&b, ROOT);                /* 3: i16 rootLayout */
    b_u8(&b, 0);
    return b;
}

/* ---- the metadata ------------------------------------------------------------------------------------------------ */
typedef struct meta { unsigned char m[4096]; size_t n; } meta;
static void m32(meta *M, size_t at, uint32_t v) { for (int i = 0; i < 4; ++i) M->m[at + (size_t)i] = (unsigned char)(v >> (8 * i)); }
/* a list at byte `field` (its distance and count), items of isize bytes appended: where they go */
static size_t m_list_from(meta *M, size_t field, size_t base, uint32_t count, size_t isize)
{
    const size_t at = M->n;
    m32(M, field, (uint32_t)(at - base));
    m32(M, field + 4, count);
    M->n += count * isize;
    return at;
}
static size_t m_list(meta *M, size_t field, uint32_t count, size_t isize) { return m_list_from(M, field, field, count, isize); }

static unsigned char BLOCK0[130];   /* 100 bytes of a.txt's first chunk, then 30 bytes of b.bin (made in main) */

static ptest_buf metadata_bytes(int packed)
{
    meta M;
    memset(&M, 0, sizeof M);
    M.n = 102;
    /* chunks: a.txt = block 0 [0, 100) + block 1 [0, 50); b.bin = block 0 [100, 130) */
    /* (and "hard": a shared file, its group 0's chunks after the unique files': block 1 [0, 50) + block 0 [100, 130)) */
    size_t c = m_list(&M, 0, 5, 12);
    const uint32_t ch[5][3] = { { 0, 0, 100 }, { 1, 0, 50 }, { 0, 100, 30 }, { 1, 0, 50 }, { 0, 100, 30 } };
    for (int i = 0; i < 5; ++i) for (int k = 0; k < 3; ++k) m32(&M, c + 12 * (size_t)i + 4 * (size_t)k, ch[i][k]);
    /* inodes: 0 root, 1 sub (folders), 2 link, 3 a.txt, 4 b.bin, 5 hard (shared: a.txt) */
    /* directories: first entries 1 (root), 4 (sub), 6 (the end) */
    c = m_list_from(&M, 8, 0, 3, 4);   /* (a field at a bit offset: its distance counts from the root's byte) */
    m32(&M, c, 1); m32(&M, c + 4, 4); m32(&M, c + 8, 6);
    c = m_list(&M, 16, 6, 4);
    const uint32_t mi[6] = { 0, 0, 1, 2, 2, 2 };
    for (int i = 0; i < 6; ++i) m32(&M, c + 4 * (size_t)i, mi[i]);
    c = m_list(&M, 24, 4, 4);                                  /* chunk table: a.txt, b.bin, then shared group 0 */
    m32(&M, c, 0); m32(&M, c + 4, 2); m32(&M, c + 8, 3); m32(&M, c + 12, 5);
    c = m_list(&M, 32, 1, 4);                                  /* symlink table */
    m32(&M, c, 0);
    c = m_list(&M, 40, 3, 4);                                  /* modes */
    m32(&M, c, 040755); m32(&M, c + 4, 0120777); m32(&M, c + 8, 0100644);
    /* folder entries: 0 the root; root's: 1 a.txt, 2 hard, 3 sub; sub's: 4 b.bin, 5 link (names: 0 "", 1 a.txt, 2 hard,
     * 3 sub, 4 b.bin, 5 link) */
    M.m[48] = 1;
    c = m_list(&M, 49, 6, 8);
    const uint32_t de[6][2] = { { 0, 0 }, { 1, 3 }, { 2, 5 }, { 3, 1 }, { 4, 4 }, { 5, 2 } };
    for (int i = 0; i < 6; ++i) { m32(&M, c + 8 * (size_t)i, de[i][0]); m32(&M, c + 8 * (size_t)i + 4, de[i][1]); }
    M.m[57] = 1;
    c = m_list(&M, 58, 1, 4);                                  /* shared files: hard is group 0 */
    m32(&M, c, 0);
    /* names: a string table at 66 + 1 */
    const char *names[6] = { "", "a.txt", "hard", "sub", "b.bin", "link" };
    M.m[66] = 1;
    size_t st = 67, total = 0;
    for (int i = 0; i < 6; ++i) total += strlen(names[i]);
    size_t buf = m_list(&M, st, (uint32_t)total, 1);
    size_t at = 0;
    c = m_list(&M, st + 8, packed ? 6 : 7, 4);
    if (!packed) m32(&M, c, 0);
    for (int i = 0; i < 6; ++i) {
        memcpy(M.m + buf + at, names[i], strlen(names[i]));
        at += strlen(names[i]);
        m32(&M, c + 4 * (size_t)(packed ? i : i + 1), packed ? (uint32_t)strlen(names[i]) : (uint32_t)at);
    }
    M.m[st + 16] = (unsigned char)packed;
    /* link targets */
    M.m[84] = 1;
    st = 85;
    buf = m_list(&M, st, 8, 1);
    memcpy(M.m + buf, "../a.txt", 8);
    c = m_list(&M, st + 8, 2, 4);
    m32(&M, c, 0); m32(&M, c + 4, 8);
    ptest_buf b = { 0 };
    b_put(&b, M.m, M.n);
    return b;
}

/* ---- the image --------------------------------------------------------------------------------------------------- */
static void section(ptest_buf *img, uint32_t num, unsigned type, unsigned comp, const unsigned char *p, size_t n)
{
    b_put(img, "DWARFS", 6);
    b_u8(img, 2); b_u8(img, 5);
    for (int i = 0; i < 40; ++i) b_u8(img, (unsigned)(num * 13 + (uint32_t)i));   /* (checksums: kept as they are) */
    b_u32(img, num); b_u16(img, type); b_u16(img, comp);
    b_u32(img, (uint32_t)n); b_u32(img, 0);
    b_put(img, p, n);
}

static void zsection(ptest_buf *img, uint32_t num, unsigned type, const unsigned char *p, size_t n, int level)
{
    size_t cap = ZSTD_compressBound(n);
    unsigned char *z = malloc(cap);
    size_t zn;
    if (mk22) { const vgzs_cfg cfg = { 22, VGZS_LOAD, mk22 == 2 && type == 8, 0, 1, n }; zn = zs157_enc_once(&cfg, NULL, 0, p, n, z, cap); }
    else zn = ZSTD_compress(z, cap, p, n, level);
    section(img, num, type, 2, z, zn);
    free(z);
}

static ptest_buf image(int elf, int packed, unsigned block1_comp)
{
    ptest_buf img = { 0 };
    if (elf) {   /* a 64-bit ELF header and one section header after it: the image starts at 128 */
        unsigned char h[128];
        memset(h, 0, sizeof h);
        memcpy(h, "\x7f" "ELF", 4);
        h[4] = 2; h[5] = 1; h[6] = 1; h[8] = 'A'; h[9] = 'I'; h[10] = 2;
        h[0x28] = 64;           /* shoff */
        h[0x3A] = 64;           /* shentsize */
        h[0x3C] = 1;            /* shnum */
        b_put(&img, h, sizeof h);
    }
    zsection(&img, 0, 0, BLOCK0, 130, 19);
    unsigned char b1[50];
    for (int i = 0; i < 50; ++i) b1[i] = (unsigned char)('A' + i % 26);
    if (block1_comp == 0) section(&img, 1, 0, 0, b1, 50);
    else section(&img, 1, 0, block1_comp, b1, 50);
    if (extra) zsection(&img, 9, 0, extra, nextra, 3);
    ptest_buf s = schema_bytes(), m = metadata_bytes(packed);
    section(&img, 2, 7, 0, s.p, s.n);
    zsection(&img, 3, 8, m.p, m.n, 3);
    const unsigned char ix[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    section(&img, 4, 9, 0, ix, 16);
    free(s.p); free(m.p);
    return img;
}

static void one(const char *label, int elf, int packed)
{
    ptest_buf img = image(elf, packed, 0), c, r;
    CHECK(ps_recognise(P, img.p, img.n) == 1);
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, img.p, img.n, &l, err) == VG_OK);
    if (*err) fprintf(stderr, "  %s: %s\n", label, err);
    CHECK(l.parents_ok);
    CHECK(l.n == 5);   /* a.txt, hard, sub, sub/b.bin, sub/link */
    if (ps_round_trip(P, label, img.p, img.n, &c, &r, 60)) {
        /* the content: block 0 (130), block 1 (50), the schema, the metadata, the index */
        unsigned char want[150];
        memcpy(want, BLOCK0, 100);
        for (int i = 0; i < 50; ++i) want[100 + i] = (unsigned char)('A' + i % 26);
        const lmember *a = ps_find(&l, "a.txt"), *h = ps_find(&l, "hard"), *b = ps_find(&l, "sub/b.bin"), *k = ps_find(&l, "sub/link"), *d = ps_find(&l, "sub");
        CHECK(a && a->size == 150 && a->nx == 2 && a->where == VG_IN_CONTENT && memcmp(c.p + a->at, want, 100) == 0 && memcmp(c.p + 130, want + 100, 50) == 0);
        CHECK(h && h->size == 80 && h->nx == 2 && h->at == 130 && memcmp(c.p + 130, want + 100, 50) == 0);   /* (block 1 is at 130) */
        CHECK(b && b->size == 30 && b->nx == 1 && memcmp(c.p + b->at, BLOCK0 + 100, 30) == 0);
        CHECK(k && k->kind == VG_LINK);
        CHECK(d && d->kind == VG_DIR);
        fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", label, img.n, c.n, r.n);
        ps_hostile_record(P, &c, &r, img.n, r.n, 200);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    ps_hostile_container(P, img.p, img.n, img.n, 300);
    free(img.p);
}

/* version 2: sections zs157 makes at level 22 (the block without a checksum, the metadata with one) keep nothing; the
 * system's libzstd's frames are kept as version 1 keeps them */
static void version2(void)
{
    const vg_plugin *P2 = &vg_plugin_dwarfs2;
    /* a third block of 200 KB whose level-22 frame is not level 19's: long copies (300 to 3300 bytes) from anywhere
     * before, between runs of letters (level 19 stops looking at a match of 256 bytes, level 22 at 999) */
    const size_t NB = 200000;
    unsigned char *big = malloc(NB);
    for (size_t i = 0; i < NB;) {
        const size_t L = 300 + (size_t)(ps_rnd() % 3000);
        if (i < 4096 || ps_rnd() % 5 == 0) for (size_t k = 0; k < L && i < NB; ++k) big[i++] = (unsigned char)('a' + ps_rnd() % 26);
        else { const size_t back = 1 + (size_t)(ps_rnd() % i); for (size_t k = 0; k < L && i < NB; ++k, ++i) big[i] = big[i - back]; }
    }
    extra = big; nextra = NB;
    {   /* (check the premise: level 19 makes another frame of it) */
        const vgzs_cfg c19 = { 19, VGZS_LOAD, 0, 0, 1, nextra }, c22 = { 22, VGZS_LOAD, 0, 0, 1, nextra };
        unsigned char *a = malloc(300000), *b = malloc(300000);
        const size_t an = zs157_enc_once(&c19, NULL, 0, big, nextra, a, 300000), bn = zs157_enc_once(&c22, NULL, 0, big, nextra, b, 300000);
        CHECK(an && bn && (an != bn || memcmp(a, b, an) != 0));
        free(a); free(b);
    }
    mk22 = 2;
    ptest_buf img = image(1, 0, 0), c, r;
    mk22 = 0;
    extra = NULL;
    if (ps_round_trip(P2, "version 2, level 22", img.p, img.n, &c, &r, 60)) {
        /* the index: 5 sections of 40 bytes before the 48-byte trailer; kinds 1 (block 0) and 2 (the metadata) */
        const unsigned char *ix = r.p + r.n - 48 - 6 * 40;
        CHECK(ix[32] == 1 && ix[40 + 32] == 0 && ix[2 * 40 + 32] == 1 && ix[4 * 40 + 32] == 2 && ix[5 * 40 + 32] == 0);
        CHECK(r.n == 128 + 6 * 64 + 6 * 40 + 48);   /* the runtime, the headers, the index, the trailer: no zstd record */
        fprintf(stderr, "  version 2, level 22: %zu bytes, record %zu\n", img.n, r.n);
        ps_hostile_record(P2, &c, &r, img.n, r.n, 150);
        /* a made section relabelled with the other checksum form: refused when it is read */
        unsigned char *x = malloc(r.n);
        memcpy(x, r.p, r.n);
        x[r.n - 48 - 6 * 40 + 32] = 2;
        ptest_mem cm, xm;
        char err[256];
        vg_reader cr = ptest_reader(&cm, c.p, c.n), xr = ptest_reader(&xm, x, r.n);
        void *e = P2->encoder_open(&cr, &xr, err, sizeof err);
        unsigned char *o = malloc(img.n);
        CHECK(!e || P2->encode(e, 0, o, img.n, err, sizeof err) != VG_OK);
        if (e) P2->encoder_close(e);
        x[r.n - 48 - 6 * 40 + 32] = 3;   /* a kind that does not exist: refused when opened */
        CHECK(P2->encoder_open(&cr, &xr, err, sizeof err) == NULL);
        free(o); free(x);
        free(c.p); free(r.p);
    }
    ps_later_version(P, P2, "versions 1 and 2", img.p, img.n, 1.05);
    free(img.p);
    free(big);
    ptest_buf other = image(0, 0, 0);
    if (ps_round_trip(P2, "version 2, libzstd's frames", other.p, other.n, &c, &r, 30)) {
        /* (tiny frames: libzstd's at levels 19 and 3 may well be level 22's too; what matters is the round trip) */
        free(c.p); free(r.p);
    }
    free(other.p);
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    listing l;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &l, err) == VG_OK);
    if (ps_round_trip(P, path, a, n, &c, &r, 10)) {
        fprintf(stderr, "  %s: %zu bytes, %zu members, content %zu, record %zu\n", path, n, l.n, c.n, r.n);
        free(c.p); free(r.p);
    }
    ps_free_listing(&l);
    free(a);
}

int main(int argc, char **argv)
{
    for (int i = 0; i < 130; ++i) BLOCK0[i] = (unsigned char)(i < 100 ? "0123456789abcdefghijklmnopqrstuvwxyz"[i % 36] : 'A' + (i * 7) % 26);
    one("bare image", 0, 0);
    one("AppImage (an ELF runtime first)", 1, 0);
    one("packed name index", 0, 1);
    /* an LZ4 section: refused, by name */
    {
        ptest_buf img = image(0, 0, 3), c, r;
        char err[256] = "";
        CHECK(ps_decode(P, img.p, img.n, &c, &r, err) != VG_OK && strstr(err, "LZ4") != NULL);
        free(c.p); free(r.p); free(img.p);
    }
    /* not DwarFS: not recognised */
    {
        ptest_buf img = image(0, 0, 0);
        img.p[0] = 'd';
        CHECK(ps_recognise(P, img.p, img.n) == 0);
        img.p[0] = 'D';
        img.p[6] = 1;   /* format 1 */
        CHECK(ps_recognise(P, img.p, img.n) == 0);
        free(img.p);
    }
    version2();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
