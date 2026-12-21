/* test_gcm.c - the GCM plugin, version 1, and its Wii variant WIIPART (the same disc made with the Wii magic and every
 * offset in 4-byte units, as a Wii partition's decrypted data holds it): GameCube disc images made here (boot.bin with the magic, bi2.bin, an
 * apploader, a DOL, an FST of nested folders) list their system files and every FST file as ranges of the image, in path
 * order with their folders, Windows-1252 names read into UTF-8, an empty file without an extent. Damaged FSTs (a folder
 * whose range escapes its parent, a name past the table, a file past the image, a bad flag) are refused, and random
 * damage never crashes.
 *
 * GCM 2 (coded): the padding generator against bytes of two real discs (Super Mario Sunshine's and The Wind Waker's,
 * known answers); a disc made here whose gaps hold Nintendo's padding, zeros and raw bytes: the content is the members' merged ranges, the members the same paths and sizes as version 1's as ranges of
 * it, the record a few hundred bytes, the image made again bit for bit (whole, in pieces, at random places); a disc of
 * another ID's padding keeps it raw; a damaged record is refused or read without a crash; random damage never crashes.
 *
 * Extra arguments are real images to list (read whole: small ones only). */
#include "psimple.h"
#include "gcjunk.h"

static const vg_plugin *P;
static unsigned SHIFT;   /* 0: a GameCube disc; 2: a Wii partition's decrypted data (WIIPART) */

static void be32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16); p[2] = (unsigned char)(v >> 8); p[3] = (unsigned char)v; }

typedef struct fent { int dir; const char *name; uint32_t parent, next; const char *data; } fent;

/* an image: the system parts, then the FST, then the files' data (each 32-byte aligned) */
static unsigned char *make_gcm(const fent *f, int nf, size_t *n, uint32_t *file_at)
{
    const size_t cap = 1 << 20;
    unsigned char *a = calloc(cap, 1);
    memcpy(a, SHIFT ? "RMGE01" : "GZLE01", 6);
    be32(a + (SHIFT ? 0x18 : 0x1C), SHIFT ? 0x5D1C9EA3u : 0xC2339F3Du);
    memcpy(a + 0x20, "TEST GAME", 9);
    /* apploader: header, 100 bytes of code, 20 of trailer */
    memcpy(a + 0x2440, "2004/02/03", 10);
    be32(a + 0x2454, 100); be32(a + 0x2458, 20);
    uint32_t at = 0x2440 + 0x20 + 120;
    at = (at + 31) & ~31u;
    /* DOL: text section 0 at 0x100 for 0x80 bytes, data section 0 at 0x180 for 0x40 */
    const uint32_t dol = at;
    be32(a + dol + 0x00, 0x100); be32(a + dol + 0x90, 0x80);
    be32(a + dol + 0x1C, 0x180); be32(a + dol + 0x90 + 0x1C, 0x40);
    at = dol + 0x1C0;
    at = (at + 31) & ~31u;
    const uint32_t fst = at;
    /* FST: root + entries, then names */
    const uint32_t count = (uint32_t)nf + 1;
    uint32_t names = count * 12, nat = 0;
    char *tab = calloc(4096, 1);
    for (int i = 0; i < nf; ++i) { const size_t l = strlen(f[i].name) + 1; memcpy(tab + nat, f[i].name, l); be32(a + fst + 12 * (i + 1), nat); nat += (uint32_t)l; }
    a[fst] = 1; be32(a + fst + 8, count);
    memcpy(a + fst + names, tab, nat);
    const uint32_t fst_n = (names + nat + 3) & ~3u;
    at = fst + fst_n;
    for (int i = 0; i < nf; ++i) {
        unsigned char *e = a + fst + 12 * (i + 1);
        e[0] = (unsigned char)f[i].dir;
        if (f[i].dir) { be32(e + 4, f[i].parent); be32(e + 8, f[i].next); continue; }
        at = (at + 31) & ~31u;
        const uint32_t len = (uint32_t)strlen(f[i].data);
        be32(e + 4, at >> SHIFT); be32(e + 8, len);
        memcpy(a + at, f[i].data, len);
        file_at[i] = at;
        at += len;
    }
    be32(a + 0x420, dol >> SHIFT); be32(a + 0x424, fst >> SHIFT); be32(a + 0x428, fst_n >> SHIFT);
    free(tab);
    *n = (size_t)at + 100;
    return a;
}

static const fent DISC[] = {
    { 1, "audio", 0, 5, NULL },             /* 1 */
    { 0, "bgm.adp", 0, 0, "music music music" },
    { 1, "se", 1, 5, NULL },                /* 3 */
    { 0, "hit.dsp", 0, 0, "boom" },        /* 4: ends both folders */
    { 0, "opening.bnr", 0, 0, "BNR1 banner" },
    { 0, "empty.bin", 0, 0, "" },
    { 0, "caf\xe9.txt", 0, 0, "latin-1 name" },
};

static void case_disc(void)
{
    uint32_t fat[16] = { 0 };
    size_t n = 0;
    const int nf = (int)(sizeof DISC / sizeof DISC[0]);
    unsigned char *a = make_gcm(DISC, nf, &n, fat);
    listing l;
    char err[256] = "";
    CHECK(ps_recognise(P, a, n) == 1);
    CHECK(ps_list(P, a, n, &l, err) == VG_OK);
    if (err[0]) fprintf(stderr, "  %s\n", err);
    CHECK(l.order_ok && l.parents_ok);
    CHECK(ps_member_is(&l, "files/audio/bgm.adp", a, "music music music", 17));
    CHECK(ps_member_is(&l, "files/audio/se/hit.dsp", a, "boom", 4));
    CHECK(ps_member_is(&l, "files/opening.bnr", a, "BNR1 banner", 11));
    CHECK(ps_member_is(&l, "files/empty.bin", a, "", 0));
    CHECK(ps_find(&l, "files/caf\xc3\xa9.txt") != NULL);
    const lmember *m = ps_find(&l, "sys/boot.bin");
    CHECK(m && m->at == 0 && m->size == 0x440 && m->where == VG_IN_CONTAINER);
    m = ps_find(&l, "sys/bi2.bin");
    CHECK(m && m->at == 0x440 && m->size == 0x2000);
    m = ps_find(&l, "sys/apploader.img");
    CHECK(m && m->at == 0x2440 && m->size == 0x20 + 120);
    m = ps_find(&l, "sys/main.dol");
    CHECK(m && m->size == 0x1C0);
    m = ps_find(&l, "sys/fst.bin");
    CHECK(m && m->size == 8 * 12 + 56);   /* (a multiple of 4: both kinds' tables are padded so) */
    const lmember *d = ps_find(&l, "files/audio/se");
    CHECK(d && d->kind == VG_DIR);
    CHECK(l.n == 5 + 3 + 6);   /* sys parts; files, audio, se; six files */
    ps_free_listing(&l);
    /* damage, each refused */
    unsigned char *x = malloc(n);
    const uint32_t fst = ((uint32_t)a[0x424] << 24 | (uint32_t)a[0x425] << 16 | (uint32_t)a[0x426] << 8 | a[0x427]) << SHIFT;
    struct { size_t at; uint32_t v; const char *what; } bad[] = {
        { fst + 12 * 3 + 8, 6, "a folder past its parent's end" },
        { fst + 12 * 1 + 8, 1, "a folder ending before itself" },
        { fst + 12 * 3 + 4, 2, "a folder naming another parent" },
        { fst + 12 * 2 + 0, 0x00FFFFFF, "a name past the table" },
        { fst + 12 * 2 + 4, ((uint32_t)n - 4) >> SHIFT, "a file past the image" },
        { fst + 12 * 5, 0x07000000, "flag 7" },
        { 0x428, 0x7FFFFFFF, "an FST past the image" },
        { 0x420, ((uint32_t)n - 8) >> SHIFT, "a DOL past the image" },
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        memcpy(x, a, n);
        be32(x + bad[i].at, bad[i].v);
        if (bad[i].at == fst + 12 * 2 + 0) { x[fst + 24] = 0; x[fst + 25] = 0xFF; x[fst + 26] = 0xFF; x[fst + 27] = 0xFF; }
        const int rc = ps_list(P, x, n, &l, err);
        CHECK(rc == VG_ERR);
        if (rc != VG_ERR) fprintf(stderr, "  not refused: %s\n", bad[i].what);
        CHECK(l.n == 0);
        ps_free_listing(&l);
    }
    memcpy(x, a, n);
    x[SHIFT ? 0x18 : 0x1C] ^= 1;
    CHECK(ps_recognise(P, x, n) == 0);
    /* each kind refuses the other's */
    const vg_plugin *other = vg_plugin_find(SHIFT ? "GCM" : "WIIPART", 1);
    ptest_mem om;
    vg_reader orr = ptest_reader(&om, a, n);
    CHECK(other && other->recognise(&orr) == 0);
    if (SHIFT) {   /* a whole Wii disc's own header (its partitions encrypted): the magic, but no FST in it */
        memcpy(x, a, n);
        memset(x + 0x420, 0, 12);
        CHECK(ps_recognise(P, x, n) == 0);
    }
    ps_hostile_container(P, a, n, fst + 200, 3000);
    free(x);
    free(a);
}

/* ---- GCM 2 ---- */

static int hexeq(const unsigned char *p, const char *hex)
{
    for (size_t i = 0; hex[2 * i]; ++i) { unsigned v; sscanf(hex + 2 * i, "%2x", &v); if (p[i] != v) return 0; }
    return 1;
}

static void case_junk_known(void)
{
    unsigned char b[16];
    gcjunk_fill((const unsigned char *)"GMSE", 0, 4266336, b, 16);          /* Super Mario Sunshine, after its last system file */
    CHECK(hexeq(b, "dd6b893e82ac9b2137e6da6217c3e412"));
    gcjunk_fill((const unsigned char *)"GMSE", 0, 0x440000, b, 8);          /* a block's first bytes */
    CHECK(hexeq(b, "7014f03d2ab7cd9e"));
    gcjunk_fill((const unsigned char *)"GMSE", 0, 0x447FF0, b, 16);         /* a block's last bytes (15 forwards in) */
    CHECK(hexeq(b, "a9700115ee93c74393fddada1a845e6d"));
    gcjunk_fill((const unsigned char *)"GZLE", 0, 0x3E0100, b, 16);         /* The Wind Waker */
    CHECK(hexeq(b, "30213b1fa6b2c5ae38259f111d6d1ee2"));
    /* one call over a block's end is two calls' bytes */
    unsigned char x[100], y[100];
    gcjunk_fill((const unsigned char *)"GMSE", 0, 0x447FD0, x, 100);
    gcjunk_fill((const unsigned char *)"GMSE", 0, 0x447FD0, y, 48);
    gcjunk_fill((const unsigned char *)"GMSE", 0, 0x448000, y + 48, 52);
    CHECK(memcmp(x, y, 100) == 0);
    /* the disc number counts */
    gcjunk_fill((const unsigned char *)"GMSE", 1, 0x440000, b, 8);
    CHECK(!hexeq(b, "7014f03d2ab7cd9e"));
}

/* a disc whose files lie far apart: version 1's image, its gaps then filled with padding (of `id`), zeros and raw bytes */
static unsigned char *make_padded(const char *id, unsigned disc, size_t *n, size_t *raw)
{
    static const fent F[] = {
        { 0, "a.bin", 0, 0, "first file's bytes" },
        { 0, "b.bin", 0, 0, "second" },
        { 0, "c.bin", 0, 0, "third file" },
        { 0, "d.bin", 0, 0, "fourth" },
    };
    uint32_t fat[5] = { 0 };
    size_t n1 = 0;
    unsigned char *a1 = make_gcm(F, 4, &n1, fat);
    const size_t N = 0x60000;
    unsigned char *a = calloc(N, 1);
    memcpy(a, a1, n1);
    memcpy(a, "GMSE01", 6);
    a[6] = (unsigned char)disc;   /* the disc number */
    /* b.bin and c.bin moved far out */
    const uint32_t fst = (uint32_t)a[0x424] << 24 | (uint32_t)a[0x425] << 16 | (uint32_t)a[0x426] << 8 | a[0x427];
    const uint32_t bat = 0x2A000, cat = 0x51234, dat = cat + 10 + 17 + 20;
    memset(a + fat[1], 0, 6); memset(a + fat[2], 0, 10); memset(a + fat[3], 0, 6);
    memcpy(a + bat, "second", 6);
    be32(a + fst + 12 * 2 + 4, bat);
    memcpy(a + cat, "third file", 10);
    be32(a + fst + 12 * 3 + 4, cat);
    memcpy(a + dat, "fourth", 6);
    be32(a + fst + 12 * 4 + 4, dat);
    /* gaps: padding from a.bin's end to 0x20000, zeros to 0x22000, padding to b.bin, then 300 raw bytes, padding to
     * c.bin, 17 raw bytes after c.bin, 20 bytes of padding (a run shorter than 32 that ends its gap) to d.bin, then
     * padding to the end */
    size_t end0 = fat[0] + 18;
    gcjunk_fill((const unsigned char *)id, disc, end0, a + end0, 0x20000 - end0);
    gcjunk_fill((const unsigned char *)id, disc, 0x22000, a + 0x22000, bat - 0x22000);
    for (size_t i = 0; i < 300; ++i) a[bat + 6 + i] = (unsigned char)(i * 37 + 1);
    gcjunk_fill((const unsigned char *)id, disc, bat + 306, a + bat + 306, cat - bat - 306);
    for (size_t i = 0; i < 17; ++i) a[cat + 10 + i] = (unsigned char)(0xA0 + i);
    gcjunk_fill((const unsigned char *)id, disc, cat + 27, a + cat + 27, 20);
    gcjunk_fill((const unsigned char *)id, disc, dat + 6, a + dat + 6, N - dat - 6);
    free(a1);
    *n = N;
    *raw = 300 + 17;
    return a;
}

static void case_gcm2(void)
{
    const vg_plugin *P1 = vg_plugin_find("GCM", 1), *P2 = vg_plugin_find("GCM", 2);
    CHECK(P2 != NULL && P2->decode != NULL && P2->nsides == 0);
    if (!P2) return;
    size_t n = 0, raw = 0;
    unsigned char *a = make_padded("GMSE", 1, &n, &raw);
    listing l1, l2;
    char err[256] = "";
    CHECK(ps_recognise(P2, a, n) == 1);
    CHECK(ps_list(P1, a, n, &l1, err) == VG_OK);
    CHECK(ps_list(P2, a, n, &l2, err) == VG_OK);
    CHECK(l2.order_ok && l2.parents_ok && l1.n == l2.n);
    for (size_t i = 0; i < l1.n && i < l2.n; ++i)
        CHECK(strcmp(l1.m[i].path, l2.m[i].path) == 0 && l1.m[i].size == l2.m[i].size && l1.m[i].kind == l2.m[i].kind &&
              (l2.m[i].kind != VG_FILE || !l2.m[i].size || l2.m[i].where == VG_IN_CONTENT));
    ptest_buf c, r;
    CHECK(ps_round_trip(P2, "padded disc", a, n, &c, &r, 200));
    /* the content: the members' merged ranges, each member its own bytes in it */
    CHECK(ps_member_is(&l2, "files/a.bin", c.p, "first file's bytes", 18));
    CHECK(ps_member_is(&l2, "files/b.bin", c.p, "second", 6));
    CHECK(ps_member_is(&l2, "files/c.bin", c.p, "third file", 10));
    const lmember *mb = ps_find(&l2, "files/b.bin"), *mc = ps_find(&l2, "files/c.bin"), *ma = ps_find(&l2, "files/a.bin");
    CHECK(mb && mc && ma && mc->at == mb->at + 6 && mb->at == ma->at + 18);   /* back to back, in image order */
    uint64_t sum = 0;
    for (size_t i = 0; i < l1.n; ++i) if (l1.m[i].kind == VG_FILE) sum += l1.m[i].size;
    CHECK(c.n == sum);   /* (no two members share bytes here: the content is all of them) */
    /* the record: the raw bytes and a small index */
    CHECK(r.n >= raw + 24 && r.n < raw + 200 && (unsigned char)r.p[r.n - 24 + 8] == (raw & 255) && (unsigned char)r.p[r.n - 24 + 9] == raw >> 8);   /* (the trailer's raw size) */
    fprintf(stderr, "  padded disc of %zu bytes: content %zu, record %zu (%zu raw)\n", n, c.n, r.n, raw);
    ps_hostile_record(P2, &c, &r, n, r.n, 400);
    /* version 1's listing does not read version 2's record, and a record cut short is refused */
    ptest_mem cm, rm;
    vg_reader cr = ptest_reader(&cm, c.p, c.n), rr = ptest_reader(&rm, r.p, r.n - 1);
    CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    /* a content one byte short does not open */
    vg_reader cr2 = ptest_reader(&cm, c.p, c.n - 1), rr2 = ptest_reader(&rm, r.p, r.n);
    CHECK(P2->encoder_open(&cr2, &rr2, err, sizeof err) == NULL);
    free(c.p); free(r.p);
    ps_free_listing(&l1); ps_free_listing(&l2);
    free(a);
    /* another disc's padding (its ID not the header's): kept raw, still bit for bit */
    a = make_padded("GZLE", 1, &n, &raw);
    CHECK(ps_round_trip(P2, "another ID's padding", a, n, &c, &r, 50));
    CHECK(r.n > n / 2);
    free(c.p); free(r.p);
    free(a);
    a = make_padded("GMSE", 1, &n, &raw);
    ps_hostile_container(P2, a, n, 0x3000, 300);
    free(a);
}

int main(int argc, char **argv)
{
    fprintf(stderr, "Nintendo's padding\n");
    case_junk_known();
    fprintf(stderr, "GCM 2: a padded disc\n");
    case_gcm2();
    P = vg_plugin_find("GCM", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    CHECK(P->decode == NULL && P->nsides == 0);
    fprintf(stderr, "a GameCube disc\n");
    case_disc();
    P = vg_plugin_find("WIIPART", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    SHIFT = 2;
    fprintf(stderr, "a Wii partition's decrypted data\n");
    case_disc();
    P = vg_plugin_find("GCM", 1);
    SHIFT = 0;
    for (int i = 1; i < argc; ++i) {
        size_t n = 0;
        unsigned char *a = ptest_slurp(argv[i], &n);
        listing l;
        char err[256] = "";
        CHECK(a && ps_list(P, a, n, &l, err) == VG_OK);
        fprintf(stderr, "  %s: %zu members %s\n", argv[i], l.n, err);
        ps_free_listing(&l);
        free(a);
    }
    return PTEST_DONE();
}
