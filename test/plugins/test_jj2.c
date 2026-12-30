/* test_jj2.c - the JJ2 plugin (src/plugins/jj2.c): Jazz Jackrabbit 2's data files.
 *
 * Synthetic files built here as Jazz Jackrabbit 2's are: a tileset (the copyright text, "TILE", the sizes, 4 zlib
 * streams at levels 1, 6, 9 and an empty one), a music file ("MUSE", one stream) and an animation library ("ALIB", two
 * sets of 4 streams each) and a data file ("PLIB", a zlib file table and two zlib files): every stream a member made again by the zlib family; a damaged stream kept RAW; refused:
 * streams that do not reach the end, a set that is not an ANIM; random damage and damaged records never crash.
 *
 *   vgfs_ptest_jj2                the synthetic tests
 *   vgfs_ptest_jj2 FILE…          real files: listed, decoded and made again bit for bit (JJ2_V2=1: version 2,
 *                                 JJ2_V3=1: version 3)
 *
 * Version 3 (arc-zipmakers2): the known answer of zlib 1.1.4 built with TRUNCATE_BLOCK and the tally as a function (the
 * oracle: blocks truncated every 8192 symbols), made again by the family's engine 5 and round-tripped with a record that
 * keeps nothing; version 2's exact cases run again under version 3; version 2 refusing the engine 5 stream; records of
 * each version refused by the other.
 */
#include "pconsole.h"

#include "zold.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

static ptest_buf zs(const unsigned char *d, size_t n, int level)
{
    ptest_buf b = { 0 };
    if (!n) return b;
    uLongf zn = compressBound((uLong)n);
    b.p = malloc(zn);
    compress2(b.p, &zn, d, (uLong)n, level);
    b.n = b.cap = zn;
    return b;
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)("jazz spaz lori carrotus diamondus medivo "[(i * 3 + (size_t)seed + i / 71) % 40]);
    return d;
}

/* bad: 1 the last stream's stored length one more */
static ptest_buf make_j2t(unsigned char *const *d, const size_t *n, int bad)
{
    ptest_buf b = { 0 }, z[4];
    static const int lv[4] = { 1, 6, 9, 6 };
    for (int k = 0; k < 4; ++k) z[k] = zs(d[k], n[k], lv[k]);
    for (int i = 0; i < 180; ++i) w8(&b, i < 20 ? ' ' : (unsigned)"Jazz Jackrabbit 2 Data File\r\n\r\n"[i % 31]);
    ptest_buf_write(&b, "TILE", 4); w32(&b, 0xAFBEADDE);
    for (int i = 0; i < 32; ++i) w8(&b, i < 5 ? (unsigned)"Beach"[i] : 0);
    w16(&b, 0x200); w32(&b, 0); w32(&b, 0x12345678);
    for (int k = 0; k < 4; ++k) { w32(&b, (uint32_t)z[k].n + (bad && k == 3)); w32(&b, (uint32_t)n[k]); }
    for (int k = 0; k < 4; ++k) { ptest_buf_write(&b, z[k].p, z[k].n); free(z[k].p); }
    p32(b.p + 222, (uint32_t)b.n);
    return b;
}


/* ---- version 2 (arc-smallclosed2) ---- */

/* zlib 1.1.4 (built from its release, the oracle) at level 9, memLevel 8, given 16384 bytes with Z_SYNC_FLUSH then the
 * rest with Z_FINISH, of ka_input's 16900 bytes: its 206 bytes (today's zlib makes 205: it inserts the two strings the
 * first call left at its input's end, and matches the run of z across the flush at distance 1) */
static const char KA114[] =
    "78daecd24b0ec2201405d0adb035621dd05831c576c0ea8d039346fba11347674aee250fdee96398f2b58618ba14f2984a7e"
    "a4e730c47a29f7aedec66e9acb9863e897b99f8396e2ea4d47c5cd11f68abbb36f150f1fbd566cfaadef62f3372f73a7f6f3"
    "c99d5eec3bd71341041144104104114410410411441041041144104104114410410411441041041144104104114410410411"
    "4410410411441041041144104104114410410411441041041144104104114410f17711b5be000000ffffab220a8ca688e19c"
    "2200e4fdb329";

static void ka_input(unsigned char *d, size_t n)
{
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)("jazz spaz lori carrotus diamondus medivo "[(i * 7 + i / 53) % 40]);
    memset(d + 16382, 'z', 40);
}

/* a stream no zlib setting makes: one fixed Huffman block of literals only (every byte below 144) */
static ptest_buf literal_stream(const unsigned char *d, size_t n)
{
    ptest_buf b = { 0 };
    w8(&b, 0x78); w8(&b, 0x01);
    uint32_t acc = 0; int nb = 0;
#define PUTB(v, k) do { acc |= (uint32_t)(v) << nb; nb += (k); while (nb >= 8) { w8(&b, acc & 255); acc >>= 8; nb -= 8; } } while (0)
    PUTB(1, 1); PUTB(1, 2);
    for (size_t i = 0; i < n; ++i) {
        unsigned c = 0x30 + d[i], r = 0;
        for (int k = 0; k < 8; ++k) r |= ((c >> k) & 1) << (7 - k);
        PUTB(r, 8);
    }
    PUTB(0, 7);
    if (nb) w8(&b, acc & 255);
#undef PUTB
    uLong ad = adler32(0, d, (uInt)n);
    w8(&b, ad >> 24); w8(&b, (ad >> 16) & 255); w8(&b, (ad >> 8) & 255); w8(&b, ad & 255);
    return b;
}

static ptest_buf muse(const ptest_buf *z, size_t dn)
{
    ptest_buf x = { 0 };
    ptest_buf_write(&x, "MUSE", 4); w32(&x, 0xAFBEADDE); w32(&x, 24 + (uint32_t)z->n); w32(&x, 0x55AA55AA);
    w32(&x, (uint32_t)z->n); w32(&x, (uint32_t)dn);
    ptest_buf_write(&x, z->p, z->n);
    return x;
}

static uint64_t kept_of(const vg_plugin *Q, const ptest_buf *r)
{
    ptest_mem m;
    vg_reader rr = ptest_reader(&m, r->p, r->n);
    return Q->record_kept(&rr);
}

/* version 2's cases, run on version 2 (and by version 3 on itself, its inherited exact paths: version2_as) */
static void version2_as(unsigned char *const *d, const size_t *n, const vg_plugin *P2, const char *magic)
{
    const vg_plugin *P1 = P;
    CHECK(P2 != NULL);
    if (!P2) return;
    P = P2; PMAGIC = magic;
    ptest_buf cont, rec;
    char err[256];
    /* the known answer: zlib 1.1's stream, made again by the family's engine 4 with a record that keeps nothing */
    {
        unsigned char *in = malloc(16900);
        ka_input(in, 16900);
        ptest_buf z = { 0 };
        for (size_t i = 0; i + 1 < sizeof KA114; i += 2) { unsigned v; sscanf(KA114 + i, "%2x", &v); w8(&z, v); }
        CHECK(z.n == 206);
        ptest_buf x = muse(&z, 16900);
        CHECK(round_trip("version 2: zlib 1.1's stream", x.p, x.n, NULL, &cont, &rec, 40));
        CHECK(cont.n == 16900 && memcmp(cont.p, in, 16900) == 0 && kept_of(P2, &rec) == 0);
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 1);
        free(cont.p); free(rec.p);
        /* version 1 has no zlib 1.1 engine: it keeps the stream's tokens */
        P = P1;
        CHECK(do_decode(x.p, x.n, NULL, &cont, &rec, err) == VG_OK && kept_of(P1, &rec) > 0);
        P = P2;
        free(cont.p); free(rec.p); free(x.p); free(z.p); free(in);
    }
    /* version 1's exact cases carried: today's zlib's streams (levels 1, 6, 9) through version 2, records keep nothing */
    {
        ptest_buf x = make_j2t(d, n, 0);
        CHECK(round_trip("version 2: j2t", x.p, x.n, NULL, &cont, &rec, 60));
        CHECK(rec_stats(&rec).zfamily == 3 && kept_of(P2, &rec) == 0);
        /* version 1's record is refused by version 2, and the other way round */
        ptest_buf c1, r1;
        P = P1;
        CHECK(do_decode(x.p, x.n, NULL, &c1, &r1, err) == VG_OK);
        P = P2;
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, cont.p, cont.n), rr1 = ptest_reader(&rm, r1.p, r1.n);
        CHECK(P2->encoded_size(&cr, &rr1, err, sizeof err) == UINT64_MAX);
        vg_reader rr2 = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P1->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX);
        free(c1.p); free(r1.p); free(cont.p); free(rec.p); free(x.p);
    }
    /* today's zlib's RLE strategy (no zlib 1.0 or 1.1 engine has it): made by the inherited system-zlib engine */
    {
        z_stream zz; memset(&zz, 0, sizeof zz);
        CHECK(deflateInit2(&zz, 6, Z_DEFLATED, 15, 8, Z_RLE) == Z_OK);
        const size_t rn = 30000;
        unsigned char *rd = malloc(rn);   /* runs between repeated phrases: RLE matches only the runs */
        for (size_t i = 0; i < rn; ++i) rd[i] = (i / 50) % 2 ? (unsigned char)('a' + (i / 100) % 7) : (unsigned char)"hello world, jazz "[i % 18];
        ptest_buf z = { 0 };
        z.p = malloc(compressBound((uLong)rn)); z.cap = compressBound((uLong)rn);
        zz.next_in = rd; zz.avail_in = (uInt)rn; zz.next_out = z.p; zz.avail_out = (uInt)z.cap;
        CHECK(deflate(&zz, Z_FINISH) == Z_STREAM_END);
        z.n = zz.total_out; deflateEnd(&zz);
        ptest_buf x = muse(&z, rn);
        free(rd);
        CHECK(round_trip("version 2: today's zlib's RLE", x.p, x.n, NULL, &cont, &rec, 30));
        CHECK(rec_stats(&rec).zfamily == 1 && kept_of(P2, &rec) == 0);
        free(cont.p); free(rec.p); free(x.p); free(z.p);
    }
    /* another encoder's stream (literals only, in a fixed block): REFUSED, where version 1 keeps its tokens */
    {
        ptest_buf z = literal_stream(d[0], 2000), x = muse(&z, 2000);
        CHECK(do_decode(x.p, x.n, NULL, &cont, &rec, err) == VG_ERR);
        free(cont.p); free(rec.p);
        P = P1;
        CHECK(do_decode(x.p, x.n, NULL, &cont, &rec, err) == VG_OK && kept_of(P1, &rec) > 0);
        P = P2;
        free(cont.p); free(rec.p); free(x.p); free(z.p);
    }
    P = P1; PMAGIC = "VGJJ2V1";
}

static void version2(unsigned char *const *d, const size_t *n) { version2_as(d, n, vg_plugin_find("JJ2", 2), "VGJJ2V2"); }

/* ---- version 3 (arc-zipmakers2) ---- */

/* The input of the engine 5 known answer: 3 random bytes, then a copy of 12 to 41 bytes from up to 20000 back, again and
 * again (fewer matches than half the symbols, and well under half the size: zlib's truncation test passes at 8192). */
static void ka8k_input(unsigned char *d, size_t n)
{
    uint32_t x = 12345;
    size_t i = 0;
    while (i < n) {
        for (int k = 0; k < 3 && i < n; k++) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; d[i++] = (unsigned char)(x >> 24); }
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        size_t len = 12 + (x >> 8) % 30, dist = 1 + (x >> 16) % (i < 20000 ? i : 20000);
        if (dist > i) continue;
        for (size_t k = 0; k < len && i < n; k++, i++) d[i] = d[i - dist];
    }
}
/* zlib 1.1.4 (its release, built with -DTRUNCATE_BLOCK and deflate.h's inline tally turned off), level 9, memLevel 8,
 * windowBits 15, one deflate() with Z_FINISH, of ka8k_input's 120000 bytes: its raw deflate (between the zlib header and
 * the Adler-32) is 23858 bytes with this CRC-32, in two blocks of 8192 and 8053 symbols. zlib 1.1.4 as it ships makes
 * 23818 bytes (CRC-32 623bb8af, one block), zlib 1.0.4 23940 (6719946d, blocks of 4096). */
#define KA8K_N 120000u
#define KA8K_RAW 23858u
#define KA8K_CRC 0xf48ed503u

static ptest_buf engine5_stream(const unsigned char *in, size_t n, int trunc8k)
{
    ptest_buf z = { 0 };
    vgzold *h = vgzold_new_ex3(9, 15, 8, 0, 1, 0, 0, 1, trunc8k);
    if (!h) return z;
    z.cap = n + n / 2 + 1024;
    z.p = malloc(z.cap);
    z.p[0] = 0x78; z.p[1] = 0xDA;
    const unsigned char *ip = in;
    unsigned in_n = (unsigned)n, out_n = (unsigned)(z.cap - 6);
    unsigned char *op = z.p + 2;
    vgzold_deflate(h, &ip, &in_n, &op, &out_n, Z_FINISH);
    z.n = (size_t)(op - z.p);
    vgzold_free(h);
    uLong ad = adler32(0, in, (uInt)n);
    w8(&z, ad >> 24); w8(&z, (ad >> 16) & 255); w8(&z, (ad >> 8) & 255); w8(&z, ad & 255);
    return z;
}

static void version3(unsigned char *const *d, const size_t *n)
{
    const vg_plugin *P1 = P, *P2 = vg_plugin_find("JJ2", 2), *P3 = vg_plugin_find("JJ2", 3);
    CHECK(P2 != NULL && P3 != NULL);
    if (!P2 || !P3) return;
    ptest_buf cont, rec;
    char err[256];
    unsigned char *in = malloc(KA8K_N);
    ka8k_input(in, KA8K_N);
    /* the oracle's known answer, made by engine 5 (and not without its truncation every 8192) */
    ptest_buf z = engine5_stream(in, KA8K_N, 1);
    CHECK(z.n == KA8K_RAW + 6 && (uint32_t)crc32(0, z.p + 2, KA8K_RAW) == KA8K_CRC);
    {
        ptest_buf z4 = engine5_stream(in, KA8K_N, 0);
        CHECK(z4.n != z.n || memcmp(z4.p, z.p, z.n) != 0);
        free(z4.p);
    }
    ptest_buf x = muse(&z, KA8K_N);
    P = P3; PMAGIC = "VGJJ2V3";
    CHECK(round_trip("version 3: zlib 1.1 with TRUNCATE_BLOCK", x.p, x.n, NULL, &cont, &rec, 40));
    CHECK(cont.n == KA8K_N && memcmp(cont.p, in, KA8K_N) == 0 && kept_of(P3, &rec) == 0);
    CHECK(rec_stats(&rec).zfamily == 1 && rec.n < 400);
    {   /* the record names engine 5: version 2 does not close it */
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, cont.p, cont.n), rr = ptest_reader(&rm, rec.p, rec.n);
        CHECK(P2->encoded_size(&cr, &rr, err, sizeof err) == UINT64_MAX);
    }
    free(cont.p); free(rec.p);
    /* version 2 has no engine 5: refused */
    P = P2; PMAGIC = "VGJJ2V2";
    CHECK(do_decode(x.p, x.n, NULL, &cont, &rec, err) == VG_ERR);
    free(cont.p); free(rec.p); free(x.p); free(z.p); free(in);
    /* version 2's exact cases (and its refusals) under version 3: version2() run with version 3 in version 2's place */
    P = P1; PMAGIC = "VGJJ2V1";
    version2_as(d, n, P3, "VGJJ2V3");
    {   /* a version 2 record is not closed by version 3, nor a version 3 record by version 2 */
        ptest_buf x2 = make_j2t(d, n, 0), c2, r2, c3, r3;
        P = P2; PMAGIC = "VGJJ2V2";
        CHECK(do_decode(x2.p, x2.n, NULL, &c2, &r2, err) == VG_OK);
        P = P3; PMAGIC = "VGJJ2V3";
        CHECK(do_decode(x2.p, x2.n, NULL, &c3, &r3, err) == VG_OK);
        ptest_mem cm, rm;
        vg_reader cr = ptest_reader(&cm, c3.p, c3.n), rr2 = ptest_reader(&rm, r2.p, r2.n);
        CHECK(P3->encoded_size(&cr, &rr2, err, sizeof err) == UINT64_MAX);
        vg_reader rr3 = ptest_reader(&rm, r3.p, r3.n);
        CHECK(P2->encoded_size(&cr, &rr3, err, sizeof err) == UINT64_MAX);
        free(c2.p); free(r2.p); free(c3.p); free(r3.p); free(x2.p);
    }
    P = P1; PMAGIC = "VGJJ2V1";
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("JJ2", 1);
    PMAGIC = "VGJJ2V1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') {
        if (getenv("JJ2_V2")) { P = vg_plugin_find("JJ2", 2); PMAGIC = "VGJJ2V2"; }
        if (getenv("JJ2_V3")) { P = vg_plugin_find("JJ2", 3); PMAGIC = "VGJJ2V3"; }
        real_files(argc, argv);
        return PTEST_DONE();
    }
    size_t n[4] = { 3000, 60000, 9000, 0 };
    unsigned char *d[4];
    for (int k = 0; k < 4; ++k) d[k] = sample(n[k], k);
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_j2t(d, n, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.n == 4);
        CHECK(round_trip("j2t", x.p, x.n, NULL, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "stream1", d[0], 3000));
        CHECK(member_is(&l, &cont, "stream2", d[1], 60000));
        CHECK(member_is(&l, &cont, "stream3", d[2], 9000));
        CHECK(member_is(&l, &cont, "stream4", d[3], 0));
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 3 && st.raw == 0);
        CHECK(rec.n < 600);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(cont.p); free(rec.p);
        x.p[262 + 2] = 0x07;   /* (the first stream's first deflate block of the reserved type) */
        CHECK(round_trip("j2t-damaged", x.p, x.n, NULL, &cont, &rec, 30));
        CHECK(rec_stats(&rec).raw == 1);
        free(cont.p); free(rec.p); free(x.p);
        x = make_j2t(d, n, 1);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "end exactly"));
        free_listing(&l); free(x.p);
    }
    {   /* MUSE */
        ptest_buf z = zs(d[1], 60000, 9), x = { 0 };
        ptest_buf_write(&x, "MUSE", 4); w32(&x, 0xAFBEADDE); w32(&x, 24 + (uint32_t)z.n); w32(&x, 0x55AA55AA);
        w32(&x, (uint32_t)z.n); w32(&x, 60000);
        ptest_buf_write(&x, z.p, z.n);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.n == 1);
        CHECK(round_trip("j2b", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l, &cont, "module", d[1], 60000));
        free_listing(&l); free(cont.p); free(rec.p);
        x.n -= 1;
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR);
        free_listing(&l); free(x.p); free(z.p);
    }
    {   /* ALIB, two sets */
        ptest_buf x = { 0 };
        ptest_buf_write(&x, "ALIB", 4); w32(&x, 0x00BEBA00); w32(&x, 36); w16(&x, 0x200); w16(&x, 0x1808); w32(&x, 0); w32(&x, 0);
        w32(&x, 2); w32(&x, 0); w32(&x, 0);
        for (int s = 0; s < 2; ++s) {
            p32(x.p + 28 + 4 * s, (uint32_t)x.n);
            ptest_buf z[4];
            for (int k = 0; k < 4; ++k) z[k] = zs(d[k], n[k], 9);
            ptest_buf_write(&x, "ANIM", 4); w8(&x, 3); w8(&x, 0); w16(&x, 20); w32(&x, 0);
            for (int k = 0; k < 4; ++k) { w32(&x, (uint32_t)z[k].n); w32(&x, (uint32_t)n[k]); }
            for (int k = 0; k < 4; ++k) { ptest_buf_write(&x, z[k].p, z[k].n); free(z[k].p); }
        }
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("j2a", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l, &cont, "set001/stream2", d[1], 60000));
        CHECK(member_is(&l, &cont, "set000/stream3", d[2], 9000));
        free_listing(&l); free(cont.p); free(rec.p);
        memcpy(x.p + 36, "ANIX", 4);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "not an ANIM"));
        free_listing(&l); free(x.p);
    }
    {   /* PLIB: a zlib file table of 52-byte entries, then two zlib files */
        ptest_buf z0 = zs(d[0], n[0], 9), z1 = zs(d[1], n[1], 6), t = { 0 }, x = { 0 };
        const char *names[2] = { "Menu.Palette", "Picture.Title" };
        const ptest_buf *zz[2] = { &z0, &z1 };
        uint32_t off = 0;
        for (int k = 0; k < 2; ++k) {
            for (int i = 0; i < 32; ++i) w8(&t, i < (int)strlen(names[k]) ? (unsigned)names[k][i] : (i == (int)strlen(names[k]) ? 0 : 0xFF));
            w32(&t, 0); w32(&t, off); w32(&t, 0x1234); w32(&t, (uint32_t)zz[k]->n); w32(&t, (uint32_t)n[k]);
            off += (uint32_t)zz[k]->n;
        }
        ptest_buf zt = zs(t.p, t.n, 9);
        ptest_buf_write(&x, "PLIB", 4); w32(&x, 0xBEBAADDE); w32(&x, 0x100); w32(&x, 0); w32(&x, 0); w32(&x, (uint32_t)zt.n); w32(&x, (uint32_t)t.n);
        ptest_buf_write(&x, zt.p, zt.n); ptest_buf_write(&x, z0.p, z0.n); ptest_buf_write(&x, z1.p, z1.n);
        p32(x.p + 12, (uint32_t)x.n);
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        CHECK(round_trip("j2d", x.p, x.n, NULL, &cont, &rec, 50));
        CHECK(member_is(&l, &cont, "files/Menu.Palette", d[0], n[0]) && member_is(&l, &cont, "files/Picture.Title", d[1], n[1]));
        CHECK(member_is(&l, &cont, "table", t.p, t.n));
        free_listing(&l); free(cont.p); free(rec.p);
        p32(x.p + 12, (uint32_t)x.n + 1);   /* (the stated length one more) */
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, "PLIB header"));
        free_listing(&l);
        free(x.p); free(t.p); free(zt.p); free(z0.p); free(z1.p);
    }
    version2(d, n);
    version3(d, n);
    for (int k = 0; k < 4; ++k) free(d[k]);
    return PTEST_DONE();
}
