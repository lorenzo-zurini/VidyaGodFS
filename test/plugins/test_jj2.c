/* test_jj2.c - the JJ2 plugin (src/plugins/jj2.c): Jazz Jackrabbit 2's data files.
 *
 * Synthetic files built here as Jazz Jackrabbit 2's are: a tileset (the copyright text, "TILE", the sizes, 4 zlib
 * streams at levels 1, 6, 9 and an empty one), a music file ("MUSE", one stream) and an animation library ("ALIB", two
 * sets of 4 streams each) and a data file ("PLIB", a zlib file table and two zlib files): every stream a member made again by the zlib family; a damaged stream kept RAW; refused:
 * streams that do not reach the end, a set that is not an ANIM; random damage and damaged records never crash.
 *
 *   vgfs_ptest_jj2                the synthetic tests
 *   vgfs_ptest_jj2 FILE…          real files: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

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

static void version2(unsigned char *const *d, const size_t *n)
{
    const vg_plugin *P1 = P, *P2 = vg_plugin_find("JJ2", 2);
    CHECK(P2 != NULL);
    if (!P2) return;
    P = P2; PMAGIC = "VGJJ2V2";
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

int main(int argc, char **argv)
{
    P = vg_plugin_find("JJ2", 1);
    PMAGIC = "VGJJ2V1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') {
        if (getenv("JJ2_V2")) { P = vg_plugin_find("JJ2", 2); PMAGIC = "VGJJ2V2"; }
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
    for (int k = 0; k < 4; ++k) free(d[k]);
    return PTEST_DONE();
}
