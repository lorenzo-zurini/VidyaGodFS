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

int main(int argc, char **argv)
{
    P = vg_plugin_find("JJ2", 1);
    PMAGIC = "VGJJ2V1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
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
    for (int k = 0; k < 4; ++k) free(d[k]);
    return PTEST_DONE();
}
