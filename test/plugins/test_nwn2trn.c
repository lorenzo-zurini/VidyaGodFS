/* test_nwn2trn.c - the NWN2TRN plugin (src/plugins/nwn2trn.c): Neverwinter Nights 2's terrain packet files.
 *
 * A synthetic .trx built here as the game's are ("NWN2" 2.3, the packet table, then TRWH, two WATR and an ASWM whose
 * data is "COMP", its sizes and a zlib stream): every packet a member, the COMP one decoded and made again by the zlib
 * family; a damaged stream kept RAW; refused: a packet that does not repeat its type, a packet past the end, a model
 * file's version (1.12); random damage and damaged records never crash.
 *
 *   vgfs_ptest_nwn2trn                the synthetic tests
 *   vgfs_ptest_nwn2trn FILE…          real files: listed, decoded and made again bit for bit
 */
#include "pconsole.h"

#include <zlib.h>

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }
static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }

/* bad: 1 the second packet's repeated type differs, 2 the last packet's length one past the end, 3 version 1.12 */
static ptest_buf make_trx(const unsigned char *w, size_t wn, const unsigned char *m, size_t mn, int bad)
{
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "NWN2", 4); w16(&b, bad == 3 ? 1 : 2); w16(&b, bad == 3 ? 12 : 3); w32(&b, 4);
    const char *types[4] = { "TRWH", "WATR", "WATR", "ASWM" };
    for (int k = 0; k < 4; ++k) { ptest_buf_write(&b, types[k], 4); w32(&b, 0); }
    uLongf zn = compressBound((uLong)mn);
    unsigned char *z = malloc(zn);
    compress2(z, &zn, m, (uLong)mn, 6);
    for (int k = 0; k < 4; ++k) {
        p32(b.p + 12 + 8 * k + 4, (uint32_t)b.n);
        ptest_buf_write(&b, bad == 1 && k == 1 ? "WATX" : types[k], 4);
        if (k == 0) { w32(&b, 12); w32(&b, 12); w32(&b, 11); w32(&b, 1478); }
        else if (k < 3) { w32(&b, (uint32_t)wn); ptest_buf_write(&b, w, wn); }
        else { w32(&b, 12 + (uint32_t)zn + (bad == 2)); ptest_buf_write(&b, "COMP", 4); w32(&b, (uint32_t)zn); w32(&b, (uint32_t)mn); ptest_buf_write(&b, z, zn); }
    }
    free(z);
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("NWN2TRN", 1);
    PMAGIC = "VGNWN2T1";
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { real_files(argc, argv); return PTEST_DONE(); }
    unsigned char w[600], *m = malloc(40000);
    for (int i = 0; i < 600; ++i) w[i] = (unsigned char)(i * 13);
    for (int i = 0; i < 40000; ++i) m[i] = (unsigned char)("walkmesh triangle vertex junction "[(i * 3 + i / 97) % 34]);
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_buf x = make_trx(w, 600, m, 40000, 0);
        ptest_mem mm;
        vg_reader rr = ptest_reader(&mm, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.n == 4);
        CHECK(round_trip("nwn2trn", x.p, x.n, NULL, &cont, &rec, 100));
        CHECK(member_is(&l, &cont, "001.WATR", w, 600) && member_is(&l, &cont, "002.WATR", w, 600));
        CHECK(member_is(&l, &cont, "003.ASWM", m, 40000));
        const lmember *t = find_member(&l, "000.TRWH");
        CHECK(t && t->size == 12);
        vgs_stats st = rec_stats(&rec);
        CHECK(st.zfamily == 1 && st.stored == 3 && st.raw == 0);
        damaged_records(x.p, x.n, &cont, &rec, NULL);
        fuzz(x.p, x.n, NULL, 120);
        free_listing(&l); free(cont.p); free(rec.p);
        free(x.p);
    }
    for (int bad = 1; bad <= 3; ++bad) {
        static const char *why[4] = { "", "repeat its type", "runs past the end", "2.3" };
        ptest_buf x = make_trx(w, 600, m, 40000, bad);
        ptest_mem mm;
        vg_reader rr = ptest_reader(&mm, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        free_listing(&l); free(x.p);
    }
    free(m);
    return PTEST_DONE();
}
