/* test_wolf.c - the WOLFVGA, WOLFVSWAP and WOLFAUD plugins (src/plugins/wolf.c): Wolfenstein 3D's data files.
 *
 * WOLFVGA: a VGAGRAPH built here as id's tools lay it out, with a Huffman tree made from the data's own byte counts
 * (VGADICT: 255 nodes, the root 254) and a VGAHEAD of 3-byte offsets: chunks with their size before their codes, the
 * tile chunk without one, chunks with bytes left after their codes, a chunk the build left out (0xFFFFFF): every chunk a
 * member, decoded, made again bit for bit; a tree in which one byte has two leaves (a chunk coded with the second one
 * is kept RAW, its decoded bytes still the member's); refused: a dictionary that is not a tree, offsets out of order.
 * WOLFVSWAP: a page file with walls, sprites (one left out) and sounds; refused: pages that overlap or run past the
 * end, a header with no walls (a small file of zeros); WOLFAUD: chunks by AUDIOHED's offsets; refused: offsets past the end. Random damage never crashes any of them.
 *
 *   vgfs_ptest_wolf                                   the synthetic tests
 *   vgfs_ptest_wolf NAME FILE[=SIDE1,SIDE2]…          real files through plugin NAME (WOLFVGA, WOLFVSWAP, WOLFAUD)
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w16(ptest_buf *b, unsigned v) { w8(b, v & 255); w8(b, (v >> 8) & 255); }
static void w24(ptest_buf *b, uint32_t v) { w8(b, v & 255); w8(b, (v >> 8) & 255); w8(b, (v >> 16) & 255); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

/* ---- a Huffman tree as id's tools make one ------------------------------------------------------------------------ */

static uint16_t node[255][2];
static unsigned char clen[256], cbits[256][64];   /* code bits as 0/1, in order */

static void codes(unsigned n, unsigned char *path, unsigned d)
{
    for (unsigned b = 0; b < 2; ++b) {
        path[d] = (unsigned char)b;
        unsigned v = node[n][b];
        if (v < 256) { if (!clen[v]) { clen[v] = (unsigned char)(d + 1); memcpy(cbits[v], path, d + 1); } }
        else codes(v - 256, path, d + 1);
    }
}

/* byte counts -> nodes 0..254 by merging the two least, root 254 */
static void make_tree(const unsigned long *freq)
{
    unsigned long w[511];
    unsigned id[511], live[511], nl = 0;
    for (unsigned i = 0; i < 256; ++i) { w[nl] = freq[i] + 1; id[nl] = i; live[nl] = 1; ++nl; }
    for (unsigned k = 0; k < 255; ++k) {
        int a = -1, b = -1;
        for (unsigned i = 0; i < nl; ++i) if (live[i] && (a < 0 || w[i] < w[a])) a = (int)i;
        live[a] = 0;
        for (unsigned i = 0; i < nl; ++i) if (live[i] && (b < 0 || w[i] < w[b])) b = (int)i;
        live[b] = 0;
        node[k][0] = (uint16_t)id[a];
        node[k][1] = (uint16_t)id[b];
        w[nl] = w[a] + w[b]; id[nl] = 256 + k; live[nl] = 1; ++nl;
    }
    memset(clen, 0, sizeof clen);
    unsigned char path[64];
    codes(254, path, 0);
}

static ptest_buf dict_bytes(void)
{
    ptest_buf b = { 0 };
    for (int i = 0; i < 255; ++i) { w16(&b, node[i][0]); w16(&b, node[i][1]); }
    w32(&b, 0);   /* (id's VGADICT files are 1024 bytes: the last 4 unused) */
    return b;
}

/* a chunk: its size (when hdr), the codes of d[0, n), then `extra` more bytes */
static void put_chunk(ptest_buf *b, const unsigned char *d, size_t n, int hdr, int extra)
{
    if (hdr) w32(b, (uint32_t)n);
    unsigned acc = 0, k = 0;
    for (size_t i = 0; i < n; ++i)
        for (unsigned j = 0; j < clen[d[i]]; ++j) {
            acc |= (unsigned)cbits[d[i]][j] << k;
            if (++k == 8) { w8(b, acc); acc = 0; k = 0; }
        }
    if (k) w8(b, acc);
    for (int i = 0; i < extra; ++i) w8(b, 0x5A + (unsigned)i);
}

static unsigned char *sample(size_t n, int seed)
{
    unsigned char *d = malloc(n ? n : 1);
    static const char words[] = "\x00\x00\x00\x0f\x0f\x1f wolf\x00\x00 bj blazkowicz hans grosse\x00\x00\x00 mecha hitler ";
    for (size_t i = 0; i < n; ++i) d[i] = (unsigned char)words[(i * 5 + (size_t)seed + i / 37) % (sizeof words - 1)];
    return d;
}

static int run_real(int argc, char **argv)
{
    P = vg_plugin_find(argv[1], 1);
    XMAGIC = "VGWOLFV1";
    CHECK(P != NULL);
    if (P) xreal_files(argc - 1, argv + 1);
    return PTEST_DONE();
}

int main(int argc, char **argv)
{
    if (argc > 2 && argv[1][0] != '-') return run_real(argc, argv);

    /* ---- WOLFVGA ---- */
    P = vg_plugin_find("WOLFVGA", 1);
    XMAGIC = "VGWOLFV1";
    CHECK(P != NULL && P->nsides == 2);
    if (!P) return PTEST_DONE();
    unsigned char *c0 = sample(4000, 1), *c1 = sample(2240, 2), *c2 = sample(12345, 3), *c3 = sample(77, 4);
    unsigned long freq[256] = { 0 };
    for (size_t i = 0; i < 4000; ++i) freq[c0[i]] += 3;
    for (size_t i = 0; i < 12345; ++i) freq[c2[i]]++;
    make_tree(freq);
    ptest_buf dict = dict_bytes();
    ptest_buf g = { 0 }, head = { 0 };
    w24(&head, (uint32_t)g.n); put_chunk(&g, c0, 4000, 1, 0);       /* 0000 */
    w24(&head, 0xFFFFFF);                                              /* 0001: left out */
    w24(&head, (uint32_t)g.n); put_chunk(&g, c1, 2240, 0, 0);       /* 0002: the tiles, no size */
    w24(&head, (uint32_t)g.n); put_chunk(&g, c2, 12345, 1, 4);      /* 0003: 4 bytes after its codes */
    w24(&head, (uint32_t)g.n); put_chunk(&g, c3, 77, 1, 1);         /* 0004 */
    w24(&head, (uint32_t)g.n);
    ptest_mem hm, dm;
    vg_reader sides[2] = { ptest_reader(&hm, head.p, head.n), ptest_reader(&dm, dict.p, dict.n) };
    ptest_buf cont, rec;
    listing l;
    char err[256];
    {
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, g.p, g.n);
        CHECK(!P->recognise(&rr));   /* (never by its bytes alone) */
        CHECK(do_list(g.p, g.n, sides, &l, err) == VG_OK && l.order_ok && l.parents_ok && l.n == 4);
        CHECK(round_trip("wolfvga", g.p, g.n, sides, &cont, &rec, 200));
        CHECK(member_is(&l, &cont, "0000", c0, 4000));
        CHECK(member_is(&l, &cont, "0002", c1, 2240));
        CHECK(member_is(&l, &cont, "0003", c2, 12345));
        CHECK(member_is(&l, &cont, "0004", c3, 77));
        CHECK(find_member(&l, "0001") == NULL);
        xs_stats st = xrec_stats(&rec);
        CHECK(st.coded == 4 && st.raw == 0);
        CHECK(rec.n < 120);
        xdamaged_records(g.p, g.n, &cont, &rec, sides);
        fuzz(g.p, g.n, sides, 120);
        free_listing(&l); free(cont.p); free(rec.p);
    }
    /* a byte with two leaves: node 0's first child becomes a second leaf of the byte at node 0's second child; a chunk
     * coded with the second leaf's code is RAW (the tree's first code for it differs), its decoded bytes kept */
    {
        uint16_t keep = node[0][0];
        const unsigned twin = node[0][1];
        unsigned char twin_bits[64], twin_len = 0;
        memcpy(twin_bits, cbits[twin], 64);
        twin_len = clen[twin];
        node[0][0] = (uint16_t)twin;
        memset(clen, 0, sizeof clen);
        unsigned char path[64];
        codes(254, path, 0);                 /* the twin's first code: node 0's first child (its bit 0) */
        ptest_buf d2 = dict_bytes(), g2 = { 0 }, h2 = { 0 };
        unsigned char x[300];
        for (int i = 0; i < 300; ++i) x[i] = (unsigned char)twin;
        clen[twin] = twin_len;
        memcpy(cbits[twin], twin_bits, 64);   /* code them with the second leaf */
        w24(&h2, 0); put_chunk(&g2, x, 300, 1, 0); w24(&h2, (uint32_t)g2.n);
        ptest_mem a1, a2;
        vg_reader s2[2] = { ptest_reader(&a1, h2.p, h2.n), ptest_reader(&a2, d2.p, d2.n) };
        CHECK(round_trip("wolfvga-twin", g2.p, g2.n, s2, &cont, &rec, 20));
        xs_stats st = xrec_stats(&rec);
        CHECK(st.raw == 1 && st.raw_decoded == 1);
        CHECK(cont.n == 300 && memcmp(cont.p, x, 300) == 0);
        free(cont.p); free(rec.p); free(d2.p); free(g2.p); free(h2.p);
        node[0][0] = keep;
        make_tree(freq);
    }
    /* refused: a dictionary with a loop, offsets out of order, a VGAHEAD not of 3-byte entries */
    {
        ptest_buf d3 = dict_bytes();
        d3.p[4 * 254] = 0xFE; d3.p[4 * 254 + 1] = 0x01;   /* the root's first child: the root itself (256 + 254) */
        ptest_mem a1, a2;
        vg_reader s3[2] = { ptest_reader(&a1, head.p, head.n), ptest_reader(&a2, d3.p, d3.n) };
        CHECK(do_list(g.p, g.n, s3, &l, err) == VG_ERR && strstr(err, "not a tree"));
        free_listing(&l);
        ptest_buf h3 = { 0 };
        w24(&h3, 100); w24(&h3, 50); w24(&h3, (uint32_t)g.n);
        s3[0] = ptest_reader(&a1, h3.p, h3.n);
        s3[1] = ptest_reader(&a2, dict.p, dict.n);
        CHECK(do_list(g.p, g.n, s3, &l, err) == VG_ERR && strstr(err, "not in order"));
        free_listing(&l);
        s3[0] = ptest_reader(&a1, h3.p, h3.n - 1);
        CHECK(do_list(g.p, g.n, s3, &l, err) == VG_ERR && strstr(err, "3 a chunk"));
        free_listing(&l);
        free(d3.p); free(h3.p);
    }
    free(g.p); free(head.p); free(dict.p);

    /* ---- WOLFVSWAP ---- */
    P = vg_plugin_find("WOLFVSWAP", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    {
        /* 2 walls, 2 sprites (the second left out), 2 sounds */
        const unsigned n = 6, len[6] = { 4096, 4096, 1200, 0, 3000, 18 };
        ptest_buf v = { 0 };
        w16(&v, n); w16(&v, 2); w16(&v, 4);
        uint32_t at = 6 + 6 * n + 10;   /* (10 bytes of padding before the pages) */
        for (unsigned i = 0; i < n; ++i) { w32(&v, len[i] ? at : 0); at += len[i]; }
        for (unsigned i = 0; i < n; ++i) w16(&v, len[i]);
        for (int i = 0; i < 10; ++i) w8(&v, 0);
        unsigned char *pages = sample(4096 * 2 + 1200 + 3000 + 18, 7);
        ptest_buf_write(&v, pages, 4096 * 2 + 1200 + 3000 + 18);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, v.p, v.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(v.p, v.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        const lmember *w1 = find_member(&l, "walls/0001"), *s0 = find_member(&l, "sprites/0000"), *s1 = find_member(&l, "sprites/0001"),
                      *d1 = find_member(&l, "sounds/0001");
        CHECK(w1 && w1->size == 4096 && w1->where == VG_IN_CONTAINER && memcmp(v.p + w1->at, pages + 4096, 4096) == 0);
        CHECK(s0 && s0->size == 1200 && memcmp(v.p + s0->at, pages + 8192, 1200) == 0);
        CHECK(s1 && s1->size == 0);
        CHECK(d1 && d1->size == 18 && memcmp(v.p + d1->at, pages + 8192 + 1200 + 3000, 18) == 0);
        free_listing(&l);
        xfuzz(v.p, v.n, NULL, 200);
        /* overlapping pages, a page past the end, parts out of order */
        v.p[6 + 4 * 1] -= 1;   /* (wall 1 starts a byte inside wall 0) */
        CHECK(!P->recognise(&rr));
        CHECK(do_list(v.p, v.n, NULL, &l, err) == VG_ERR && strstr(err, "overlaps"));
        free_listing(&l);
        v.p[6 + 4 * 1] += 1;
        rr.size = v.n - 1;
        CHECK(!P->recognise(&rr));
        rr.size = v.n;
        v.p[2] = 5;   /* (the first sprite after the first sound) */
        CHECK(!P->recognise(&rr));
        v.p[2] = 2;
        CHECK(P->recognise(&rr));
        {   /* a byte past the last page; no walls; the sounds' list not last */
            ptest_buf w = { 0 };
            ptest_buf_write(&w, v.p, v.n); w8(&w, 0);
            ptest_mem wm;
            vg_reader wr = ptest_reader(&wm, w.p, w.n);
            CHECK(!P->recognise(&wr));
            CHECK(do_list(w.p, w.n, NULL, &l, err) == VG_ERR && strstr(err, "end at the file's end"));
            free_listing(&l);
            v.p[2] = 0;
            CHECK(!P->recognise(&rr));
            v.p[2] = 2; v.p[4] = 6;
            CHECK(!P->recognise(&rr));
            v.p[4] = 4;
            CHECK(P->recognise(&rr));
            free(w.p);
        }
        /* a small file of a count of 1 and zeros (Sonic CD's StageConfig.bin) is not a page file */
        static const unsigned char cfg[24] = { 1, 0 };
        ptest_mem cm;
        vg_reader cr = ptest_reader(&cm, cfg, sizeof cfg);
        CHECK(!P->recognise(&cr));
        free(v.p); free(pages);
    }

    /* ---- WOLFAUD ---- */
    P = vg_plugin_find("WOLFAUD", 1);
    CHECK(P != NULL && P->nsides == 1);
    if (!P) return PTEST_DONE();
    {
        unsigned char *a = sample(5000, 9);
        ptest_buf hed = { 0 };
        const uint32_t off[5] = { 0, 1000, 1000, 4000, 5000 };
        for (int i = 0; i < 5; ++i) w32(&hed, off[i]);
        ptest_mem hm2;
        vg_reader s1[1] = { ptest_reader(&hm2, hed.p, hed.n) };
        CHECK(do_list(a, 5000, s1, &l, err) == VG_OK && l.n == 3);
        const lmember *m3 = find_member(&l, "0002");
        CHECK(m3 && m3->size == 3000 && m3->at == 1000 && find_member(&l, "0001") == NULL);
        free_listing(&l);
        CHECK(do_list(a, 4999, s1, &l, err) == VG_ERR && strstr(err, "inside AUDIOT"));
        free_listing(&l);
        xfuzz(a, 5000, s1, 100);
        free(a); free(hed.p);
    }
    free(c0); free(c1); free(c2); free(c3);
    return PTEST_DONE();
}
