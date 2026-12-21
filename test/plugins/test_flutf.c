/* test_flutf.c - the FLUTF plugin (src/plugins/flutf.c): Freelancer's UTF files.
 *
 * A synthetic UTF built here as Freelancer's are (the 56-byte header, the node tree, the names, the data): data nodes
 * under nested folders listed as ranges ("Texture library/hud.tga/MIP0"), an empty folder, a name with a '/', a data
 * node of no bytes; refused: a node outside the tree, a sibling chain that loops, data past the end, a root that is not
 * a folder; random damage never crashes it.
 *
 *   vgfs_ptest_flutf                the synthetic tests
 *   vgfs_ptest_flutf FILE…          real UTF files: listed
 */
#include "pxseg.h"

static void w8(ptest_buf *b, unsigned v) { unsigned char c = (unsigned char)v; ptest_buf_write(b, &c, 1); }
static void w32(ptest_buf *b, uint32_t v) { for (int i = 0; i < 4; ++i) w8(b, (v >> (8 * i)) & 255); }

/* nodes: 0 root "\" (folder, child 1); 1 "Texture library" (folder, child 2, next 5); 2 "hud.tga" (folder, child 3,
 * next 6); 3 "MIP0" (data A); 4 unused; 5 "voice/1" (data B, next 7); 6 "empty" (folder, no child); 7 "zero" (data, 0
 * bytes). bad: 1 node 5's next past the tree, 2 node 7's next back to node 5 (a loop), 3 data B past the end, 4 the
 * root's flags 0x80 */
static ptest_buf make_utf(const unsigned char *A, size_t an, const unsigned char *B, size_t bn, int bad)
{
    const char names[] = "\\\0Texture library\0hud.tga\0MIP0\0voice/1\0empty\0zero\0";
    const uint32_t nm[8] = { 0, 2, 18, 26, 0, 31, 39, 45 };
    const uint32_t T = 56, nt = 8 * 44, N = T + nt, nn = sizeof names, D = N + nn;
    ptest_buf b = { 0 };
    ptest_buf_write(&b, "UTF ", 4); w32(&b, 0x101); w32(&b, T); w32(&b, nt); w32(&b, 0); w32(&b, 44);
    w32(&b, N); w32(&b, nn); w32(&b, nn); w32(&b, D); w32(&b, 0); w32(&b, 0); w32(&b, 0); w32(&b, 0);
    const uint32_t next[8] = { 0, 5 * 44, 6 * 44, 0, 0, bad == 1 ? 9000 : 7 * 44, 0, bad == 2 ? 5 * 44 : 0 };
    const uint32_t flags[8] = { bad == 4 ? 0x80u : 0x10u, 0x10, 0x10, 0x80, 0x80, 0x80, 0x10, 0x80 };
    const uint32_t child[8] = { 1 * 44, 2 * 44, 3 * 44, 0, 0, (uint32_t)an, 0, (uint32_t)(an + bn) };
    const uint32_t len[8] = { 0, 0, 0, (uint32_t)an, 0, (uint32_t)bn + (bad == 3 ? 1000u : 0u), 0, 0 };
    for (int i = 0; i < 8; ++i) {
        w32(&b, next[i]); w32(&b, nm[i]); w32(&b, flags[i]); w32(&b, 0); w32(&b, child[i]);
        w32(&b, len[i]); w32(&b, len[i]); w32(&b, len[i]); w32(&b, 0); w32(&b, 0); w32(&b, 0);
    }
    ptest_buf_write(&b, names, nn);
    ptest_buf_write(&b, A, an);
    ptest_buf_write(&b, B, bn);
    return b;
}

int main(int argc, char **argv)
{
    P = vg_plugin_find("FLUTF", 1);
    CHECK(P != NULL && P->decode == NULL);
    if (!P) return PTEST_DONE();
    if (argc > 1 && argv[1][0] != '-') { xreal_files(argc, argv); return PTEST_DONE(); }
    unsigned char A[3000], B[700];
    for (int i = 0; i < 3000; ++i) A[i] = (unsigned char)(i * 3);
    memcpy(B, "RIFF", 4);
    for (int i = 4; i < 700; ++i) B[i] = (unsigned char)(i * 7 + 1);
    listing l;
    char err[256];
    {
        ptest_buf x = make_utf(A, 3000, B, 700, 0);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_OK && l.order_ok && l.parents_ok);
        if (!l.n) fprintf(stderr, "  list: %s\n", err);
        const lmember *a = find_member(&l, "Texture library/hud.tga/MIP0"), *b = find_member(&l, "voice%2F1"),
                      *e = find_member(&l, "Texture library/empty"), *z = find_member(&l, "zero");
        CHECK(a && a->size == 3000 && memcmp(x.p + a->at, A, 3000) == 0);
        CHECK(b && b->size == 700 && memcmp(x.p + b->at, B, 700) == 0);
        CHECK(e && e->kind == VG_DIR);
        CHECK(z && z->size == 0 && z->kind == VG_FILE);
        free_listing(&l);
        xfuzz(x.p, x.n, NULL, 400);
        free(x.p);
    }
    for (int bad = 1; bad <= 4; ++bad) {
        static const char *why[5] = { "", "outside the tree", "loops", "outside the file", "not a folder" };
        ptest_buf x = make_utf(A, 3000, B, 700, bad);
        ptest_mem m;
        vg_reader rr = ptest_reader(&m, x.p, x.n);
        CHECK(!P->recognise(&rr));
        CHECK(do_list(x.p, x.n, NULL, &l, err) == VG_ERR && strstr(err, why[bad]));
        if (!strstr(err, why[bad])) fprintf(stderr, "  bad %d: %s\n", bad, err);
        free_listing(&l); free(x.p);
    }
    return PTEST_DONE();
}
