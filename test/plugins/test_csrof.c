/* test_csrof.c - the CSROF plugin (src/plugins/csrof.c): Crimson Skies' .rof resource files.
 *
 * A synthetic .rof as crimson.rof: the root node naming ASSETS, ASSETS' node naming an empty folder, a folder of a
 * stored PNG and a zlib TGA (level 1, as the game's tool), and a folder of a zlib script; the nodes and files back to
 * back. Every file by its path at its content place, the .rof made again whole, in pieces and at random places.
 * Refused or not recognised: a kind that is not 0, 1 or 2, a name without its NUL, a stored file whose sizes differ, a
 * node that names itself, two files overlapping, a file past the end, a zlib stream that does not inflate to its size
 * (decode). Random damage to the .rof and to the record never crashes it. Extra arguments: real .rof files (each must
 * make itself again). */
#include "psimple.h"

#include <zlib.h>

extern const vg_plugin vg_plugin_csrof;
static const vg_plugin *P = &vg_plugin_csrof;

typedef struct ent { uint32_t kind; const char *name; uint32_t off, us, cs; } ent;

/* a node: n entries and their names; returns its length */
static size_t put_node(ptest_buf *b, const ent *e, int n)
{
    const size_t at = b->n;
    uint32_t L = 0;
    for (int i = 0; i < n; ++i) L += (uint32_t)strlen(e[i].name) + 1;
    b_u32(b, (uint32_t)n); b_u32(b, L);
    uint32_t no = 0;
    for (int i = 0; i < n; ++i) {
        b_u32(b, e[i].off); b_u32(b, e[i].us); b_u32(b, e[i].cs); b_u32(b, e[i].kind); b_u32(b, (uint32_t)strlen(e[i].name) + 1); b_u32(b, no);
        no += (uint32_t)strlen(e[i].name) + 1;
    }
    for (int i = 0; i < n; ++i) b_put(b, e[i].name, strlen(e[i].name) + 1);
    return b->n - at;
}
static size_t node_len(const ent *e, int n) { size_t L = 8 + 24u * (size_t)n; for (int i = 0; i < n; ++i) L += strlen(e[i].name) + 1; return L; }

static unsigned char *PNG, *TGA, *SCR;
static size_t PNG_N = 700, TGA_N = 9000, SCR_N = 4000;
static unsigned char ZT[20000], ZS[20000];
static uLongf ZT_N, ZS_N;
static uint32_t AT_PNG, AT_TGA, AT_SCR;

static ptest_buf make(void)
{
    ptest_buf b = { 0 };
    PNG = ps_bytes(PNG_N, 1); memcpy(PNG, "\x89PNG", 4);
    TGA = ps_bytes(TGA_N, 0); SCR = ps_bytes(SCR_N, 0); SCR[0] = 'm';
    ZT_N = sizeof ZT; compress2(ZT, &ZT_N, TGA, TGA_N, 1);
    ZS_N = sizeof ZS; compress2(ZS, &ZS_N, SCR, SCR_N, 1);
    /* layout: root, ASSETS, BINARIES (empty), GRAPHICS, PNG, TGA, SCRIPTS, script */
    ent root[1] = { { 1, "ASSETS", 0, 0, 0 } };
    ent assets[3] = { { 1, "BINARIES", 0, 0, 0 }, { 1, "GRAPHICS", 0, 0, 0 }, { 1, "SCRIPTS", 0, 0, 0 } };
    ent gfx[2] = { { 0, "AP_BACKGROUND.PNG", 0, (uint32_t)PNG_N, (uint32_t)PNG_N }, { 2, "ARIAL8.TGA", 0, (uint32_t)TGA_N, (uint32_t)ZT_N } };
    ent scr[1] = { { 2, "AIRFRAME.SCRIPT", 0, (uint32_t)SCR_N, (uint32_t)ZS_N } };
    uint32_t at = (uint32_t)node_len(root, 1);
    root[0].off = at; at += (uint32_t)node_len(assets, 3);
    assets[0].off = at; at += 8;
    assets[1].off = at; at += (uint32_t)node_len(gfx, 2);
    gfx[0].off = AT_PNG = at; at += (uint32_t)PNG_N;
    gfx[1].off = AT_TGA = at; at += (uint32_t)ZT_N;
    assets[2].off = at; at += (uint32_t)node_len(scr, 1);
    scr[0].off = AT_SCR = at;
    put_node(&b, root, 1); put_node(&b, assets, 3); put_node(&b, NULL, 0); put_node(&b, gfx, 2);
    b_put(&b, PNG, PNG_N); b_put(&b, ZT, ZT_N); put_node(&b, scr, 1); b_put(&b, ZS, ZS_N);
    return b;
}

static void real(const char *path)
{
    size_t n = 0;
    unsigned char *a = ptest_slurp(path, &n);
    CHECK(a != NULL);
    if (!a) return;
    ptest_buf c, r;
    if (ps_round_trip(P, path, a, n, &c, &r, 30)) { fprintf(stderr, "  %s: %zu bytes, content %zu, record %zu\n", path, n, c.n, r.n); free(c.p); free(r.p); }
    free(a);
}

int main(int argc, char **argv)
{
    if (argc > 1) { for (int i = 1; i < argc; ++i) real(argv[i]); return PTEST_DONE(); }
    ptest_buf a = make();
    char err[256] = "";
    listing l;
    CHECK(ps_recognise(P, a.p, a.n) == 1);
    CHECK(ps_list(P, a.p, a.n, &l, err) == VG_OK && l.order_ok && l.parents_ok);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "rof", a.p, a.n, &c, &r, 60));
    CHECK(c.n == PNG_N + TGA_N + SCR_N);
    CHECK(ps_member_is(&l, "ASSETS/GRAPHICS/AP_BACKGROUND.PNG", c.p, PNG, PNG_N));
    CHECK(ps_member_is(&l, "ASSETS/GRAPHICS/ARIAL8.TGA", c.p, TGA, TGA_N));
    CHECK(ps_member_is(&l, "ASSETS/SCRIPTS/AIRFRAME.SCRIPT", c.p, SCR, SCR_N));
    CHECK(r.n < 600);   /* (the zlib streams made by the family: a few bytes each, not their tokens) */
    ps_free_listing(&l);
    ps_hostile_record(P, &c, &r, a.n, r.n, 400);
    free(c.p); free(r.p);
    unsigned char *x = malloc(a.n);
    const size_t root_rec = 8, assets_rec = 8 + 24 + 7;   /* the root's entry; ASSETS' node's first entry */
    memcpy(x, a.p, a.n); p32(x + root_rec + 12, 3);                    CHECK(ps_recognise(P, x, a.n) == 0);   /* a kind 3 */
    memcpy(x, a.p, a.n); x[8 + 24 + 6] = 'X';                          CHECK(ps_recognise(P, x, a.n) == 0);   /* "ASSETS" without its NUL */
    memcpy(x, a.p, a.n); p32(x + assets_rec + 0, 0);                   CHECK(ps_recognise(P, x, a.n) == 0);   /* BINARIES names the root */
    {   /* the PNG's stored size one less than its size (kind 0) */
        const size_t gfx_at = AT_PNG - node_len((ent[2]){ { 0, "AP_BACKGROUND.PNG", 0, 0, 0 }, { 0, "ARIAL8.TGA", 0, 0, 0 } }, 2);
        memcpy(x, a.p, a.n); p32(x + gfx_at + 8 + 8, (uint32_t)PNG_N - 1);   CHECK(ps_recognise(P, x, a.n) == 0);
        memcpy(x, a.p, a.n); p32(x + gfx_at + 8 + 24, AT_PNG + 10);           CHECK(ps_recognise(P, x, a.n) == 0);   /* the TGA inside the PNG */
        memcpy(x, a.p, a.n); p32(x + gfx_at + 8 + 24, (uint32_t)a.n - 5);     CHECK(ps_recognise(P, x, a.n) == 0);   /* the TGA past the end */
        memcpy(x, a.p, a.n); p32(x + gfx_at + 8 + 24 + 4, (uint32_t)TGA_N + 1);  /* its size one more: decode refuses */
        CHECK(ps_recognise(P, x, a.n) == 1 && ps_decode(P, x, a.n, &c, &r, err) == VG_ERR && strstr(err, "ARIAL8.TGA"));
        free(c.p); free(r.p);
    }
    ps_hostile_container(P, a.p, a.n, AT_PNG, 1500);
    free(x); free(a.p); free(PNG); free(TGA); free(SCR);
    return PTEST_DONE();
}
