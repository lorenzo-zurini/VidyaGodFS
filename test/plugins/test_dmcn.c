/* test_dmcn.c - the DMCN plugin (src/plugins/dmcn.c): DirectMusic containers (Unreal II's .con).
 *
 * A synthetic container as Unreal II's: a segment object in the outer container, a script object whose own container
 * (named "Inner") holds two waves (one with no alias) and a band. Every leaf object at its RIFF form's range under its
 * container's path; the script itself not listed. Not recognised: a RIFF size not ending at the file's end, another form
 * type, a chunk running past its parent, a container with no objects. Random damage never crashes it. */
#include "psimple.h"

extern const vg_plugin vg_plugin_dmcn;
static const vg_plugin *P = &vg_plugin_dmcn;

/* chunk helpers: open a chunk (its size patched by close) */
static size_t open_ck(ptest_buf *b, const char *id, const char *form)
{
    b_put(b, id, 4);
    const size_t at = b->n;
    b_u32(b, 0);
    if (form) b_put(b, form, 4);
    return at;
}
static void close_ck(ptest_buf *b, size_t at)
{
    p32(b->p + at, (uint32_t)(b->n - at - 4));
    if (b->n & 1) b_u8(b, 0);
}
static void u16s(ptest_buf *b, const char *id, const char *s)
{
    size_t a = open_ck(b, id, NULL);
    for (; *s; ++s) { b_u8(b, (unsigned)*s); b_u8(b, 0); }
    b_u8(b, 0); b_u8(b, 0);
    close_ck(b, a);
}
static size_t obj(ptest_buf *b, const char *alias, const char *form, size_t body, size_t *len)
{
    size_t l = open_ck(b, "LIST", "cobl");
    if (alias) u16s(b, "coba", alias);
    size_t h = open_ck(b, "cobh", NULL); b_zeros(b, 28); close_ck(b, h);
    const size_t at = b->n;
    size_t r = open_ck(b, "RIFF", form);
    for (size_t k = 0; k < body; ++k) b_u8(b, (unsigned)(k * 3));
    close_ck(b, r);
    *len = b->n - at - (body & 1 ? 1 : 0);
    *len = 8 + 4 + body;
    close_ck(b, l);
    return at;
}

int main(void)
{
    ptest_buf b = { 0 };
    size_t top = open_ck(&b, "RIFF", "DMCN");
    size_t h = open_ck(&b, "conh", NULL); b_u32(&b, 0); close_ck(&b, h);
    size_t cl = open_ck(&b, "LIST", "cosl");
    size_t seg_n, w1_n, w2_n, bd_n;
    const size_t seg = obj(&b, "Low1", "DMSG", 100, &seg_n);
    size_t sl = open_ck(&b, "LIST", "cobl");
    u16s(&b, "coba", "Script Content");
    size_t sh = open_ck(&b, "cobh", NULL); b_zeros(&b, 28); close_ck(&b, sh);
    size_t sr = open_ck(&b, "RIFF", "DMSC");
    size_t sd = open_ck(&b, "schd", NULL); b_u32(&b, 0); close_ck(&b, sd);
    size_t ic = open_ck(&b, "RIFF", "DMCN");
    size_t un = open_ck(&b, "LIST", "UNFO"); u16s(&b, "UNAM", "Inner"); close_ck(&b, un);
    size_t icl = open_ck(&b, "LIST", "cosl");
    const size_t w1 = obj(&b, "High1a", "WAVE", 301, &w1_n);
    const size_t w2 = obj(&b, NULL, "WAVE", 50, &w2_n);
    const size_t bd = obj(&b, "Band", "DMBD", 20, &bd_n);
    close_ck(&b, icl);
    close_ck(&b, ic);
    size_t sc = open_ck(&b, "scsr", NULL); b_zeros(&b, 40); close_ck(&b, sc);
    close_ck(&b, sr);
    close_ck(&b, sl);
    close_ck(&b, cl);
    close_ck(&b, top);
    char err[256] = "";
    listing l;
    CHECK(P->decode == NULL && ps_recognise(P, b.p, b.n) == 1);
    int ok = ps_list(P, b.p, b.n, &l, err) == VG_OK;
    CHECK(ok && l.order_ok && l.parents_ok);
    if (!ok) fprintf(stderr, "  %s\n", err);
    const lmember *m;
    CHECK((m = ps_find(&l, "Low1.sgt")) && m->at == seg && m->size == seg_n);
    CHECK((m = ps_find(&l, "Script Content/Inner/High1a.wav")) && m->at == w1 && m->size == w1_n);
    CHECK((m = ps_find(&l, "Script Content/Inner/1.wav")) && m->at == w2 && m->size == w2_n);
    CHECK((m = ps_find(&l, "Script Content/Inner/Band.bnd")) && m->at == bd && m->size == bd_n);
    CHECK(!ps_find(&l, "Script Content.spt"));
    ps_free_listing(&l);
    unsigned char *x = malloc(b.n + 4);
    memcpy(x, b.p, b.n); p32(x + 4, (uint32_t)b.n - 7);              CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); memcpy(x + 8, "DMSC", 4);                   CHECK(ps_recognise(P, x, b.n) == 0);
    memcpy(x, b.p, b.n); p32(x + w1 + 4, (uint32_t)b.n);             CHECK(ps_recognise(P, x, b.n) == 0 && ps_list(P, x, b.n, &l, err) == VG_ERR); ps_free_listing(&l);
    {   /* a container with nothing in it */
        ptest_buf e = { 0 };
        size_t t = open_ck(&e, "RIFF", "DMCN"); size_t c2 = open_ck(&e, "LIST", "cosl"); close_ck(&e, c2); close_ck(&e, t);
        CHECK(ps_recognise(P, e.p, e.n) == 0);
        free(e.p);
    }
    ps_hostile_container(P, b.p, b.n, b.n, 3000);
    free(x); free(b.p);
    return PTEST_DONE();
}
