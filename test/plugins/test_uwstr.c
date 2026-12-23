/* test_uwstr.c - the UWSTR plugin (Ultima Underworld's STRINGS.PAK): string archives made here with a Huffman tree of
 * their own (blocks out of table order, a string whose last byte's unused bits are not 0, bytes between two strings
 * and after a block's last,
 * two table entries sharing a block, a tree that codes a symbol twice with a string using its second leaf: that block
 * copied) list every block as its decoded strings and are made again bit for bit (whole, in pieces, at random places);
 * the strings cost the record almost nothing; trees with cycles or no '|' are refused; damaged files and records are
 * refused or read without a crash.
 *
 * Extra arguments are real STRINGS.PAK files to round-trip too (read only).
 */
#include "psimple.h"

static const vg_plugin *P;

/* ---- a Huffman tree in Underworld's layout (leaves first, inner nodes as they are made, the root last) ----------- */

typedef struct htree { unsigned char node[256][4]; unsigned n; char code[256][64]; } htree;

/* a tree over the symbols of text (and '|'); dup: a symbol given a second leaf (0: none) */
static void make_tree(htree *t, const char *const *strs, int ns, unsigned dup)
{
    unsigned long freq[256] = { 0 };
    for (int i = 0; i < ns; ++i) for (const char *p = strs[i]; *p; ++p) freq[(unsigned char)*p]++;
    freq['|'] += (unsigned long)ns;
    unsigned id[512], cnt = 0;
    unsigned long w[512];
    memset(t, 0, sizeof *t);
    for (unsigned s = 0; s < 256; ++s)
        if (freq[s]) { t->node[t->n][0] = (unsigned char)s; t->node[t->n][2] = t->node[t->n][3] = 0xFF; id[cnt] = t->n; w[cnt++] = freq[s]; t->n++; }
    if (dup) { t->node[t->n][0] = (unsigned char)dup; t->node[t->n][2] = t->node[t->n][3] = 0xFF; id[cnt] = t->n; w[cnt++] = 1; t->n++; }
    while (cnt > 1) {
        /* the two lightest (the first met on ties) */
        unsigned a = 0, b = 1;
        if (w[b] < w[a]) { a = 1; b = 0; }
        for (unsigned i = 2; i < cnt; ++i) { if (w[i] < w[a]) { b = a; a = i; } else if (w[i] < w[b]) b = i; }
        const unsigned nn = t->n++;
        t->node[nn][0] = 0; t->node[nn][1] = 0xFF; t->node[nn][2] = (unsigned char)id[a]; t->node[nn][3] = (unsigned char)id[b];
        t->node[id[a]][1] = t->node[id[b]][1] = (unsigned char)nn;
        const unsigned long ww = w[a] + w[b];
        const unsigned lo = a < b ? a : b, hi = a < b ? b : a;
        id[lo] = nn; w[lo] = ww;
        id[hi] = id[cnt - 1]; w[hi] = w[cnt - 1];
        --cnt;
    }
    t->node[t->n - 1][1] = 0xFF;
    /* codes: the path from the root to each node, written at its node's symbol unless one is there (first leaf wins) */
    char path[256][64];
    unsigned stack[256], sp = 0;
    path[t->n - 1][0] = 0;
    stack[sp++] = t->n - 1;
    while (sp) {
        const unsigned i = stack[--sp];
        if (t->node[i][2] == 0xFF) { if (!t->code[t->node[i][0]][0]) strcpy(t->code[t->node[i][0]], path[i]); continue; }
        const unsigned l = t->node[i][2], r = t->node[i][3];
        const size_t pl = strlen(path[i]);
        memcpy(path[r], path[i], pl); path[r][pl] = '1'; path[r][pl + 1] = 0; stack[sp++] = r;
        memcpy(path[l], path[i], pl); path[l][pl] = '0'; path[l][pl + 1] = 0; stack[sp++] = l;
    }
}

/* the second leaf of symbol s's path (dup trees) */
static void second_code(const htree *t, unsigned s, char *out)
{
    int seen = 0;
    char path[256][64];
    unsigned stack[256], sp = 0;
    path[t->n - 1][0] = 0;
    stack[sp++] = t->n - 1;
    while (sp) {
        const unsigned i = stack[--sp];
        if (t->node[i][2] == 0xFF) { if (t->node[i][0] == s && seen++ == 1) strcpy(out, path[i]); continue; }
        const unsigned l = t->node[i][2], r = t->node[i][3];
        const size_t pl = strlen(path[i]);
        memcpy(path[r], path[i], pl); path[r][pl] = '1'; path[r][pl + 1] = 0; stack[sp++] = r;
        memcpy(path[l], path[i], pl); path[l][pl] = '0'; path[l][pl + 1] = 0; stack[sp++] = l;
    }
}

/* one string coded (its '|' added) at b; pad: the unused bits' value; alt: the code to use for `alt_sym` */
static void code_string(ptest_buf *b, const htree *t, const char *s, unsigned pad, unsigned alt_sym, const char *alt)
{
    unsigned char cur = 0;
    unsigned nb = 0;
    char all[4096] = "";
    for (const char *p = s; *p; ++p) strcat(all, ((unsigned char)*p == alt_sym && alt) ? alt : t->code[(unsigned char)*p]);
    strcat(all, t->code['|']);
    for (const char *q = all; *q; ++q) {
        cur = (unsigned char)(cur << 1 | (*q == '1'));
        if (++nb == 8) { b_u8(b, cur); cur = 0; nb = 0; }
    }
    if (nb) b_u8(b, (unsigned)(cur << (8 - nb)) | (pad & ((1u << (8 - nb)) - 1)));
}

typedef struct sblock { unsigned id; int ns; const char *const *s; unsigned pad_at, pad, gap_at, gap; int use_alt; } sblock;

/* an archive of blocks bl[0, nb) laid out in the order `lay` (indexes), the table in bl's order; share: table entry
 * `share` points at block 0's bytes */
static unsigned char *make_pak(const htree *t, const sblock *bl, int nb, const int *lay, int share, unsigned alt_sym, size_t *n,
                               ptest_buf *want)
{
    ptest_buf b = { 0 };
    b_u16(&b, t->n);
    for (unsigned i = 0; i < t->n; ++i) b_put(&b, t->node[i], 4);
    const int ne = nb + (share >= 0);
    b_u16(&b, (unsigned)ne);
    const size_t table = b.n;
    for (int i = 0; i < ne; ++i) { b_u16(&b, 0); b_u32(&b, 0); }
    uint32_t place[16];
    char alt[64] = "";
    if (alt_sym) second_code(t, alt_sym, alt);
    memset(want, 0, sizeof *want);
    for (int k = 0; k < nb; ++k) {
        const sblock *B = &bl[lay[k]];
        place[lay[k]] = (uint32_t)b.n;
        b_u16(&b, (unsigned)B->ns);
        const size_t pt = b.n;
        for (int i = 0; i < B->ns; ++i) b_u16(&b, 0);
        const size_t base = b.n;
        for (int i = 0; i < B->ns; ++i) {
            const unsigned pl = (unsigned)(b.n - base);
            b.p[pt + 2 * i] = (unsigned char)pl; b.p[pt + 2 * i + 1] = (unsigned char)(pl >> 8);
            code_string(&b, t, B->s[i], (unsigned)i == B->pad_at ? B->pad : 0, alt_sym, B->use_alt ? alt : NULL);
            if ((unsigned)i == B->gap_at) for (unsigned g = 0; g < B->gap; ++g) b_u8(&b, 0xA0 + g);
        }
    }
    for (int i = 0; i < ne; ++i) {
        const int src = i < nb ? i : 0;
        unsigned char *e = b.p + table + 6 * i;
        e[0] = (unsigned char)(i < nb ? bl[i].id : 0x77); e[1] = (unsigned char)((i < nb ? bl[i].id : 0x77) >> 8);
        p32(e + 2, place[src]);
    }
    /* the content: blocks in file order, strings with '|' (a copied block: its bytes) */
    for (int k = 0; k < nb; ++k) {
        const sblock *B = &bl[lay[k]];
        if (B->use_alt) { const uint32_t e = k + 1 < nb ? place[lay[k + 1]] : (uint32_t)b.n; b_put(want, b.p + place[lay[k]], e - place[lay[k]]); continue; }
        for (int i = 0; i < B->ns; ++i) { b_put(want, B->s[i], strlen(B->s[i])); b_u8(want, '|'); }
    }
    *n = b.n;
    return b.p;
}

static const char *const S1[] = { "Hey, its all the game strings", "Yow", "The key does not fit.\n", "You see a %a.", "" };
static const char *const S2[] = { "Avatar!", "Thou art in the Stygian Abyss", "Garamon speaks: hasten" };
static const char *const S3[] = { "a lone string with an x" };

static void case_archive(void)
{
    htree t;
    const char *const all[] = { S1[0], S1[1], S1[2], S1[3], S2[0], S2[1], S2[2], S3[0] };
    make_tree(&t, all, 8, 0);
    const sblock bl[] = { { 1, 5, S1, 99, 0, 1, 4, 0 }, { 2, 3, S2, 1, 5, 2, 3, 0 }, { 0x0c00, 1, S3, 99, 0, 0, 2, 0 } };
    const int lay[] = { 1, 0, 2 };
    size_t n;
    ptest_buf want;
    unsigned char *a = make_pak(&t, bl, 3, lay, 1, 0, &n, &want);
    CHECK(ps_recognise(P, a, n) == 1);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK && L.order_ok);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "archive", a, n, &c, &r, 200));
    CHECK(c.n == want.n && memcmp(c.p, want.p, want.n) == 0);
    /* block 2 comes first in the file, then 1, then 0c00 */
    const size_t n2 = strlen(S2[0]) + strlen(S2[1]) + strlen(S2[2]) + 3, n1 = want.n - n2 - strlen(S3[0]) - 1;
    CHECK(ps_member_is(&L, "0002", c.p, want.p, n2));
    CHECK(ps_member_is(&L, "0001", c.p, want.p + n2, n1));
    CHECK(ps_member_is(&L, "0c00", c.p, want.p + n2 + n1, strlen(S3[0]) + 1));
    CHECK(ps_member_is(&L, "0077", c.p, want.p + n2, n1));      /* the entry sharing block 1's bytes */
    CHECK(L.n == 4);
    /* the record: the head, three block codes, four exceptions (four bytes between two strings, a pad, three and two
     * bytes after a block's last string) */
    const size_t head = 2 + 4u * t.n + 2 + 6 * 4;
    fprintf(stderr, "  archive: %zu bytes, content %zu, record %zu (head %zu)\n", n, c.n, r.n, head);
    CHECK(r.n <= head + 40 + 3 * 3 + 4 * 3 + 9);   /* (each block 3 bytes; each exception 3, and its bytes) */
    ps_hostile_record(P, &c, &r, n, r.n, 300);
    ps_hostile_container(P, a, n, n, 400);
    /* damaged trees: a cycle, no '|' */
    {
        unsigned char *x = malloc(n);
        memcpy(x, a, n);
        x[2 + 4 * (t.n - 1) + 2] = (unsigned char)(t.n - 1);      /* the root its own left child */
        CHECK(ps_recognise(P, x, n) == 0);
        memcpy(x, a, n);
        for (unsigned i = 0; i < t.n; ++i) if (x[2 + 4 * i] == '|' && x[2 + 4 * i + 2] == 0xFF) x[2 + 4 * i] = '}';
        CHECK(ps_recognise(P, x, n) == 0);
        memcpy(x, a, n);
        p32(x + 2 + 4 * t.n + 2 + 2, (uint32_t)n);                 /* a block past the end */
        CHECK(ps_recognise(P, x, n) == 0);
        free(x);
        /* (arc-recmem, 12-23) recognise reads only the head (to the block table's end): a block placed 300,000 bytes
         * past the head's 394,238 is still inside the file, and the file still an archive */
        const size_t big = n + 400000;
        x = calloc(big, 1);
        memcpy(x, a, n);
        p32(x + 2 + 4 * t.n + 2 + 6 * 3 + 2, (uint32_t)(n + 300000));   /* (the last entry, the one sharing block 1) */
        CHECK(ps_recognise(P, x, big) == 1);
        p32(x + 2 + 4 * t.n + 2 + 6 * 3 + 2, (uint32_t)big);
        CHECK(ps_recognise(P, x, big) == 0);
        free(x);
    }
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(want.p);
}

/* a symbol coded at its second leaf: its block is copied, the others coded */
static void case_copied(void)
{
    htree t;
    const char *const all[] = { S2[0], S2[1], S2[2], S3[0] };
    make_tree(&t, all, 4, 'a');
    const sblock bl[] = { { 1, 3, S2, 99, 0, 99, 0, 0 }, { 2, 1, S3, 99, 0, 99, 0, 1 } };
    const int lay[] = { 0, 1 };
    size_t n;
    ptest_buf want;
    unsigned char *a = make_pak(&t, bl, 2, lay, -1, 'a', &n, &want);
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, "copied", a, n, &c, &r, 100));
    CHECK(c.n == want.n && memcmp(c.p, want.p, want.n) == 0);
    const lmember *m = ps_find(&L, "0002");
    CHECK(m && m->size == want.n - (strlen(S2[0]) + strlen(S2[1]) + strlen(S2[2]) + 3));
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a); free(want.p);
}

static void real(const char *path)
{
    size_t n;
    unsigned char *a = ptest_slurp(path, &n);
    if (!a) { fprintf(stderr, "  %s: does not read\n", path); CHECK(0); return; }
    listing L;
    char err[256] = "";
    CHECK(ps_list(P, a, n, &L, err) == VG_OK);
    ptest_buf c, r;
    CHECK(ps_round_trip(P, path, a, n, &c, &r, 50));
    fprintf(stderr, "  %s: %zu bytes, %zu blocks, content %zu, record %zu (%.1f%%)\n", path, n, L.n, c.n, r.n, 100.0 * (double)r.n / (double)n);
    ps_free_listing(&L);
    free(c.p); free(r.p); free(a);
}

int main(int argc, char **argv)
{
    (void)ps_bytes;
    P = vg_plugin_find("UWSTR", 1);
    CHECK(P != NULL);
    if (!P) return PTEST_DONE();
    fprintf(stderr, "Ultima Underworld string archives\n");
    case_archive();
    case_copied();
    for (int i = 1; i < argc; ++i) real(argv[i]);
    return PTEST_DONE();
}
