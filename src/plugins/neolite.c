/* neolite.c - the NEOLITE format plugin, version 1 (vgplugin.h): Windows programs packed by Lee Hasiuk's "EXE/DLL
 * Compression/Decompression" (1997, the core of what NeoWorx then sold as NeoLite; licensed to Activision: MechWarrior 2's,
 * MechWarrior 2: Mercenaries' and Interstate '76's anet2.dll and netshell.dll). An executable COMPRESSOR, not a
 * protection: the program's sections are Huffman-coded after the stub, and the stub decodes them in place when the
 * program loads. A coded format over segrec.h: the content is the unpacked program's sections; the record keeps what
 * remakes the packed bytes. It reads no side inputs.
 *
 * THE FORMAT (read from the stub's own code: its entry jumps to the decoder in the first section, whose data begins
 * E9 A5 00 00 00, three u32 the stub uses, then the overlay's file offset (u32) right before the text "EXE/DLL
 * Compression/Decompression"). At that offset: u32 96 19 18 04, u32 ns (the packed sections), u32 the program's entry
 * point (RVA), u32 the relocation stream's size; then ns entries of u32 the section's index in the section table and
 * u32 its characteristics; then ns + 1 BLOCKS back to back: one per packed section, in the table's order, then the
 * relocation stream (NeoLite's own coding of the base relocations, program data). (Version 4, at the end of this file:
 * when the relocation size is 0 there is no relocation block, only the ns section blocks.) A block: u32 n, the decoded size; then
 * 32-bit little-endian words read bit by bit from the lowest bit, the first word's lowest 8 bits being the tree's node
 * count t. When t is 0 the block is those 8 bytes and its n bytes are all the first word's second byte. Else the tree:
 * 2 t entries of 9 bits each (node i's child for bit 0, then for bit 1; lowest bit first), a child below 256 a byte (a
 * leaf), else node child - 256; then per decoded byte its code from the root, node t - 1. The block ends with the last
 * word a bit of it was read from; that word's unread bits are whatever the packer left there.
 *
 * The Huffman code given its tree is unique, so a block is made again from its decoded bytes, its tree and the unread
 * bits of its last word: the record keeps no encoder decision at all.
 *
 * CONTENT: the stub (bytes 0 to the overlay: the packed program's headers and stub, stored), then every block's decoded
 * bytes. MEMBERS: "stub.exe", "section<i><name>" per packed section (its index and its name in the section table:
 * "section0.text"), "relocations.bin".
 * RECORD LAYOUT NEOLITE/1 (segrec.h: blobs, table, head, trailer magic "VGNEOL01"; no head). Segments: SR_STORED (the
 * stub), SR_RAW (the overlay's header and table), per block K_HUFF (3: record u8 t, 2 t u16 tree entries, u32 the last
 * word) or K_FILL (4: record the block's first word after n), SR_RAW (any bytes after the last block). A block whose
 * tree the generator cannot follow is SR_KEEP.
 *
 * Bounds: at most 96 packed sections, a block's decoded size at most SR_MAX_SEG, every read inside the file.
 */
#include "segrec.h"
#include "vgplugin.h"
#include "pehdr.h"

#include <stdio.h>

#include <stdlib.h>
#include <string.h>

#define WHO "neolite"
#define MAGIC_ 0x04181996u
#define MAX_NS 96u
#define SCAN (64u * 1024u)
enum { K_HUFF = SR_CODED, K_FILL = SR_CODED + 1 };

static const char SIG[] = "EXE/DLL Compression/Decompression";

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void st32(unsigned char *p, uint32_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); p[2] = (unsigned char)(v >> 16); p[3] = (unsigned char)(v >> 24); }

/* ---- the Huffman block coder ------------------------------------------------------------------------------------- */

typedef struct tree { uint32_t t; uint16_t e[256][2]; } tree;

/* the codes of a tree: per byte its length (0: none) and bits (root first) */
typedef struct codes { uint16_t len[256]; unsigned char bits[256][32]; } codes;

static int make_codes(const tree *T, codes *C)
{
    memset(C, 0, sizeof *C);
    if (T->t == 0 || T->t > 255) return VG_ERR;
    /* depth-first from the root (a cycle or a shared node is refused) */
    unsigned char path[256];
    uint32_t stack_node[256];
    int stack_bit[256], depth = 0;
    stack_node[0] = T->t - 1; stack_bit[0] = 0;
    while (depth >= 0) {
        uint32_t node = stack_node[depth];
        int b = stack_bit[depth];
        if (b == 2) { depth--; continue; }
        stack_bit[depth] = b + 1;
        path[depth] = (unsigned char)b;
        uint32_t v = T->e[node][b];
        if (v < 256) {
            if (C->len[v]) return VG_ERR;   /* a byte at two leaves: not a tree this coder makes */
            C->len[v] = (uint16_t)(depth + 1);
            for (int k = 0; k <= depth; ++k) if (path[k]) C->bits[v][k / 8] |= (unsigned char)(1u << (k % 8));
        } else {
            uint32_t c = v - 256;
            if (c >= T->t || depth + 1 >= 255) return VG_ERR;   /* (a cycle runs into the depth; a shared node gives a byte two leaves) */
            depth++;
            stack_node[depth] = c; stack_bit[depth] = 0;
        }
    }
    return VG_OK;
}

/* a bit writer over 32-bit words, from bit 8 of the block's second word (the first is n) */
typedef struct bw { unsigned char *out; size_t cap, n; uint32_t word; int bits; int over; } bw;
static void bw_put(bw *w, unsigned b)
{
    if (b) w->word |= 1u << w->bits;
    if (++w->bits == 32) {
        if (w->n + 4 > w->cap) w->over = 1; else st32(w->out + w->n, w->word);
        w->n += 4; w->word = 0; w->bits = 0;
    }
}

/* block bytes from n decoded bytes, a tree and the last word's other bits: out (cap bytes), *len */
static int huff_make(const unsigned char *dec, size_t n, const tree *T, uint32_t last, unsigned char *out, size_t cap, size_t *len)
{
    codes *C = malloc(sizeof *C);
    if (!C) return VG_ERR;
    if (cap < 4 || make_codes(T, C) != VG_OK) { free(C); return VG_ERR; }
    st32(out, (uint32_t)n);
    bw w = { out, cap, 4, 0, 0, 0 };
    for (int i = 0; i < 8; ++i) bw_put(&w, (T->t >> i) & 1);
    for (uint32_t i = 0; i < T->t; ++i)
        for (int k = 0; k < 2; ++k)
            for (int c = 0; c < 9; ++c) bw_put(&w, (T->e[i][k] >> c) & 1);
    for (size_t i = 0; i < n && !w.over; ++i) {
        unsigned v = dec[i];
        if (!C->len[v]) { free(C); return VG_ERR; }
        for (unsigned k = 0; k < C->len[v]; ++k) bw_put(&w, (C->bits[v][k / 8] >> (k % 8)) & 1);
    }
    free(C);
    if (w.bits) {
        uint32_t keep = w.bits == 32 ? 0 : ~0u << w.bits;
        w.word |= last & keep;
        if (w.n + 4 > w.cap) w.over = 1; else st32(w.out + w.n, w.word);
        w.n += 4;
    }
    if (w.over) return VG_ERR;
    *len = w.n;
    return VG_OK;
}

/* a block at `at`: its length in the container, its decoded bytes (dec, n of them), its tree and last word. VG_OK, or
 * VG_ERR when it does not decode inside [at, lim). */
typedef struct blk { uint64_t at, len, n; int fill; uint32_t w1; tree T; uint32_t last; } blk;

static int block_read(const vg_reader *c, uint64_t at, uint64_t lim, blk *B, unsigned char *dec)
{
    unsigned char h[8];
    if (at + 8 > lim || sr_rd(c, at, h, 8) != VG_OK) return VG_ERR;
    B->at = at; B->n = le32(h); B->w1 = le32(h + 4);
    if (B->n > SR_MAX_SEG) return VG_ERR;
    B->T.t = B->w1 & 255;
    if (B->T.t == 0) {
        B->fill = 1; B->len = 8;
        if (dec) memset(dec, (int)((B->w1 >> 8) & 255), (size_t)B->n);
        return VG_OK;
    }
    B->fill = 0;
    uint64_t q = at + 8;
    uint32_t cur = B->w1, mask = 0x80;
    unsigned char buf[4096];
    uint64_t bat = 0, bn = 0;   /* a window of the container */
#define NEXTBIT(bit)                                                                                                      \
    do {                                                                                                                  \
        mask <<= 1;                                                                                                       \
        if (mask == 0) {                                                                                                  \
            if (q + 4 > lim) return VG_ERR;                                                                               \
            if (q < bat || q + 4 > bat + bn) {                                                                            \
                bat = q; bn = lim - q < sizeof buf ? lim - q : sizeof buf;                                                 \
                if (sr_rd(c, bat, buf, (size_t)bn) != VG_OK) return VG_ERR;                                              \
            }                                                                                                             \
            cur = le32(buf + (q - bat)); q += 4; mask = 1;                                                                \
        }                                                                                                                 \
        (bit) = (cur & mask) != 0;                                                                                        \
    } while (0)
    for (uint32_t i = 0; i < B->T.t; ++i)
        for (int k = 0; k < 2; ++k) {
            unsigned v = 0, b;
            for (int s = 0; s < 9; ++s) { NEXTBIT(b); v |= b << s; }
            B->T.e[i][k] = (uint16_t)v;
        }
    uint32_t node = B->T.t - 1;
    for (uint64_t o = 0; o < B->n;) {
        unsigned b;
        NEXTBIT(b);
        uint32_t v = B->T.e[node][b];
        if (v >= 256) {
            if (v - 256 >= B->T.t) return VG_ERR;
            node = v - 256;
        } else {
            if (dec) dec[o] = (unsigned char)v;
            o++;
            node = B->T.t - 1;
        }
    }
#undef NEXTBIT
    B->len = q - at;
    B->last = cur;
    return VG_OK;
}

/* ---- the packed program ------------------------------------------------------------------------------------------ */

typedef struct neo {
    uint64_t E;                    /* the overlay */
    uint32_t ns, sec[MAX_NS];      /* the packed sections' indexes */
    uint32_t rs;                   /* the relocation stream's decoded size (the header's u32 at +12; version 4 reads it) */
    char name[MAX_NS][9];
} neo;

static int read_neo(const vg_reader *c, neo *N)
{
    memset(N, 0, sizeof *N);
    unsigned char *b = malloc(SCAN);
    int rc = VG_ERR;
    if (!b) goto out;
    /* the PE's headers (sections whose raw data NeoLite emptied may point anywhere: only the table is needed) */
    unsigned char h[64], ph[24];
    if (sr_rd(c, 0, h, 64) != VG_OK || h[0] != 'M' || h[1] != 'Z') goto out;
    uint64_t pe = le32(h + 60);
    if (sr_rd(c, pe, ph, 24) != VG_OK || memcmp(ph, "PE\0\0", 4) != 0) goto out;
    uint32_t nsec = (uint32_t)ph[6] | (uint32_t)ph[7] << 8, opt = (uint32_t)ph[20] | (uint32_t)ph[21] << 8;
    if (nsec == 0 || nsec > PEH_MAX_SECTIONS) goto out;
    size_t k = c->size < SCAN ? (size_t)c->size : SCAN;
    if (sr_rd(c, 0, b, k) != VG_OK) goto out;
    size_t s = 0;
    for (size_t i = 8; i + sizeof SIG - 1 <= k && !s; ++i)
        if (b[i] == 'E' && memcmp(b + i, SIG, sizeof SIG - 1) == 0) s = i;
    if (!s || s < 0x15 || b[s - 0x15] != 0xE9) goto out;
    N->E = le32(b + s - 4);
    unsigned char oh[16];
    if (N->E < s || sr_rd(c, N->E, oh, 16) != VG_OK || le32(oh) != MAGIC_) goto out;
    N->ns = le32(oh + 4);
    N->rs = le32(oh + 12);
    if (N->ns == 0 || N->ns > MAX_NS) goto out;
    for (uint32_t i = 0; i < N->ns; ++i) {
        unsigned char e[8], sh[40];
        if (sr_rd(c, N->E + 16 + 8ull * i, e, 8) != VG_OK) goto out;
        N->sec[i] = le32(e);
        if (N->sec[i] >= nsec || sr_rd(c, pe + 24 + opt + 40ull * N->sec[i], sh, 40) != VG_OK) goto out;
        memcpy(N->name[i], sh, 8);
        for (int j = 0; j < 8; ++j) {
            unsigned char ch = (unsigned char)N->name[i][j];
            if (ch == 0) break;
            if (ch < 0x21 || ch > 0x7e || ch == '/' || ch == '\\') N->name[i][j] = '_';
        }
    }
    rc = VG_OK;
out:
    free(b);
    return rc;
}

/* the blocks, one after another: cb per block (i: 0..ns; dec: its decoded bytes) */
typedef int (*block_fn)(void *u, uint32_t i, const blk *B, const unsigned char *dec);

/* v4: version 4's rule for the relocation block (there is none when the header's size is 0, else it decodes to exactly
 * that size); versions 1 to 3 always read ns + 1 blocks */
static int walk(const vg_reader *c, const neo *N, int v4, block_fn fn, void *u, uint64_t *end, char *err, size_t errlen)
{
    unsigned char *dec = NULL;
    blk *B = malloc(sizeof *B);
    size_t cap = 0;
    int rc = VG_ERR;
    if (!B) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    uint64_t at = N->E + 16 + 8ull * N->ns;
    uint32_t nb = v4 && N->rs == 0 ? N->ns : N->ns + 1;
    for (uint32_t i = 0; i < nb; ++i) {
        unsigned char h[4];
        if (sr_rd(c, at, h, 4) != VG_OK || le32(h) > SR_MAX_SEG) { sr_seterr(err, errlen, WHO ": block %u is past the end or too big", i); goto out; }
        if (v4 && i == N->ns && le32(h) != N->rs) { sr_seterr(err, errlen, WHO ": the relocation block decodes to %u bytes, the header says %u", le32(h), N->rs); goto out; }
        size_t need = le32(h) ? le32(h) : 1;
        if (need > cap) { free(dec); cap = need; dec = malloc(cap); if (!dec) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; } }
        if (block_read(c, at, c->size, B, dec) != VG_OK) { sr_seterr(err, errlen, WHO ": block %u does not decode", i); goto out; }
        if (fn(u, i, B, dec)) goto out;
        at += B->len;
    }
    *end = at;
    rc = VG_OK;
out:
    free(dec); free(B);
    return rc;
}

/* ---- the generator ----------------------------------------------------------------------------------------------- */

static void *g_new(const unsigned char *head, size_t head_n, char *err, size_t errlen)
{
    (void)head;
    if (head_n) { sr_seterr(err, errlen, WHO ": the record's head does not read"); return NULL; }
    return (void *)1;
}
static void g_free(void *s) { (void)s; }
static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    int ok = s->kind == K_HUFF ? s->r_n >= 1 + 2 * 2 + 4 && s->r_n <= 1 + 4 * 255 + 4 && s->n >= 8 && s->c_n <= SR_MAX_SEG
           : s->kind == K_FILL ? s->r_n == 4 && s->n == 8 && s->c_n <= SR_MAX_SEG : 0;
    if (!ok) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}
static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (s->kind == K_FILL) {
        st32(out, (uint32_t)s->c_n);
        memcpy(out + 4, rec, 4);
        if ((rec[0] & 255) != 0) { sr_seterr(err, errlen, WHO ": a fill block with a tree"); return VG_ERR; }
        return VG_OK;
    }
    tree *T = malloc(sizeof *T);
    if (!T) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    T->t = rec[0];
    if (s->r_n != 1 + 4ull * T->t + 4) { free(T); sr_seterr(err, errlen, WHO ": a tree of the wrong size"); return VG_ERR; }
    for (uint32_t k = 0; k < T->t; ++k) { T->e[k][0] = (uint16_t)(rec[1 + 4 * k] | rec[2 + 4 * k] << 8); T->e[k][1] = (uint16_t)(rec[3 + 4 * k] | rec[4 + 4 * k] << 8); }
    size_t len = 0;
    int r = huff_make(content, (size_t)s->c_n, T, le32(rec + 1 + 4 * T->t), out, (size_t)s->n, &len);
    free(T);
    if (r != VG_OK || len != s->n) { sr_seterr(err, errlen, WHO ": the block is not made again"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'N', 'E', 'O', 'L', '0', '1' }, 2, gen, g_new, g_free, g_check };

/* ---- list ---------------------------------------------------------------------------------------------------------- */

typedef struct lst { sr_list *l; const neo *N; uint64_t cat; char *err; size_t errlen; } lst;

static int l_block(void *u, uint32_t i, const blk *B, const unsigned char *dec)
{
    (void)dec;
    lst *L = u;
    char nm[48];
    if (i < L->N->ns) snprintf(nm, sizeof nm, "section%u%s", L->N->sec[i], L->N->name[i]);
    else snprintf(nm, sizeof nm, "relocations.bin");
    if (sr_list_add(L->l, (const unsigned char *)nm, strlen(nm), L->cat, B->n, L->err, L->errlen) != VG_OK) return 1;
    L->cat += B->n;
    return 0;
}

static int neolite_list_v(const vg_reader *c, int v4, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    neo *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    lst L = { NULL, N, 0, err, errlen };
    if (read_neo(c, N) != VG_OK) { sr_seterr(err, errlen, WHO ": not a program packed by EXE/DLL Compression (NeoLite 1997)"); goto out; }
    if (!(L.l = sr_list_new())) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_list_add(L.l, (const unsigned char *)"stub.exe", 8, 0, N->E, err, errlen) != VG_OK) goto out;
    L.cat = N->E;
    uint64_t end;
    if (walk(c, N, v4, l_block, &L, &end, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
out:
    sr_list_free(L.l);
    free(N);
    return rc;
}

static int neolite_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return neolite_list_v(c, 0, fn, user, err, errlen); }

/* ---- decode -------------------------------------------------------------------------------------------------------- */

typedef struct dst { sr_build *b; const vg_reader *c; unsigned char *orig, *rec; char *err; size_t errlen; } dst;

static int d_block(void *u, uint32_t i, const blk *B, const unsigned char *dec)
{
    (void)i;
    dst *D = u;
    if (B->len > SR_MAX_SEG) { sr_seterr(D->err, D->errlen, WHO ": a block of more than %u bytes", SR_MAX_SEG); return 1; }
    unsigned char *o = realloc(D->orig, (size_t)B->len);
    if (!o) { sr_seterr(D->err, D->errlen, WHO ": out of memory"); return 1; }
    D->orig = o;
    if (sr_rd(D->c, B->at, D->orig, (size_t)B->len) != VG_OK) { sr_seterr(D->err, D->errlen, WHO ": a block does not read"); return 1; }
    uint32_t kind;
    size_t rn;
    if (B->fill) { kind = K_FILL; memcpy(D->rec, D->orig + 4, 4); rn = 4; }
    else {
        kind = K_HUFF;
        D->rec[0] = (unsigned char)B->T.t;
        for (uint32_t k = 0; k < B->T.t; ++k) {
            D->rec[1 + 4 * k] = (unsigned char)B->T.e[k][0]; D->rec[2 + 4 * k] = (unsigned char)(B->T.e[k][0] >> 8);
            D->rec[3 + 4 * k] = (unsigned char)B->T.e[k][1]; D->rec[4 + 4 * k] = (unsigned char)(B->T.e[k][1] >> 8);
        }
        st32(D->rec + 1 + 4 * B->T.t, B->last);
        rn = 1 + 4 * (size_t)B->T.t + 4;
    }
    int r = sr_check(D->b, sr_build_count(D->b), kind, 0, D->orig, B->len, dec, B->n, D->rec, rn, D->err, D->errlen);
    if (r < 0) return 1;
    if (r) return sr_put(D->b, kind, 0, B->len, dec, B->n, D->rec, rn, D->err, D->errlen) != VG_OK;
    return sr_keep(D->b, D->orig, B->len, dec, B->n, D->err, D->errlen) != VG_OK;
}

static int neolite_decode_v(const vg_reader *c, int v4, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    neo *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    dst D = { NULL, c, NULL, malloc(1 + 4 * 256 + 4), err, errlen };
    int rc = VG_ERR;
    if (read_neo(c, N) != VG_OK) { sr_seterr(err, errlen, WHO ": not a program packed by EXE/DLL Compression (NeoLite 1997)"); goto out; }
    if (!D.rec || !(D.b = sr_build_new(&SP, content, record, NULL, 0, err, errlen))) { if (!D.rec) sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_stored(D.b, c, 0, N->E, err, errlen) != VG_OK) goto out;
    if (sr_raw(D.b, c, N->E, 16 + 8ull * N->ns, err, errlen) != VG_OK) goto out;
    uint64_t end;
    if (walk(c, N, v4, d_block, &D, &end, err, errlen) != VG_OK) goto out;
    if (end < c->size && sr_raw(D.b, c, end, c->size - end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(D.b, c->size, err, errlen);
out:
    sr_build_free(D.b);
    free(D.orig); free(D.rec); free(N);
    return rc;
}

static int neolite_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return neolite_decode_v(c, 0, content, record, err, errlen); }

static int neolite_recognise(const vg_reader *c)
{
    neo *N = malloc(sizeof *N);
    if (!N) return 0;
    int ok = read_neo(c, N) == VG_OK;
    free(N);
    return ok;
}

static uint64_t neolite_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *neolite_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int neolite_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void neolite_encoder_close(void *e) { sr_enc_close(e); }

const vg_plugin vg_plugin_neolite = {
    VG_PLUGIN_ABI, "NEOLITE", 1,
    "Windows programs packed by Lee Hasiuk's EXE/DLL Compression (1997, NeoLite's core: MechWarrior 2's anet2.dll and "
    "netshell.dll): the stub and every section Huffman-decoded, made again from their trees",
    neolite_recognise, neolite_list, neolite_decode, neolite_encoded_size, neolite_encoder_open, neolite_encode, neolite_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

/* ====================================================================================================================
 * VERSION 2: as version 1 (its files decode to the same content and record, layout NEOLITE/1), and NeoLite 2.x
 * ("ExeLock Executable File Protector, (c) 1998-2001 StratusBurg, portions (c) 1997-2001 Lee Hasiuk": no licence, date or
 * key check in its stub, an executable compressor; RollerCoaster Tycoon's RCT.EXE and RollerCoaster Tycoon 2's RCT2.EXE).
 *
 * THE FORMAT (read from the stub at its entry, RVA 0x44628a in RCT.EXE, and from the code it unpacks): a section ".neolit"
 * holds the stub; the packed sections keep raw pointers of 0. Right after .neolit's raw data, the overlay: 96 19 18 04, a
 * header of 0x54 bytes (+0x0c and +0x14: the decoded sizes of the stub's two second-stage blobs; +0x1c: the section
 * count n, at most 96), n entries of 16 bytes (the section's index in the section table, its characteristics, its
 * decoded size, its coded size), then:
 *   - the two BLOBS (the stub's second stage: its code and its tables), each 16-bit-headed blocks: h with bit 15 set is
 *     a block of NeoLite's LZ (nlz.h) in the next h & 0x7fff bytes (it may end before them), else h + 1 stored bytes;
 *     blocks follow until the blob's decoded size is reached exactly;
 *   - every section as one DEFLATE64 stream (d64.h) of exactly its coded size, decoding to exactly its decoded size;
 *   - what follows (two bytes in both real files) to the file's end.
 * Bit 5 of a section's characteristics is passed to the section decoder as a flag; the decoded bytes are what its
 * Deflate64 decoder writes (its writer copies them as they are).
 *
 * CONTENT: the stub (bytes 0 to the overlay, stored), then the two blobs' and every section's decoded bytes. MEMBERS:
 * "stub.exe", "stub.stage2.0.bin", "stub.stage2.1.bin", "section<i><name>" per section.
 * RECORD LAYOUT NEOLITE/2 (segrec.h, trailer magic "VGNEOL02", no head). Segments: SR_STORED (the stub), SR_RAW (the
 * header and table), K_BLOB (3: per block u16 h; a coded block then u32 the ops' length, its ops (nlz.h), u32 the
 * length of the bytes after its stream inside its h & 0x7fff and those bytes; a stored block nothing more) for each blob,
 * K_D64 (4: d64.h's token record) for each section, SR_RAW (what follows). A blob or section that does not decode is
 * SR_RAW (and not listed).
 * ==================================================================================================================== */
#include "d64.h"
#include "nlz.h"

enum { K_BLOB = SR_CODED, K_D64 = SR_CODED + 1 };

typedef struct neo2 {
    uint64_t E, tab;
    uint32_t ns, blob[2];
    uint32_t sec[MAX_NS], dsize[MAX_NS], csize[MAX_NS];
    char name[MAX_NS][9];
} neo2;

static int read_neo2(const vg_reader *c, neo2 *N)
{
    memset(N, 0, sizeof *N);
    unsigned char h[64], ph[24], sh[40], oh[0x54];
    if (sr_rd(c, 0, h, 64) != VG_OK || h[0] != 'M' || h[1] != 'Z') return VG_ERR;
    uint64_t pe = le32(h + 60);
    if (sr_rd(c, pe, ph, 24) != VG_OK || memcmp(ph, "PE\0\0", 4) != 0) return VG_ERR;
    uint32_t nsec = (uint32_t)ph[6] | (uint32_t)ph[7] << 8, opt = (uint32_t)ph[20] | (uint32_t)ph[21] << 8;
    if (nsec == 0 || nsec > PEH_MAX_SECTIONS) return VG_ERR;
    uint64_t st = pe + 24 + opt;
    int found = 0;
    for (uint32_t i = 0; i < nsec && !found; ++i) {
        if (sr_rd(c, st + 40ull * i, sh, 40) != VG_OK) return VG_ERR;
        if (memcmp(sh, ".neolit", 8) == 0) { N->E = (uint64_t)le32(sh + 20) + le32(sh + 16); found = 1; }
    }
    if (!found || sr_rd(c, N->E, oh, sizeof oh) != VG_OK || le32(oh) != MAGIC_) return VG_ERR;
    N->blob[0] = le32(oh + 0x0c); N->blob[1] = le32(oh + 0x14); N->ns = le32(oh + 0x1c);
    if (N->ns == 0 || N->ns > MAX_NS || N->blob[0] > SR_MAX_SEG || N->blob[1] > SR_MAX_SEG) return VG_ERR;
    N->tab = N->E + 0x54;
    for (uint32_t i = 0; i < N->ns; ++i) {
        unsigned char e[16];
        if (sr_rd(c, N->tab + 16ull * i, e, 16) != VG_OK) return VG_ERR;
        N->sec[i] = le32(e); N->dsize[i] = le32(e + 8); N->csize[i] = le32(e + 12);
        if (N->sec[i] >= nsec || N->dsize[i] > SR_MAX_SEG || N->csize[i] > SR_MAX_SEG || sr_rd(c, st + 40ull * N->sec[i], sh, 40) != VG_OK) return VG_ERR;
        memcpy(N->name[i], sh, 8);
        for (int j = 0; j < 8; ++j) {
            unsigned char ch = (unsigned char)N->name[i][j];
            if (ch == 0) break;
            if (ch < 0x21 || ch > 0x7e || ch == '/' || ch == '\\') N->name[i][j] = '_';
        }
    }
    return VG_OK;
}

/* a growing buffer */
typedef struct gbuf { unsigned char *p; size_t n, cap; int oom; } gbuf;
static void gput(gbuf *b, const void *d, size_t n)
{
    if (b->oom || !n) return;
    if (b->n + n > b->cap) {
        size_t c = b->cap ? b->cap * 2 : 4096;
        while (c < b->n + n) c *= 2;
        unsigned char *q = realloc(b->p, c);
        if (!q) { b->oom = 1; return; }
        b->p = q; b->cap = c;
    }
    memcpy(b->p + b->n, d, n); b->n += n;
}
static void gput32(gbuf *b, uint32_t v) { unsigned char t[4]; st32(t, v); gput(b, t, 4); }

/* a blob at `at`: its coded length (*len), decoded bytes (dec, `size` of them) and record. VG_OK or VG_ERR. */
static int blob_read(const vg_reader *c, uint64_t at, uint32_t size, uint64_t *len, gbuf *dec, gbuf *rec)
{
    unsigned char *bb = malloc(NLZ_MAX_IN), *out = malloc(NLZ_MAX_OUT), *ops = malloc(NLZ_MAX_IN);
    int rc = VG_ERR;
    uint64_t p = at;
    if (!bb || !out || !ops) goto done;
    while (dec->n < size) {
        unsigned char hb[2];
        if (sr_rd(c, p, hb, 2) != VG_OK) goto done;
        unsigned h = (unsigned)hb[0] | (unsigned)hb[1] << 8;
        p += 2;
        gput(rec, hb, 2);
        if (h & 0x8000) {
            size_t n = h & 0x7fff, outn, used, opsn;
            if (sr_rd(c, p, bb, n) != VG_OK || nlz_decode(bb, n, out, &outn, &used, ops, &opsn) != 0) goto done;
            gput32(rec, (uint32_t)opsn); gput(rec, ops, opsn);
            gput32(rec, (uint32_t)(n - used)); gput(rec, bb + used, n - used);
            gput(dec, out, outn);
            p += n;
        } else {
            size_t n = (size_t)h + 1;
            if (sr_rd(c, p, bb, n) != VG_OK) goto done;
            gput(dec, bb, n);
            p += n;
        }
        if (dec->oom || rec->oom || dec->n > size) goto done;
    }
    *len = p - at;
    rc = VG_OK;
done:
    free(bb); free(out); free(ops);
    return rc;
}

/* a blob again from its decoded bytes and record, into out (exactly n bytes) */
static int blob_make(const unsigned char *dec, size_t decn, const unsigned char *rec, size_t recn, unsigned char *out, size_t n)
{
    size_t r = 0, d = 0, o = 0;
    while (r < recn) {
        if (recn - r < 2 || n - o < 2) return VG_ERR;
        unsigned h = (unsigned)rec[r] | (unsigned)rec[r + 1] << 8;
        memcpy(out + o, rec + r, 2); r += 2; o += 2;
        if (h & 0x8000) {
            size_t len = h & 0x7fff;
            if (recn - r < 4) return VG_ERR;
            size_t opsn = le32(rec + r); r += 4;
            if (opsn > recn - r || len > n - o) return VG_ERR;
            size_t made, used;
            if (nlz_encode(dec + d, decn - d, rec + r, opsn, out + o, len, &made, &used) != 0) return VG_ERR;
            r += opsn; d += used; o += made;
            if (recn - r < 4) return VG_ERR;
            size_t tn = le32(rec + r); r += 4;
            if (tn > recn - r || made + tn != len) return VG_ERR;
            memcpy(out + o, rec + r, tn); r += tn; o += tn;
        } else {
            size_t len = (size_t)h + 1;
            if (len > decn - d || len > n - o) return VG_ERR;
            memcpy(out + o, dec + d, len); d += len; o += len;
        }
    }
    return o == n && d == decn ? VG_OK : VG_ERR;
}

static int g2_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind != K_BLOB && s->kind != K_D64) || s->c_n > SR_MAX_SEG || s->r_n > SR_MAX_SEG) {
        sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (s->kind == K_BLOB) {
        if (blob_make(content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n) != VG_OK) { sr_seterr(err, errlen, WHO ": a blob is not made again"); return VG_ERR; }
        return VG_OK;
    }
    size_t made;
    if (d64_encode(content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n, &made) != D64_OK || made != s->n) {
        sr_seterr(err, errlen, WHO ": a Deflate64 stream is not made again");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP2 = { WHO, { 'V', 'G', 'N', 'E', 'O', 'L', '0', '2' }, 2, gen2, g_new, g_free, g2_check };

/* the walk: one callback per piece (kind: K_BLOB or K_D64; ok: it decoded; dec/rec its decoded bytes and record) */
typedef int (*piece_fn)(void *u, int kind, uint32_t i, uint64_t at, uint64_t len, int ok, const gbuf *dec, const gbuf *rec);

static int walk2(const vg_reader *c, const neo2 *N, piece_fn fn, void *u, uint64_t *end, char *err, size_t errlen)
{
    gbuf dec = { 0 }, rec = { 0 };
    unsigned char *in = NULL;
    int rc = VG_ERR;
    uint64_t at = N->tab + 16ull * N->ns;
    for (int b = 0; b < 2; ++b) {
        uint64_t len = 0;
        dec.n = rec.n = 0;
        if (blob_read(c, at, N->blob[b], &len, &dec, &rec) != VG_OK) { sr_seterr(err, errlen, WHO ": the stub's blob %d does not decode", b); goto out; }
        if (fn(u, K_BLOB, (uint32_t)b, at, len, 1, &dec, &rec)) goto out;
        at += len;
    }
    for (uint32_t i = 0; i < N->ns; ++i) {
        uint64_t n = N->csize[i];
        if (at > c->size || n > c->size - at) { sr_seterr(err, errlen, WHO ": section %u runs past the end", i); goto out; }
        free(in);
        in = malloc(n ? (size_t)n : 1);
        dec.n = rec.n = 0;
        size_t rb = d64_record_bound((size_t)n);
        if (!in || sr_rd(c, at, in, (size_t)n) != VG_OK) { sr_seterr(err, errlen, WHO ": out of memory or a read"); goto out; }
        if (dec.cap < N->dsize[i] + 1u) { unsigned char *q = realloc(dec.p, N->dsize[i] + 1u); if (!q) goto out; dec.p = q; dec.cap = N->dsize[i] + 1u; }
        if (rec.cap < rb) { unsigned char *q = realloc(rec.p, rb); if (!q) goto out; rec.p = q; rec.cap = rb; }
        size_t used = 0, outn = 0, recn = 0;
        int ok = d64_decode(in, (size_t)n, &used, dec.p, N->dsize[i] + 1u, &outn, rec.p, rb, &recn) == D64_OK && used == n && outn == N->dsize[i];
        dec.n = ok ? outn : 0; rec.n = ok ? recn : 0;
        if (fn(u, K_D64, i, at, n, ok, &dec, &rec)) goto out;
        at += n;
    }
    *end = at;
    rc = VG_OK;
out:
    free(dec.p); free(rec.p); free(in);
    return rc;
}

typedef struct lst2 { sr_list *l; const neo2 *N; uint64_t cat; char *err; size_t errlen; } lst2;
static int l2_piece(void *u, int kind, uint32_t i, uint64_t at, uint64_t len, int ok, const gbuf *dec, const gbuf *rec)
{
    (void)at; (void)len; (void)rec;
    lst2 *L = u;
    if (!ok) return 0;
    char nm[48];
    if (kind == K_BLOB) snprintf(nm, sizeof nm, "stub.stage2.%u.bin", i);
    else snprintf(nm, sizeof nm, "section%u%s", L->N->sec[i], L->N->name[i]);
    if (sr_list_add(L->l, (const unsigned char *)nm, strlen(nm), L->cat, dec->n, L->err, L->errlen) != VG_OK) return 1;
    L->cat += dec->n;
    return 0;
}

static int neolite2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    neo2 *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (read_neo2(c, N) != VG_OK) { free(N); return neolite_list(c, fn, user, err, errlen); }
    int rc = VG_ERR;
    lst2 L = { sr_list_new(), N, N->E, err, errlen };
    if (!L.l) { sr_seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (sr_list_add(L.l, (const unsigned char *)"stub.exe", 8, 0, N->E, err, errlen) != VG_OK) goto out;
    uint64_t end;
    if (walk2(c, N, l2_piece, &L, &end, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
out:
    sr_list_free(L.l);
    free(N);
    return rc;
}

typedef struct dst2 { sr_build *b; const vg_reader *c; unsigned char *orig; char *err; size_t errlen; } dst2;
static int d2_piece(void *u, int kind, uint32_t i, uint64_t at, uint64_t len, int ok, const gbuf *dec, const gbuf *rec)
{
    (void)i;
    dst2 *D = u;
    if (ok && len <= SR_MAX_SEG) {
        unsigned char *o = realloc(D->orig, len ? (size_t)len : 1);
        if (!o) { sr_seterr(D->err, D->errlen, WHO ": out of memory"); return 1; }
        D->orig = o;
        if (sr_rd(D->c, at, D->orig, (size_t)len) != VG_OK) { sr_seterr(D->err, D->errlen, WHO ": a piece does not read"); return 1; }
        int r = sr_check(D->b, sr_build_count(D->b), (uint32_t)kind, 0, D->orig, len, dec->p, dec->n, rec->p, rec->n, D->err, D->errlen);
        if (r < 0) return 1;
        if (r) return sr_put(D->b, (uint32_t)kind, 0, len, dec->p, dec->n, rec->p, rec->n, D->err, D->errlen) != VG_OK;
        return sr_keep(D->b, D->orig, len, dec->p, dec->n, D->err, D->errlen) != VG_OK;
    }
    return sr_raw(D->b, D->c, at, len, D->err, D->errlen) != VG_OK;
}

static int neolite2_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    neo2 *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (read_neo2(c, N) != VG_OK) { free(N); return neolite_decode(c, content, record, err, errlen); }
    dst2 D = { sr_build_new(&SP2, content, record, NULL, 0, err, errlen), c, NULL, err, errlen };
    int rc = VG_ERR;
    if (!D.b) goto out;
    if (sr_stored(D.b, c, 0, N->E, err, errlen) != VG_OK) goto out;
    if (sr_raw(D.b, c, N->E, 0x54 + 16ull * N->ns, err, errlen) != VG_OK) goto out;
    uint64_t end;
    if (walk2(c, N, d2_piece, &D, &end, err, errlen) != VG_OK) goto out;
    if (end < c->size && sr_raw(D.b, c, end, c->size - end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(D.b, c->size, err, errlen);
out:
    sr_build_free(D.b);
    free(D.orig); free(N);
    return rc;
}

static int neolite2_recognise(const vg_reader *c)
{
    neo2 *N = malloc(sizeof *N);
    if (!N) return 0;
    int ok = read_neo2(c, N) == VG_OK;
    free(N);
    return ok || neolite_recognise(c);
}

/* ==================================================================================================================
 * VERSION 3 lists and decodes as version 2, and keeps a section's Deflate64 stream by the MODEL of NeoLite 2's encoder
 * (d64m.h: its tokens predicted, the record its blocks' own bits and the tokens the model gets wrong) when that makes it
 * again and its record is the smaller, else by its tokens as version 2 does. RECORD LAYOUT NEOLITE/3 (magic "VGNEOL03"): version 2's segments, and
 * K_D64M (5: d64m.h's record). A version 1 program's record stays NEOLITE/1. RollerCoaster Tycoon's sections: records
 * 2 to 10 per cent of their streams (version 2: about 65).
 * ==================================================================================================================== */
#include "d64m.h"

enum { K_D64M = SR_CODED + 2 };

static int g3_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_D64M) {
        if (s->c_n > SR_MAX_SEG || s->r_n > SR_MAX_SEG) { sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind"); return VG_ERR; }
        return VG_OK;
    }
    return g2_check(s, err, errlen);
}
static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    if (s->kind != K_D64M) return gen2(state, src, i, s, content, rec, out, err, errlen);
    if (d64m_encode(content, (size_t)s->c_n, rec, (size_t)s->r_n, out, (size_t)s->n) != 0) {
        sr_seterr(err, errlen, WHO ": a Deflate64 stream is not made again by its model");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP3 = { WHO, { 'V', 'G', 'N', 'E', 'O', 'L', '0', '3' }, 3, gen3, g_new, g_free, g3_check };

static int d3_piece(void *u, int kind, uint32_t i, uint64_t at, uint64_t len, int ok, const gbuf *dec, const gbuf *rec)
{
    dst2 *D = u;
    if (kind == K_D64 && ok && len <= SR_MAX_SEG) {
        unsigned char *o = realloc(D->orig, len ? (size_t)len : 1);
        if (!o) { sr_seterr(D->err, D->errlen, WHO ": out of memory"); return 1; }
        D->orig = o;
        if (sr_rd(D->c, at, D->orig, (size_t)len) != VG_OK) { sr_seterr(D->err, D->errlen, WHO ": a piece does not read"); return 1; }
        unsigned char *mo = malloc(dec->n + 1), *mr = NULL;
        size_t used = 0, on = 0, mn = 0;
        int r = 0;
        if (mo && d64m_decode(D->orig, (size_t)len, &used, mo, dec->n + 1, &on, &mr, &mn) == 0 && used == len && on == dec->n &&
            memcmp(mo, dec->p, on) == 0 && mn < rec->n) {   /* (the model's record when it is the smaller) */
            r = sr_check(D->b, sr_build_count(D->b), K_D64M, 0, D->orig, len, dec->p, dec->n, mr, mn, D->err, D->errlen);
            if (r > 0) r = sr_put(D->b, K_D64M, 0, len, dec->p, dec->n, mr, mn, D->err, D->errlen) == VG_OK ? 1 : -1;
        }
        free(mo); free(mr);
        if (r < 0) return 1;
        if (r) return 0;
    }
    return d2_piece(u, kind, i, at, len, ok, dec, rec);
}

static int neolite3_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (err && errlen) err[0] = 0;
    neo2 *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (read_neo2(c, N) != VG_OK) { free(N); return neolite_decode(c, content, record, err, errlen); }
    dst2 D = { sr_build_new(&SP3, content, record, NULL, 0, err, errlen), c, NULL, err, errlen };
    int rc = VG_ERR;
    if (!D.b) goto out;
    if (sr_stored(D.b, c, 0, N->E, err, errlen) != VG_OK) goto out;
    if (sr_raw(D.b, c, N->E, 0x54 + 16ull * N->ns, err, errlen) != VG_OK) goto out;
    uint64_t end;
    if (walk2(c, N, d3_piece, &D, &end, err, errlen) != VG_OK) goto out;
    if (end < c->size && sr_raw(D.b, c, end, c->size - end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(D.b, c->size, err, errlen);
out:
    sr_build_free(D.b);
    free(D.orig); free(N);
    return rc;
}

/* a record of any layout: its trailer's magic says which */
static const sr_plugin *which(const vg_reader *record)
{
    unsigned char m[8];
    if (record->size < SR_TRAILER || sr_rd(record, record->size - SR_TRAILER, m, 8) != VG_OK) return &SP2;
    return memcmp(m, SP.magic, 8) == 0 ? &SP : &SP2;
}
/* version 3: its own layout too */
static const sr_plugin *which3(const vg_reader *record)
{
    unsigned char m[8];
    if (record->size >= SR_TRAILER && sr_rd(record, record->size - SR_TRAILER, m, 8) == VG_OK && memcmp(m, SP3.magic, 8) == 0) return &SP3;
    return which(record);
}
static uint64_t neolite3_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(which3(record), content, record, err, errlen); }
static void *neolite3_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(which3(record), content, record, err, errlen); }
static uint64_t neolite2_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(which(record), content, record, err, errlen); }
static void *neolite2_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(which(record), content, record, err, errlen); }

const vg_plugin vg_plugin_neolite2 = {
    VG_PLUGIN_ABI, "NEOLITE", 2,
    "Windows programs packed by NeoLite: as version 1, and NeoLite 2.x (StratusBurg's ExeLock core: RollerCoaster Tycoon 1 "
    "and 2): the stub's second stage (NeoLite's LZ, kept as ops) and every section (Deflate64, kept as tokens)",
    neolite2_recognise, neolite2_list, neolite2_decode, neolite2_encoded_size, neolite2_encoder_open, neolite_encode, neolite_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

const vg_plugin vg_plugin_neolite3 = {
    VG_PLUGIN_ABI, "NEOLITE", 3,
    "Windows programs packed by NeoLite: as version 2, every section's Deflate64 made again by a model of NeoLite 2's own "
    "encoder (d64m: its blocks' tables and the few tokens it gets wrong)",
    neolite2_recognise, neolite2_list, neolite3_decode, neolite3_encoded_size, neolite3_encoder_open, neolite_encode, neolite_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};

/* ====================================================================================================================
 * VERSION 4 lists, decodes and closes as version 3, and reads the relocation block of an EXE/DLL Compression (version 1)
 * program the way its stub does. The overlay header's u32 at +12 is the relocation stream's decoded size: the stub
 * allocates exactly that and decodes the block only when the module was loaded away from its preferred base. A packed
 * EXE (always loaded at its base) has 0 there and NO relocation block: its file ends with the last section's block
 * (MechWarrior 2's Mw2win.exe and netmech.exe, Mercenaries' mercswin.exe and mercnet.exe). Versions 1 to 3 always read
 * a relocation block and so refuse those programs ("block 3 is past the end"). Version 4: when the size is 0 there is
 * no block and no "relocations.bin"; else the block must decode to exactly that size (it does in all five real DLLs).
 * The record layouts are unchanged (NEOLITE/1, NEOLITE/2, NEOLITE/3): a record holds its segments, not the block count.
 * ==================================================================================================================== */

static int neolite4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    neo2 *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int two = read_neo2(c, N) == VG_OK;
    free(N);
    return two ? neolite2_list(c, fn, user, err, errlen) : neolite_list_v(c, 1, fn, user, err, errlen);
}

static int neolite4_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    neo2 *N = malloc(sizeof *N);
    if (!N) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    int two = read_neo2(c, N) == VG_OK;
    free(N);
    if (err && errlen) err[0] = 0;
    return two ? neolite3_decode(c, content, record, err, errlen) : neolite_decode_v(c, 1, content, record, err, errlen);
}

const vg_plugin vg_plugin_neolite4 = {
    VG_PLUGIN_ABI, "NEOLITE", 4,
    "Windows programs packed by NeoLite: as version 3, and EXE/DLL Compression programs with no relocation block (the "
    "header's relocation size 0: MechWarrior 2's and Mercenaries' packed EXEs)",
    neolite2_recognise, neolite4_list, neolite4_decode, neolite3_encoded_size, neolite3_encoder_open, neolite_encode, neolite_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
