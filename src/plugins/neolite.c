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
 * relocation stream (NeoLite's own coding of the base relocations, program data). A block: u32 n, the decoded size; then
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
    /* depth-first from the root, each node at most once (a cycle or a shared node is refused) */
    unsigned char seen[256] = { 0 }, path[256];
    uint32_t stack_node[256];
    int stack_bit[256], depth = 0;
    stack_node[0] = T->t - 1; stack_bit[0] = 0; seen[T->t - 1] = 1;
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
            if (c >= T->t || seen[c] || depth + 1 >= 255) return VG_ERR;
            seen[c] = 1;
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

static int walk(const vg_reader *c, const neo *N, block_fn fn, void *u, uint64_t *end, char *err, size_t errlen)
{
    unsigned char *dec = NULL;
    blk *B = malloc(sizeof *B);
    size_t cap = 0;
    int rc = VG_ERR;
    if (!B) { sr_seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    uint64_t at = N->E + 16 + 8ull * N->ns;
    for (uint32_t i = 0; i <= N->ns; ++i) {
        unsigned char h[4];
        if (sr_rd(c, at, h, 4) != VG_OK || le32(h) > SR_MAX_SEG) { sr_seterr(err, errlen, WHO ": block %u is past the end or too big", i); goto out; }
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

static int neolite_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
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
    if (walk(c, N, l_block, &L, &end, err, errlen) == VG_OK) rc = sr_list_emit(L.l, fn, user, err, errlen);
out:
    sr_list_free(L.l);
    free(N);
    return rc;
}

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

static int neolite_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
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
    if (walk(c, N, d_block, &D, &end, err, errlen) != VG_OK) goto out;
    if (end < c->size && sr_raw(D.b, c, end, c->size - end, err, errlen) != VG_OK) goto out;
    rc = sr_finish(D.b, c->size, err, errlen);
out:
    sr_build_free(D.b);
    free(D.orig); free(D.rec); free(N);
    return rc;
}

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
