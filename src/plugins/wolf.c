/* wolf.c - three format plugins, version 1 each (vgplugin.h), for the data files of id Software's Wolfenstein 3D
 * engine (Wolfenstein 3D .WL6/.WL1, Spear of Destiny .SOD and its mission packs):
 *
 *   WOLFVGA    VGAGRAPH: the graphics chunks, each Huffman-compressed; side inputs VGAHEAD then VGADICT. Coded, over
 *              the shared engine xseg.h.
 *   WOLFVSWAP  VSWAP: the page file of walls, sprites and digitised sounds. Listed only, no side inputs.
 *   WOLFAUD    AUDIOT: the sound and music chunks; side input AUDIOHED. Listed only.
 *
 * VGAGRAPH, as id's CA_CacheGrChunk reads it. VGAHEAD (side 1) holds a 3-byte little-endian offset per chunk and one
 * more, the end (0xFFFFFF: a chunk the build left out, which has no bytes); a chunk runs from its offset to the next
 * offset that is not 0xFFFFFF. VGADICT (side 2) is the Huffman tree: 255 nodes of two 16-bit little-endian children
 * (below 256 a byte, else node child - 256), node 254 the root. A chunk is its decoded size (32-bit little-endian) and
 * then its bytes' codes, bits taken from each byte's lowest bit up; the tile chunk (one per game: 8x8 tiles) has no
 * size before its codes, its size being the game's constant. The compressor wrote whole bytes and sometimes a few more
 * after the codes' last byte (Wolfenstein 3D 1.4: 21 of 149 chunks, 1 or 4 more bytes).
 * MEMBERS: every chunk with bytes, named by its number in four digits ("0003"), its bytes the decoded ones. A chunk
 * with no size before it (its first 4 bytes are not a size its codes give) decodes to its codes up to the first one
 * that ends in its last byte (the bits after it are the compressor's padding).
 * The codec makes a chunk again from the tree: its size (when it had one), its bytes' codes, then the bytes from the
 * codes' last partial byte on kept as they were (a byte or so: the pad bits and anything the compressor left after).
 * RECORD LAYOUT WOLFVGA/1 = xseg.h's XSEG/1 with magic "VGWOLFV1"; a chunk's parameters: a byte (0: a size before its
 * codes, 1: none), then the kept bytes. The side inputs are never copied into the record.
 * Recognised: never by its bytes alone (VGAGRAPH has no signature); the converter names it with its sides.
 *
 * VSWAP, as id's PM_Startup reads it: the number of chunks, the first sprite's and the first sound's (16-bit
 * little-endian each), a 32-bit offset per chunk (0: no bytes), a 16-bit length per chunk, then the pages.
 * MEMBERS: "walls/NNNN", "sprites/NNNN", "sounds/NNNN" (numbers within each part, four digits), each one range of the
 * file. Recognised: a header that fits, walls first (at least one), the sounds' list last, every chunk inside the file
 * and none overlapping, and the last page ending at the file's end.
 *
 * AUDIOT, as id's CA_CacheAudioChunk reads it: AUDIOHED (the side) holds 32-bit little-endian offsets, one per chunk
 * and the end; a chunk runs to the next offset. MEMBERS: every chunk with bytes, "NNNN", one range of the file.
 * Recognised: never by its bytes alone (no signature).
 */
#include "xseg.h"
#include "arcnames.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char MAGIC[8] = { 'V', 'G', 'W', 'O', 'L', 'F', 'V', '1' };
#define WHO "wolfvga"
#define WOLF_CHUNK_MAX (16u << 20)
#define VGAHEAD_MAX (3u * 65536u)
#define AUDIOHED_MAX (4u * 65536u)

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}
static int rd(const vg_reader *r, uint64_t at, void *buf, size_t n)
{
    if (at > r->size || n > r->size - at) return VG_ERR;
    return n ? r->read(r->ctx, at, buf, n) : VG_OK;
}
static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le24(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; }
static uint32_t le32(const unsigned char *p) { return le24(p) | (uint32_t)p[3] << 24; }

/* ---- id's Huffman codes ------------------------------------------------------------------------------------------ */

typedef struct huff {
    uint16_t node[255][2];
    unsigned char len[256];        /* a byte's code length in bits (0: the tree has no leaf for it) */
    unsigned char code[256][32];   /* its bits, in order, packed lowest bit first */
} huff;

static int huff_walk(huff *h, unsigned n, unsigned char *path, unsigned depth, unsigned *seen)
{
    if (++*seen > 255 || depth >= 255) return VG_ERR;   /* (a tree of 255 nodes: a loop is refused) */
    for (unsigned b = 0; b < 2; ++b) {
        const unsigned v = h->node[n][b];
        if (b) path[depth >> 3] |= (unsigned char)(1u << (depth & 7));
        else path[depth >> 3] &= (unsigned char)~(1u << (depth & 7));
        if (v < 256) {
            if (!h->len[v]) {
                h->len[v] = (unsigned char)(depth + 1);
                memcpy(h->code[v], path, 32);
            }
        } else {
            if (v - 256 >= 255 || huff_walk(h, v - 256, path, depth + 1, seen) != VG_OK) return VG_ERR;
        }
    }
    return VG_OK;
}

static huff *huff_load(const vg_reader *dict, char *err, size_t errlen)
{
    unsigned char d[1020];
    if (dict->size != 1020 && dict->size != 1024) { seterr(err, errlen, WHO ": a dictionary of %llu bytes (VGADICT: 1024)", (unsigned long long)dict->size); return NULL; }
    if (rd(dict, 0, d, 1020) != VG_OK) { seterr(err, errlen, WHO ": the dictionary does not read"); return NULL; }
    huff *h = calloc(1, sizeof *h);
    if (!h) { seterr(err, errlen, WHO ": out of memory"); return NULL; }
    for (unsigned i = 0; i < 255; ++i) { h->node[i][0] = (uint16_t)le16(d + 4 * i); h->node[i][1] = (uint16_t)le16(d + 4 * i + 2); }
    unsigned char path[32] = { 0 };
    unsigned seen = 0;
    if (huff_walk(h, 254, path, 0, &seen) != VG_OK) { free(h); seterr(err, errlen, WHO ": the dictionary is not a tree"); return NULL; }
    return h;
}

/* codes of src[0, n) bits: how many whole symbols, up to `want`; with want UINT64_MAX, up to the first symbol whose
 * code ends in the last byte (the bits after it are padding: a code they would make is not counted) */
static uint64_t huff_count(const huff *h, const unsigned char *src, uint64_t n, uint64_t want)
{
    uint64_t got = 0, bits = n * 8;
    unsigned node = 254;
    for (uint64_t i = 0; i < bits && got < want; ++i) {
        const unsigned v = h->node[node][(src[i >> 3] >> (i & 7)) & 1];
        if (v < 256) {
            ++got;
            node = 254;
            if (want == UINT64_MAX && i + 1 > bits - 8) return got;
        }
        else if (v - 256 < 255) node = v - 256;
        else return got;
    }
    return got;
}

/* dn symbols from src's bits into dec; VG_OK when they are all there */
static int huff_expand(const huff *h, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn)
{
    uint64_t got = 0, bits = n * 8, i = 0;
    unsigned node = 254;
    for (; i < bits && got < dn; ++i) {
        const unsigned v = h->node[node][(src[i >> 3] >> (i & 7)) & 1];
        if (v < 256) { dec[got++] = (unsigned char)v; node = 254; }
        else if (v - 256 < 255) node = v - 256;
        else return VG_ERR;
    }
    return got == dn ? VG_OK : VG_ERR;
}

/* the codes of dec[0, dn): their whole bytes into out (room: cap), the bit count in *bits; VG_ERR when a byte has no
 * code or they do not fit */
static int huff_pack(const huff *h, const unsigned char *dec, uint64_t dn, unsigned char *out, uint64_t cap, uint64_t *bits)
{
    uint64_t b = 0;
    unsigned acc = 0;
    for (uint64_t i = 0; i < dn; ++i) {
        const unsigned c = dec[i], l = h->len[c];
        if (!l) return VG_ERR;
        for (unsigned k = 0; k < l; ++k) {
            acc |= (unsigned)((h->code[c][k >> 3] >> (k & 7)) & 1) << (b & 7);
            if ((++b & 7) == 0) {
                if ((b >> 3) > cap) return VG_ERR;
                out[(b >> 3) - 1] = (unsigned char)acc;
                acc = 0;
            }
        }
    }
    *bits = b;
    return VG_OK;
}

static int c_decode(void *ctx, const unsigned char *src, uint64_t n, unsigned char *dec, uint64_t dn, unsigned char **par, size_t *pn)
{
    const huff *h = ctx;
    unsigned mode = 1;
    if (n >= 4 && le32(src) == dn && huff_expand(h, src + 4, n - 4, dec, dn) == VG_OK) mode = 0;
    else if (huff_expand(h, src, n, dec, dn) != VG_OK) return VG_ERR;
    const uint64_t hd = mode ? 0 : 4;
    /* the codes' whole bytes: find their bit count by packing */
    unsigned char *tmp = malloc(n ? (size_t)n : 1);
    if (!tmp) return VG_ERR;
    uint64_t bits;
    int ok = huff_pack(h, dec, dn, tmp, n - hd, &bits) == VG_OK;
    free(tmp);
    if (!ok || (bits >> 3) > n - hd) return VG_ERR;
    const uint64_t keep = n - hd - (bits >> 3);
    *par = malloc((size_t)keep + 1);
    if (!*par) return VG_ERR;
    (*par)[0] = (unsigned char)mode;
    memcpy(*par + 1, src + hd + (bits >> 3), (size_t)keep);
    *pn = (size_t)keep + 1;
    return VG_OK;
}

static int c_make(void *ctx, const unsigned char *dec, uint64_t dn, const unsigned char *par, size_t pn, unsigned char *out, uint64_t n)
{
    const huff *h = ctx;
    if (pn < 1 || par[0] > 1) return VG_ERR;
    const uint64_t hd = par[0] ? 0 : 4;
    if (n < hd || dn > UINT32_MAX) return VG_ERR;
    if (hd) { out[0] = (unsigned char)dn; out[1] = (unsigned char)(dn >> 8); out[2] = (unsigned char)(dn >> 16); out[3] = (unsigned char)(dn >> 24); }
    uint64_t bits;
    if (huff_pack(h, dec, dn, out + hd, n - hd, &bits) != VG_OK) return VG_ERR;
    if (hd + (bits >> 3) + (pn - 1) != n) return VG_ERR;
    memcpy(out + hd + (bits >> 3), par + 1, pn - 1);
    return VG_OK;
}
static const xs_codec CODECS[2] = { { NULL, NULL }, { c_decode, c_make } };

/* ---- WOLFVGA ------------------------------------------------------------------------------------------------------- */

static int vga_parse(const vg_reader *c, const vg_reader *sides, const huff *h, xs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    const vg_reader *head = &sides[0];
    if (head->size < 6 || head->size > VGAHEAD_MAX || head->size % 3) {
        seterr(err, errlen, WHO ": a VGAHEAD of %llu bytes (3 a chunk)", (unsigned long long)head->size);
        return VG_ERR;
    }
    const size_t nh = (size_t)head->size / 3;
    unsigned char *H = malloc((size_t)head->size), *buf = NULL;
    int rc = VG_ERR;
    if (!H) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (rd(head, 0, H, (size_t)head->size) != VG_OK) { seterr(err, errlen, WHO ": VGAHEAD does not read"); goto done; }
    uint64_t prev = 0;
    for (size_t i = 0; i < nh; ++i) {
        const uint32_t o = le24(H + 3 * i);
        if (o == 0xFFFFFF) continue;
        if (o < prev || o > c->size) { seterr(err, errlen, WHO ": VGAHEAD's offsets are not in order inside VGAGRAPH"); goto done; }
        prev = o;
    }
    for (size_t i = 0; i + 1 < nh; ++i) {
        const uint32_t o = le24(H + 3 * i);
        if (o == 0xFFFFFF) continue;
        size_t j = i + 1;
        while (j < nh && le24(H + 3 * j) == 0xFFFFFF) ++j;
        if (j == nh) break;
        const uint64_t n = le24(H + 3 * j) - o;
        if (!n) continue;
        if (n > WOLF_CHUNK_MAX) { seterr(err, errlen, WHO ": a chunk of %llu bytes", (unsigned long long)n); goto done; }
        free(buf);
        buf = malloc((size_t)n);
        if (!buf) { seterr(err, errlen, WHO ": out of memory"); goto done; }
        if (rd(c, o, buf, (size_t)n) != VG_OK) { seterr(err, errlen, WHO ": a chunk does not read"); goto done; }
        uint64_t dn;
        const uint32_t L = n >= 4 ? le32(buf) : UINT32_MAX;
        if (n >= 4 && L <= WOLF_CHUNK_MAX && huff_count(h, buf + 4, n - 4, L) == L) dn = L;
        else dn = huff_count(h, buf, n, UINT64_MAX);
        char name[16];
        snprintf(name, sizeof name, "%04zu", i);
        xs_add(P, name, strlen(name), o, n, dn, 1);
    }
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto done; }
    rc = VG_OK;
done:
    free(H);
    free(buf);
    if (rc != VG_OK) xs_parse_free(P);
    return rc;
}

static void huff_free(void *h) { free(h); }

static int vga_recognise(const vg_reader *c) { (void)c; return 0; }

static int vga_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    huff *h = huff_load(&sides[1], err, errlen);
    if (!h) return VG_ERR;
    xs_parse P;
    int rc = vga_parse(c, sides, h, &P, err, errlen);
    if (rc == VG_OK) { rc = xs_list(&P, c->size, VGARC_FLAT, WHO, fn, user, err, errlen); xs_parse_free(&P); }
    free(h);
    return rc;
}
static int vga_decode(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    huff *h = huff_load(&sides[1], err, errlen);
    if (!h) return VG_ERR;
    xs_parse P;
    int rc = vga_parse(c, sides, h, &P, err, errlen);
    if (rc == VG_OK) { rc = xs_decode(c, &P, MAGIC, WHO, CODECS, 2, h, content, record, NULL, err, errlen); xs_parse_free(&P); }
    free(h);
    return rc;
}
static uint64_t vga_encoded_size(const vg_reader *c, const vg_reader *r, const vg_reader *sides, char *e, size_t el)
{
    (void)sides;
    return xs_encoded_size(MAGIC, WHO, c, r, e, el);
}
static void *vga_encoder_open(const vg_reader *c, const vg_reader *r, const vg_reader *sides, char *e, size_t el)
{
    huff *h = huff_load(&sides[1], e, el);
    if (!h) return NULL;
    return xs_encoder_open(MAGIC, WHO, CODECS, 2, h, huff_free, c, r, e, el);
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t wolfvga_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_wolfvga = {
    VG_PLUGIN_ABI, "WOLFVGA", 1,
    "Wolfenstein 3D engine VGAGRAPH (.WL6, .SOD): Huffman-coded graphics chunks; side inputs VGAHEAD, then VGADICT",
    vga_recognise, NULL, NULL, NULL, NULL, xs_encode, xs_encoder_close,
    2, vga_list, vga_decode, vga_encoded_size, vga_encoder_open,
    .record_kept = wolfvga_record_kept
};

/* ---- WOLFVSWAP ----------------------------------------------------------------------------------------------------- */

static int vswap_parse(const vg_reader *c, vgarc_entry **out, size_t *nout, char **names, char *err, size_t errlen)
{
    unsigned char h[6];
    if (c->size < 6 || rd(c, 0, h, 6) != VG_OK) { seterr(err, errlen, "wolfvswap: not a VSWAP file"); return VG_ERR; }
    const uint32_t n = le16(h), spr = le16(h + 2), snd = le16(h + 4);
    const uint64_t hl = 6 + 6ull * n;
    if (!n || !spr || spr > snd || snd >= n || hl > c->size) { seterr(err, errlen, "wolfvswap: not a VSWAP file (its header)"); return VG_ERR; }
    unsigned char *d = malloc((size_t)hl);
    vgarc_entry *e = calloc(n, sizeof *e);
    char *nm = malloc((size_t)n * 16);
    int rc = VG_ERR;
    if (!d || !e || !nm) { seterr(err, errlen, "wolfvswap: out of memory"); goto done; }
    if (rd(c, 0, d, (size_t)hl) != VG_OK) { seterr(err, errlen, "wolfvswap: the header does not read"); goto done; }
    uint64_t end = hl, last = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t o = le32(d + 6 + 4 * i), l = le16(d + 6 + 4ull * n + 2 * i);
        if (o && (o < end || l > c->size - o || o > c->size)) { seterr(err, errlen, "wolfvswap: chunk %u is outside the file or overlaps", i); goto done; }
        if (o && o + l > last) last = o + l;
        if (o) end = o + l;
        const char *part = i < spr ? "walls" : i < snd ? "sprites" : "sounds";
        const uint32_t k = i < spr ? i : i < snd ? i - spr : i - snd;
        e[i].name = (const unsigned char *)nm + 16 * (size_t)i;
        e[i].name_n = (size_t)snprintf(nm + 16 * (size_t)i, 16, "%s/%04u", part, k);
        e[i].at = o && l ? o : 0;
        e[i].n = o ? l : 0;
    }
    if (last != c->size) { seterr(err, errlen, "wolfvswap: its last page does not end at the file's end"); goto done; }
    *out = e;
    *nout = n;
    *names = nm;
    e = NULL;
    nm = NULL;
    rc = VG_OK;
done:
    free(d);
    free(e);
    free(nm);
    return rc;
}

/* (arc-recmem, 12-23) vswap_parse's answer without its tables of entries and names (up to 3.6 MB, as the first word's
 * count says, before a chunk was checked): the header alone (at most 393 KB, the count being 16-bit) */
static int vswap_recognise(const vg_reader *c)
{
    unsigned char h[6];
    if (c->size < 6 || rd(c, 0, h, 6) != VG_OK) return 0;
    const uint32_t n = le16(h), spr = le16(h + 2), snd = le16(h + 4);
    const uint64_t hl = 6 + 6ull * n;
    if (!n || !spr || spr > snd || snd >= n || hl > c->size) return 0;
    unsigned char *d = malloc((size_t)hl);
    int ok = 0;
    if (!d || rd(c, 0, d, (size_t)hl) != VG_OK) goto done;
    uint64_t end = hl, last = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t o = le32(d + 6 + 4 * i), l = le16(d + 6 + 4ull * n + 2 * i);
        if (o && (o < end || l > c->size - o || o > c->size)) goto done;
        if (o && o + l > last) last = o + l;
        if (o) end = o + l;
    }
    ok = last == c->size;
done:
    free(d);
    return ok;
}
static int vswap_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgarc_entry *e;
    size_t n;
    char *nm;
    if (vswap_parse(c, &e, &n, &nm, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgarc_emit(e, n, 0, VG_IN_CONTAINER, "wolfvswap", fn, user, err, errlen);
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_wolfvswap = {
    VG_PLUGIN_ABI, "WOLFVSWAP", 1,
    "Wolfenstein 3D engine VSWAP page file (.WL6, .SOD): walls, sprites and digitised sounds",
    vswap_recognise, vswap_list, NULL, NULL, NULL, NULL, NULL,
    0, NULL, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- WOLFAUD ------------------------------------------------------------------------------------------------------- */

static int aud_recognise(const vg_reader *c) { (void)c; return 0; }

static int aud_list(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    const vg_reader *hed = &sides[0];
    if (hed->size < 8 || hed->size > AUDIOHED_MAX || hed->size % 4) { seterr(err, errlen, "wolfaud: an AUDIOHED of %llu bytes", (unsigned long long)hed->size); return VG_ERR; }
    const size_t nh = (size_t)hed->size / 4;
    unsigned char *H = malloc((size_t)hed->size);
    vgarc_entry *e = calloc(nh, sizeof *e);
    char *nm = malloc(nh * 8);
    int rc = VG_ERR;
    if (!H || !e || !nm) { seterr(err, errlen, "wolfaud: out of memory"); goto done; }
    if (rd(hed, 0, H, (size_t)hed->size) != VG_OK) { seterr(err, errlen, "wolfaud: AUDIOHED does not read"); goto done; }
    size_t ne = 0;
    for (size_t i = 0; i + 1 < nh; ++i) {
        const uint64_t a = le32(H + 4 * i), b = le32(H + 4 * i + 4);
        if (b < a || b > c->size) { seterr(err, errlen, "wolfaud: AUDIOHED's offsets are not in order inside AUDIOT"); goto done; }
        if (b == a) continue;
        e[ne].name = (const unsigned char *)nm + 8 * ne;
        e[ne].name_n = (size_t)snprintf(nm + 8 * ne, 8, "%04zu", i);
        e[ne].at = a;
        e[ne].n = b - a;
        ++ne;
    }
    rc = vgarc_emit(e, ne, VGARC_FLAT, VG_IN_CONTAINER, "wolfaud", fn, user, err, errlen);
done:
    free(H);
    free(e);
    free(nm);
    return rc;
}

const vg_plugin vg_plugin_wolfaud = {
    VG_PLUGIN_ABI, "WOLFAUD", 1,
    "Wolfenstein 3D engine AUDIOT (.WL6, .SOD): sound and music chunks; side input AUDIOHED",
    aud_recognise, NULL, NULL, NULL, NULL, NULL, NULL,
    1, aud_list, NULL, NULL, NULL,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- record_kept (vgplugin.h): a chunk's parameters (a size flag and the codes' last partial byte as it was) are exact;
 * RAW pieces keep their bytes ---- */
static uint64_t wolfvga_record_kept(const vg_reader *record) { return xs_record_kept(MAGIC, record, 2u, NULL); }
