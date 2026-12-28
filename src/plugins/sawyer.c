/* sawyer.c - the SAWYER format plugin, version 1 (vgplugin.h): Chris Sawyer's chunk coding in RollerCoaster Tycoon 2's
 * files, with a decoder and an encoder of our own that makes every chunk of the real files again (found from them). A
 * coded format over segrec.h; it reads no side inputs.
 *
 * THE CODINGS. A chunk is a byte, its coding, a 32-bit size and that many bytes:
 *   0 stored;
 *   1 RLE: a byte c; c with its top bit set: the next byte 257 - c times (2 to 125), else the next c + 1 bytes (1 to
 *     125). THE ENCODER: a run of 2 or more equal bytes is a repeat (125 at most); else bytes up to the next such run, at
 *     most 125 (a literal of 124 takes a 125th byte even when it starts a run);
 *   2 RLE over the REPEAT code: 0xFF and a byte, or a byte b: the (b & 7) + 1 bytes from 32 - (b >> 3) back. THE ENCODER:
 *     the longest copy of at most 8 bytes and at most its distance (no copy over its own bytes) from 32 back down to 1,
 *     the farthest of equally long ones; a literal where none is;
 *   3 the bytes rotated: each one right by 1, 3, 5, 7, 1, ... bits (rotated left again to encode).
 * THE FILES. An object (ObjData/<NAME>.DAT): a 16-byte head (flags, the name, a checksum) and one chunk to the end. A
 * scenario or saved game (.SC6, .SV6): chunks back to back, then a 32-bit sum of every byte before it. A track design
 * (.TD6): an RLE stream of the whole design, then a checksum: the bytes added into the low byte of a 32-bit value
 * rotated left 3 after each, less 120001.
 * MEMBERS: "<chunk, 2 digits>.bin" (an object's one chunk, a scenario's chunks), "track.bin". RECORD (layout SAWYER/1):
 * segrec's, trailer magic "VGSAWYR1": heads, chunk heads and checksums RAW, a stored chunk STORED, a coded one a coded
 * segment (arg: its coding; no record bytes), KEPT when the encoder does not make it. Recognised: an object whose chunk
 * ends exactly at the end (and, arc-recognise 12-22, whose name is 8 printable characters and whose chunk is not empty;
 * a scenario's chunks none empty either), a scenario whose chunks end 4 bytes before the end and whose sum is right (at least two
 * chunks), a track whose checksum is right; every chunk decoding. Bounds: at most 256 chunks, a chunk of at most 64 MiB.
 */
#include "recwin.h"
#include "segrec.h"
#include "vgplugin.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SW_MAX_CHUNKS 256u

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* ---- the codings ---------------------------------------------------------------------------------------------------- */

static size_t rle_dec(const unsigned char *s, size_t n, unsigned char *o, size_t cap)
{
    size_t i = 0, k = 0;
    while (i < n) {
        const unsigned c = s[i++];
        if (c & 0x80) {
            const size_t m = 257 - c;
            if (i >= n || m > cap - k) return SIZE_MAX;
            memset(o + k, s[i++], m);
            k += m;
        } else {
            const size_t m = c + 1;
            if (m > n - i || m > cap - k) return SIZE_MAX;
            memcpy(o + k, s + i, m);
            i += m; k += m;
        }
    }
    return k;
}

static size_t rle_enc(const unsigned char *b, size_t n, unsigned char *o, size_t cap)
{
    size_t i = 0, k = 0;
    while (i < n) {
        size_t j = i + 1;
        while (j < n && b[j] == b[i] && j - i < 125) ++j;
        if (j - i >= 2) {
            if (cap - k < 2) return SIZE_MAX;
            o[k++] = (unsigned char)(257 - (j - i)); o[k++] = b[i];
            i = j;
            continue;
        }
        size_t e = i;
        while (e < n && e - i < 125 && !(e + 1 < n && b[e + 1] == b[e] && e - i < 124)) ++e;
        if (e == i) e = i + 1;
        if (cap - k < 1 + (e - i)) return SIZE_MAX;
        o[k++] = (unsigned char)(e - i - 1);
        memcpy(o + k, b + i, e - i);
        k += e - i; i = e;
    }
    return k;
}

static size_t rep_dec(const unsigned char *s, size_t n, unsigned char *o, size_t cap)
{
    size_t i = 0, k = 0;
    while (i < n) {
        const unsigned b = s[i++];
        if (b == 0xFF) {
            if (i >= n || k >= cap) return SIZE_MAX;
            o[k++] = s[i++];
        } else {
            const size_t m = (b & 7) + 1, d = 32 - (b >> 3);
            if (d > k || m > cap - k) return SIZE_MAX;
            for (size_t j = 0; j < m; ++j, ++k) o[k] = o[k - d];
        }
    }
    return k;
}

static size_t rep_enc(const unsigned char *b, size_t n, unsigned char *o, size_t cap)
{
    size_t pos = 0, k = 0;
    while (pos < n) {
        size_t best = 0, bd = 0;
        for (size_t d = 32; d >= 1; --d) {
            if (d > pos) continue;
            const size_t mx = d < 8 ? d : 8;
            size_t l = 0;
            while (l < mx && pos + l < n && b[pos + l - d] == b[pos + l]) ++l;
            if (l > best) { best = l; bd = d; }
        }
        if (best) {
            if (k >= cap) return SIZE_MAX;
            o[k++] = (unsigned char)((32 - bd) << 3 | (best - 1));
            pos += best;
        } else {
            if (cap - k < 2) return SIZE_MAX;
            o[k++] = 0xFF; o[k++] = b[pos++];
        }
    }
    return k;
}

static void rotate(unsigned char *b, size_t n, int left)
{
    unsigned c = 1;
    for (size_t i = 0; i < n; ++i) {
        const unsigned x = b[i];
        b[i] = (unsigned char)(left ? (x << c | x >> (8 - c)) : (x >> c | x << (8 - c)));
        c = (c + 2) & 7;
    }
}

/* a chunk's bytes s[0, n) of coding e decoded: a malloc'd buffer (*dn bytes), or NULL */
static unsigned char *chunk_dec(unsigned e, const unsigned char *s, size_t n, size_t *dn)
{
    unsigned char *o = NULL, *t = NULL;
    size_t k = 0;
    if (e == 0 || e == 3) {
        o = malloc(n ? n : 1);
        if (!o) return NULL;
        memcpy(o, s, n);
        if (e == 3) rotate(o, n, 0);
        *dn = n;
        return o;
    }
    const size_t cap = SR_MAX_SEG;
    t = malloc(cap);
    if (!t) return NULL;
    k = rle_dec(s, n, t, cap);
    if (k == SIZE_MAX) { free(t); return NULL; }
    if (e == 1) { *dn = k; return t; }
    o = malloc(cap);
    size_t m = o ? rep_dec(t, k, o, cap) : SIZE_MAX;
    free(t);
    if (m == SIZE_MAX) { free(o); return NULL; }
    *dn = m;
    return o;
}

/* a chunk of coding e (1 to 3) made again from dec[0, dn) into out: exactly n bytes, else -1 */
static int chunk_enc(unsigned e, const unsigned char *dec, size_t dn, unsigned char *out, size_t n)
{
    if (e == 3) {
        if (dn != n) return -1;
        memcpy(out, dec, n);
        rotate(out, n, 1);
        return 0;
    }
    if (e == 1) return rle_enc(dec, dn, out, n) == n ? 0 : -1;
    unsigned char *t = malloc(2 * dn + 2);
    int rc = -1;
    if (t) {
        const size_t k = rep_enc(dec, dn, t, 2 * dn + 2);
        if (k != SIZE_MAX && rle_enc(t, k, out, n) == n) rc = 0;
    }
    free(t);
    return rc;
}

/* ---- the files ------------------------------------------------------------------------------------------------------ */

enum { SW_OBJECT = 1, SW_SCEN = 2, SW_TRACK = 3 };
typedef struct swc { uint64_t at, n, dn; unsigned e; } swc;
typedef struct swf { int kind; swc c[SW_MAX_CHUNKS]; size_t nc; } swf;

static int walk_chunks(const vg_reader *c, uint64_t from, uint64_t to, swf *f)
{
    unsigned char h[5];
    f->nc = 0;
    for (uint64_t p = from; p < to;) {
        if (to - p < 5 || c->read(c->ctx, p, h, 5) != VG_OK || h[0] > 3 || f->nc >= SW_MAX_CHUNKS) return 0;
        const uint64_t n = le32(h + 1);
        if (n > to - p - 5 || n > SR_MAX_SEG) return 0;
        f->c[f->nc++] = (swc){ p + 5, n, 0, h[0] };
        p += 5 + n;
    }
    return f->nc > 0;
}

/* (arc-recmem, 12-23) chunk_dec's answer for the chunk at [at, at + n) of c, nothing made: the RLE read through a window,
 * its bytes fed one by one to the repeat code's walk (whose validity is in its codes and the count made so far, never in
 * the bytes it copies). chunk_dec held two 64 MiB buffers per chunk (135 MB for a 1.4 MB RollerCoaster Tycoon 2 file).
 * The decoded size in *dn; 0, or -1 when chunk_dec refuses it. */
typedef struct repw { size_t k; int lit, bad; } repw;   /* the repeat code's walk: bytes made, a literal byte awaited */
static void rep_feed(repw *r, unsigned b)
{
    if (r->bad) return;
    if (r->lit) { r->lit = 0; r->k++; return; }   /* (k < cap was checked when its 0xFF came) */
    if (b == 0xFF) { if (r->k >= SR_MAX_SEG) r->bad = 1; else r->lit = 1; return; }
    const size_t m = (b & 7) + 1, d = 32 - (b >> 3);
    if (d > r->k || m > SR_MAX_SEG - r->k) { r->bad = 1; return; }
    r->k += m;
}

static int chunk_measure(recwin *w, unsigned e, uint64_t at, size_t n, size_t *dn)
{
    if (e == 0 || e == 3) { *dn = n; return 0; }
    const size_t cap = SR_MAX_SEG;
    repw r = { 0, 0, 0 };
    size_t i = 0, k = 0;
    const unsigned char *x;
    while (i < n) {
        if (!(x = recwin_at(w, at + i, 1))) return -1;
        const unsigned c = x[0];
        i++;
        if (c & 0x80) {
            const size_t m = 257 - c;
            if (i >= n || m > cap - k || !(x = recwin_at(w, at + i, 1))) return -1;
            const unsigned v = x[0];
            i++;
            k += m;
            if (e != 1) for (size_t j = 0; j < m; ++j) rep_feed(&r, v);
        } else {
            const size_t m = c + 1;
            if (m > n - i || m > cap - k) return -1;
            if (e != 1)
                for (size_t j = 0; j < m; ++j) {
                    if (!(x = recwin_at(w, at + i + j, 1))) return -1;
                    rep_feed(&r, x[0]);
                }
            i += m; k += m;
        }
        if (r.bad) return -1;
    }
    if (e == 1) { *dn = k; return 0; }
    if (r.lit || r.bad) return -1;   /* (a 0xFF with nothing after it) */
    *dn = r.k;
    return 0;
}

/* every chunk decoded (its size found); a track: the one stream. (measure: the sizes found by chunk_measure, nothing
 * decoded: recognise's way, arc-recmem 12-23) */
static int sw_open_m(const vg_reader *c, swf *f, int measure);
static int sw_open(const vg_reader *c, swf *f) { return sw_open_m(c, f, 0); }
static int sw_open_m(const vg_reader *c, swf *f, int measure)
{
    memset(f, 0, sizeof *f);
    if (c->size < 21) return 0;
    unsigned char h[21];
    if (c->read(c->ctx, 0, h, 21) != VG_OK) return 0;
    /* an object: the chunk at 16 runs to the end */
    if (h[16] <= 3 && le32(h + 17) == c->size - 21 && walk_chunks(c, 16, c->size, f) && f->nc == 1) f->kind = SW_OBJECT;
    else {
        /* a scenario: its chunk heads walk to 4 bytes before the end (cheap, first); else a track (at most 1 MiB) */
        const int scen = c->size <= SR_MAX_SEG && walk_chunks(c, 0, c->size - 4, f) && f->nc >= 2;
        if (!scen && c->size > (1u << 20)) return 0;
        unsigned char t[4];
        if (c->read(c->ctx, c->size - 4, t, 4) != VG_OK) return 0;
        const uint32_t want = le32(t);
        unsigned char *b = malloc(1u << 16);
        uint32_t sum = 0, rol = 0;
        if (!b) return 0;
        for (uint64_t p = 0; p < c->size - 4;) {
            const size_t k = c->size - 4 - p < (1u << 16) ? (size_t)(c->size - 4 - p) : (1u << 16);
            if (c->read(c->ctx, p, b, k) != VG_OK) { free(b); return 0; }
            for (size_t i = 0; i < k; ++i) {
                sum += b[i];
                rol = (rol & 0xFFFFFF00u) | ((rol + b[i]) & 0xFF);
                rol = rol << 3 | rol >> 29;
            }
            p += k;
        }
        free(b);
        if (scen && sum == want) f->kind = SW_SCEN;
        else if (rol - 120001u == want) { f->kind = SW_TRACK; f->nc = 1; f->c[0] = (swc){ 0, c->size - 4, 0, 1 }; }
        else return 0;
    }
    if (measure) {
        recwin w;
        if (recwin_open(&w, c, RECWIN_DEFAULT)) return 0;
        for (size_t i = 0; i < f->nc; ++i) {
            swc *k = &f->c[i];
            size_t dn = 0;
            if (k->e == 0) { k->dn = k->n; continue; }
            if (chunk_measure(&w, k->e, k->at, (size_t)k->n, &dn)) { recwin_close(&w); return 0; }
            k->dn = dn;
        }
        recwin_close(&w);
        return 1;
    }
    for (size_t i = 0; i < f->nc; ++i) {
        swc *k = &f->c[i];
        if (k->e == 0) { k->dn = k->n; continue; }
        unsigned char *s = malloc(k->n ? (size_t)k->n : 1), *d;
        size_t dn = 0;
        if (!s || c->read(c->ctx, k->at, s, (size_t)k->n) != VG_OK) { free(s); return 0; }
        d = chunk_dec(k->e, s, (size_t)k->n, &dn);
        free(s);
        if (!d) return 0;
        free(d);
        k->dn = dn;
    }
    return 1;
}

/* (arc-recognise, 12-22) an object also wants its name: 8 printable characters (space-padded), and a chunk of one byte
 * or more, as all 12,732 objects of RollerCoaster Tycoon 2's files have: a 16-byte head and an empty chunk took 21-byte
 * Unreal exports, a WAD's REJECT lump and a help file's map. Listing and decoding are unchanged (the version stays). */
static int sw_recognise(const vg_reader *c)
{
    swf *f = malloc(sizeof *f);
    int ok = f && sw_open_m(c, f, 1);
    if (ok && f->kind == SW_OBJECT) {
        unsigned char nm[8];
        ok = f->c[0].n > 0 && c->read(c->ctx, 4, nm, 8) == VG_OK;
        for (int i = 0; ok && i < 8; ++i) ok = nm[i] >= 0x20 && nm[i] < 0x7F;
    }
    /* (and a scenario's chunks none empty, as in all 344 real .SC6: 29 zero bytes, HeXen's REJECT lump, were 5 empty
     * stored chunks and a sum of 0) */
    for (size_t i = 0; ok && f->kind == SW_SCEN && i < f->nc; ++i) ok = f->c[i].n > 0;
    free(f);
    return ok;
}

static int sw_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    swf *f = malloc(sizeof *f);
    int rc = VG_ERR;
    sr_list *l = NULL;
    if (!f || !sw_open(c, f)) { sr_seterr(err, errlen, "sawyer: not an RCT2 object, scenario, saved game or track (Sawyer chunks)"); goto done; }
    l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "sawyer: out of memory"); goto done; }
    uint64_t at = 0;
    for (size_t i = 0; i < f->nc; ++i) {
        char nm[16];
        int k = f->kind == SW_TRACK ? snprintf(nm, sizeof nm, "track.bin") : snprintf(nm, sizeof nm, "%02zu.bin", i);
        if (sr_list_add(l, (const unsigned char *)nm, (size_t)k, at, f->c[i].dn, err, errlen) != VG_OK) goto done;
        at += f->c[i].dn;
    }
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    free(f);
    return rc;
}

static int sw_gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                  unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec;
    if (chunk_enc(s->arg, content, (size_t)s->c_n, out, (size_t)s->n) != 0) { sr_seterr(err, errlen, "sawyer: a chunk is not made again at its size"); return VG_ERR; }
    return VG_OK;
}

static int sw_check(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != SR_CODED || s->arg < 1 || s->arg > 3 || s->r_n) { sr_seterr(err, errlen, "sawyer: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP_SW = { "sawyer", { 'V', 'G', 'S', 'A', 'W', 'Y', 'R', '1' }, 1, sw_gen, NULL, NULL, sw_check };

static int sw_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    swf *f = malloc(sizeof *f);
    int rc = VG_ERR;
    uint64_t made = 0, kept = 0;
    sr_build *b = NULL;
    if (!f || !sw_open(c, f)) { sr_seterr(err, errlen, "sawyer: not an RCT2 object, scenario, saved game or track (Sawyer chunks)"); goto done; }
    b = sr_build_new(&SP_SW, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    uint64_t pos = 0;
    for (size_t i = 0; i < f->nc; ++i) {
        const swc *k = &f->c[i];
        if (sr_raw(b, c, pos, k->at - pos, err, errlen) != VG_OK) goto done;
        if (k->e == 0) { if (k->n && sr_stored(b, c, k->at, k->n, err, errlen) != VG_OK) goto done; }
        else if (k->n) {
            unsigned char *s = malloc((size_t)k->n), *d = NULL;
            size_t dn = 0;
            int ok = s && sr_rd(c, k->at, s, (size_t)k->n) == VG_OK && (d = chunk_dec(k->e, s, (size_t)k->n, &dn)) != NULL;
            if (ok) {
                int chk = sr_check(b, sr_build_count(b), SR_CODED, k->e, s, k->n, d, dn, NULL, 0, err, errlen);
                if (chk < 0) ok = 0;
                else if (chk) { ok = sr_put(b, SR_CODED, k->e, k->n, d, dn, NULL, 0, err, errlen) == VG_OK; ++made; }
                else { ok = sr_keep(b, s, k->n, d, dn, err, errlen) == VG_OK; ++kept; }
            }
            free(s); free(d);
            if (!ok) goto done;
        }
        pos = k->at + k->n;
    }
    if (sr_raw(b, c, pos, c->size - pos, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK)
        sr_seterr(err, errlen, "sawyer: %s, %zu chunks, %llu made again, %llu kept", f->kind == SW_OBJECT ? "an object" : f->kind == SW_SCEN ? "a scenario" : "a track",
                  f->nc, (unsigned long long)made, (unsigned long long)kept);
done:
    sr_build_free(b);
    free(f);
    return rc;
}

static uint64_t sw_encoded_size(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_encoded_size(&SP_SW, ct, rc, err, errlen); }
static void *sw_encoder_open(const vg_reader *ct, const vg_reader *rc, char *err, size_t errlen) { return sr_enc_open(&SP_SW, ct, rc, err, errlen); }
static int sw_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void sw_encoder_close(void *e) { sr_enc_close(e); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t sawyer_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_sawyer = {
    VG_PLUGIN_ABI, "SAWYER", 1,
    "RollerCoaster Tycoon 2's Sawyer-coded files (objects, scenarios, saved games, track designs): their chunks decoded, made again exactly",
    sw_recognise, sw_list, sw_decode, sw_encoded_size, sw_encoder_open, sw_encode, sw_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = sawyer_record_kept
};

/* ---- record_kept (vgplugin.h): the coded kind is the chunk encoder's (no record bytes): exact; SR_KEEP keeps its
 * bytes ---- */
static uint64_t sawyer_record_kept(const vg_reader *record) { return sr_record_kept(&SP_SW, record, 1u, NULL); }
