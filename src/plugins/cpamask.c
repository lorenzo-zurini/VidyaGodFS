/* cpamask.c - the CPAMASK format plugin, version 1 (vgplugin.h): the masked level files of Ubisoft's CPA engine
 * ("OpenSpace"): Rayman 2's .sna and Tonic Trouble's .sna, .gpt, .rtb, .bls, .ptx (and the other files its levels
 * folder masks the same way). Our own code, from the masks as Raymap (the OpenSpace viewer) describes them. Segments,
 * record and listing: segrec.h. It reads no side inputs.
 *
 * THE MASKS. Rayman 2 (the NUMBER mask): the file's first 4 bytes are the mask's seed (little-endian); every later byte
 * is XORed with bits 8-15 of the mask, which then steps: x = mask XOR 0x075BD924, mask = 16807 x - 0x7FFFFFFF (x /
 * 127773), all in 32 bits (no modulus added back). Tonic Trouble (the WINDOW mask): ten key bytes, starting 41 59 BE C7
 * 0D 99 1C A3 75 3F; byte i is XORed with key[i mod 10], which then becomes the starting key byte plus byte i as it
 * stands in the file. Under the masks: Rayman 2's .sna is its blocks (module, id, a byte, a base; unless the base is -1:
 * four 32-bit fields, the last the size, then that many bytes), to the file's end; Tonic Trouble's .sna is a length
 * byte, that many bytes (its own path, XORed with A5), then blocks as Rayman 2's with one more byte after the size and
 * none before the base; its .rtb a count byte, then per part a module, an id, a 32-bit count and count x 6 bytes; its
 * other files are level data rich in zero bytes.
 *
 * RAYMAN 2'S LEVELS0.DAT (the levels' relocation tables, each stored once per copy, 12 copies): sectors of 2,048
 * bytes. The first holds 4 keys (a, b, c, d: 32-bit) and 8 values, value k read as (b + k d) XOR (stored - (a + k c));
 * values 1, 2, 4, 5, 6, 7: the number of sectors after the first, 4 x the number of levels, the number of copies, (24),
 * the first sector's offset and the sector size. Copy j's index sector is found by a sum of sines over j (Raymap's
 * "sinus header"; computed here in double precision, then the sector found by checking it and its neighbours): 4 keys
 * again, then per level and type (4 types) the table's offset, read as above. A table: masked by the number mask from
 * the mask (level | type << 8 | j << 16 | (255 - j) << 24) stepped once: 4 bytes, a count byte, 4 bytes, then per
 * part a module, an id, a 32-bit count and count x 8 bytes. Between the tables lie the index sectors and filler (random
 * to every test made: not the masks' generator, not the C library's rand()).
 *
 * CONTENT: the file unmasked (Rayman 2: without its seed); LEVELS0.DAT: its tables unmasked, in file order. MEMBERS: one,
 * "data"; LEVELS0.DAT: "level<NN>/type<T>/copy<NN>" per table. The level data inside is the engine's own (pointers,
 * relocation tables, graphs): plain.
 *
 * RECORD LAYOUT CPAMASK/1 (segrec.h: blobs, table, head, trailer magic "VGCPMK01"; no head). Segments: SR_RAW (the
 * seed); K_NUM (3): masked bytes, arg the mask at the segment's start, no record bytes; K_WIN (4): window-masked bytes,
 * its record the 10 key bytes at the segment's start. Pieces of 16,777,210 bytes (a multiple of 10), the last shorter.
 *
 * Recognised: LEVELS0.DAT whose header's sizes give the file's size and whose every table reads in the file without
 * overlapping another; Rayman 2's mask whose blocks walk to the file's end; the window mask over a .sna whose path and
 * blocks read to the file's end, over a relocation table whose parts read to the file's end, or over any file whose first
 * 64 KiB come out at least 1/16 zero bytes from fewer than 1/64.
 * Bounds: none past segrec's. (arc-recmem, 12-23: recognise reads only the blocks' heads, the masks carried over the
 * rest; Rayman 2's number-masked files are recognised up to 64 MiB, the largest real one being 7.7 MB.)
 */
#include "segrec.h"
#include "vgplugin.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { K_NUM = SR_CODED, K_WIN = SR_CODED + 1 };
#define PIECE 16777210u   /* (16 MiB less 6: a multiple of 10, so each window piece starts at key byte 0) */
#define WINN 10

static const unsigned char WIN0[WINN] = { 0x41, 0x59, 0xBE, 0xC7, 0x0D, 0x99, 0x1C, 0xA3, 0x75, 0x3F };

static uint32_t step(uint32_t m)
{
    uint32_t x = m ^ 0x075BD924u;
    return 16807u * x - 0x7FFFFFFFu * (x / 127773u);
}

/* number mask over p[0, n) from mask *m (the same both ways) */
static void num(unsigned char *p, size_t n, uint32_t *m)
{
    uint32_t k = *m;
    for (size_t i = 0; i < n; ++i) { p[i] ^= (unsigned char)(k >> 8); k = step(k); }
    *m = k;
}

/* window mask: key[] and position *at carried; unmask (masked bytes in, plain out) or mask (plain in, masked out) */
static void win(unsigned char *p, size_t n, unsigned char *key, uint64_t *at, int unmask)
{
    unsigned k = (unsigned)(*at % WINN);
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = unmask ? p[i] : (unsigned char)(p[i] ^ key[k]);
        if (unmask) p[i] ^= key[k]; else p[i] = c;
        key[k] = (unsigned char)(WIN0[k] + c);
        if (++k == WINN) k = 0;
    }
    *at += n;
}

/* ---- recognition: an unmasked reader over the file ---- */

typedef struct ur {
    const vg_reader *c;
    int mode;                      /* 1 number, 2 window */
    uint64_t start;                /* the first masked byte */
    unsigned char buf[65536];
    uint64_t b_at; size_t b_n;     /* buf holds unmasked bytes [b_at, b_at + b_n) */
    uint32_t m; unsigned char key[WINN]; uint64_t w_at;   /* the mask after buf */
} ur;

static void ur_init(ur *u, const vg_reader *c, int mode)
{
    u->c = c; u->mode = mode; u->start = mode == 1 ? 4 : 0;
    u->b_at = u->start; u->b_n = 0;
    u->w_at = 0;
    memcpy(u->key, WIN0, WINN);
    u->m = 0;
    if (mode == 1) {
        unsigned char s[4];
        if (c->size >= 4 && sr_rd(c, 0, s, 4) == VG_OK) u->m = (uint32_t)s[0] | (uint32_t)s[1] << 8 | (uint32_t)s[2] << 16 | (uint32_t)s[3] << 24;
    }
}

/* n (<= 64) unmasked bytes at at (from the start on, never backwards past buf) into out; 0 or -1 */
static int ur_get(ur *u, uint64_t at, unsigned char *out, size_t n)
{
    if (at < u->b_at || at + n > u->c->size) return -1;
    /* (arc-recmem, 12-23) bytes wholly past the buffer are not read to keep the mask in step: the number mask is stepped
     * over them; the window mask needs nothing, as each key byte is its starting byte plus the masked byte 10 places
     * back, so the key is whole again 10 bytes into the 64 read before `at`. It read every byte of the file before
     * (9.2 GB of reads, 134 s, for one 6.7 GB Frostpunk file whose garbage block sizes kept fitting); the unmasked
     * bytes from `at` on are the same. */
    const uint64_t have = u->b_at + u->b_n;
    if (at > have + 64) {
        const uint64_t to = at - 64;   /* (64 bytes kept before at, as a refill keeps them) */
        if (u->mode == 1) {
            uint32_t m = u->m;
            for (uint64_t k = have; k < to; ++k) m = step(m);
            u->m = m;
        } else u->w_at = to;   /* (the key's place; its bytes come right again from the 64 bytes before at) */
        u->b_at = to;
        u->b_n = 0;
    }
    while (at + n > u->b_at + u->b_n) {
        /* keep the last 64 bytes, fill the rest; skip whole buffers below at */
        size_t keep = u->b_n > 64 ? 64 : u->b_n;
        if (at >= u->b_at + u->b_n) keep = 0;
        memmove(u->buf, u->buf + u->b_n - keep, keep);
        u->b_at += u->b_n - keep;
        u->b_n = keep;
        uint64_t from = u->b_at + u->b_n;
        size_t k = sizeof u->buf - u->b_n;
        if (k > u->c->size - from) k = (size_t)(u->c->size - from);
        if (k == 0 || sr_rd(u->c, from, u->buf + u->b_n, k) != VG_OK) return -1;
        if (u->mode == 1) num(u->buf + u->b_n, k, &u->m);
        else win(u->buf + u->b_n, k, u->key, &u->w_at, 1);
        u->b_n += k;
    }
    memcpy(out, u->buf + (size_t)(at - u->b_at), n);
    return 0;
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

/* the blocks from at walk to the file's end (tt: Tonic Trouble's layout) */
static int blocks_walk(ur *u, uint64_t at, int tt)
{
    uint64_t n = u->c->size;
    unsigned nb = 0;
    while (at < n) {
        unsigned char h[24];
        size_t hn = tt ? 6 : 7;
        if (n - at < hn || ur_get(u, at, h, hn)) return 0;
        at += hn;
        if (le32(h + hn - 4) == 0xffffffffu) { nb++; continue; }
        size_t bn = tt ? 17 : 16;
        if (n - at < bn || ur_get(u, at, h, bn)) return 0;
        at += bn;
        uint32_t size = le32(h + 12);
        if (size > n - at) return 0;
        at += size;
        nb++;
    }
    return nb >= 2;
}

/* (arc-recmem, 12-23) a Rayman 2 file of at most R2_MAX bytes: the number mask is stepped over every byte a block walk
 * passes (the walk reads only the blocks' heads, but steps the mask over their data), and garbage sizes kept fitting a
 * 6.7 GB file for billions of steps. The largest real one (Fix.sna) is 7.7 MB. */
#define R2_MAX SR_MAX_SEG
static int is_r2(const vg_reader *c)
{
    if (c->size < 4 + 2 * 23 || c->size > R2_MAX) return 0;
    ur *u = malloc(sizeof *u);
    if (!u) return 0;
    ur_init(u, c, 1);
    int ok = blocks_walk(u, 4, 0);
    free(u);
    return ok;
}

static int is_tt(const vg_reader *c)
{
    if (c->size < 64) return 0;
    ur *u = malloc(sizeof *u);
    if (!u) return 0;
    ur_init(u, c, 2);
    int ok = 0;
    unsigned char h[64];
    /* a .sna: its path, then blocks to the end */
    if (ur_get(u, 0, h, 1) == 0 && h[0] >= 4 && h[0] <= 64 && c->size > 1u + h[0]) {
        unsigned L = h[0], printable = 0;
        unsigned char p[64];
        if (ur_get(u, 1, p, L) == 0) {
            for (unsigned i = 0; i < L; ++i) { unsigned char ch = p[i] ^ 0xA5; printable += ch >= 32 && ch < 127; }
            if (printable + 1 >= L) ok = blocks_walk(u, 1 + (uint64_t)L, 1);
        }
    }
    if (!ok) {
        /* a relocation table (.rtb): a count byte, then per part a module, an id, a 32-bit count and count x 6 bytes,
         * to the file's end */
        ur_init(u, c, 2);
        unsigned char h6[6];
        if (ur_get(u, 0, h, 1) == 0 && h[0] >= 1) {
            uint64_t at = 1;
            unsigned parts = h[0], k = 0;
            for (; k < parts; ++k) {
                if (c->size - at < 6 || ur_get(u, at, h6, 6)) break;
                uint64_t bytes = (uint64_t)le32(h6 + 2) * 6;
                at += 6;
                if (bytes > c->size - at) break;
                at += bytes;
            }
            ok = k == parts && at == c->size;
        }
    }
    if (!ok) {
        /* any level file: zero bytes appear under the mask */
        size_t n = c->size < 65536 ? (size_t)c->size : 65536;
        unsigned char *b = malloc(n);
        if (b && sr_rd(c, 0, b, n) == VG_OK) {
            size_t z0 = 0, z1 = 0;
            for (size_t i = 0; i < n; ++i) z0 += b[i] == 0;
            unsigned char key[WINN];
            uint64_t at = 0;
            memcpy(key, WIN0, WINN);
            win(b, n, key, &at, 1);
            for (size_t i = 0; i < n; ++i) z1 += b[i] == 0;
            ok = z1 * 16 >= n && z0 * 64 < n;
        }
        free(b);
    }
    free(u);
    return ok;
}

/* ---- Rayman 2's LEVELS0.DAT ---- */

typedef struct dblk { uint64_t o, n; uint32_t mask; unsigned lev, typ, copy; } dblk;

static uint32_t mask_of(unsigned lev, unsigned typ, unsigned copy)
{
    return step((uint32_t)lev | (uint32_t)typ << 8 | (uint32_t)(copy & 255) << 16 | (uint32_t)((~copy) & 255) << 24);
}

static long sinus_sector(unsigned copy, uint32_t sectors)
{
    double v9 = 1.06913;
    for (unsigned k = 0; k < copy; ++k) {
        double x = (double)k;
        v9 = v9 - fabs((float)sin(x * x * 1.69314f)) * -0.69314f - -0.52658f;
    }
    double f = fmod(v9, 1.0);
    f = floor(f * 1000000.0) / 1000000.0;
    return (long)floor((double)sectors * f);
}

/* the table at o under mask m: its length, or 0 when it does not read within the file */
static uint64_t table_len(const vg_reader *c, uint64_t o, uint32_t m)
{
    uint64_t at = o, end = c->size;
    unsigned char h[9];
    if (end - at < 9 || sr_rd(c, at, h, 9) != VG_OK) return 0;
    for (int i = 0; i < 9; ++i) { h[i] ^= (unsigned char)(m >> 8); m = step(m); }
    unsigned parts = h[4];
    at += 9;
    for (unsigned i = 0; i < parts; ++i) {
        unsigned char p[6];
        if (end - at < 6 || sr_rd(c, at, p, 6) != VG_OK) return 0;
        for (int k = 0; k < 6; ++k) { p[k] ^= (unsigned char)(m >> 8); m = step(m); }
        at += 6;
        uint64_t cnt = le32(p + 2), bytes = cnt * 8;
        if (bytes > end - at) return 0;
        for (uint64_t k = 0; k < bytes; ++k) m = step(m);
        at += bytes;
    }
    return at - o;
}

static int dblk_cmp(const void *a, const void *b)
{
    const dblk *x = a, *y = b;
    return x->o < y->o ? -1 : x->o > y->o;
}

/* the tables of a LEVELS0.DAT, sorted by offset (malloc'd); 0, or -1 when c is not one */
static int dat_scan(const vg_reader *c, dblk **out, size_t *nout)
{
    *out = NULL; *nout = 0;
    unsigned char h[48];
    if (c->size < 4096 || c->size % 2048 || sr_rd(c, 0, h, 48) != VG_OK) return -1;
    uint32_t a = le32(h), b = le32(h + 4), cc = le32(h + 8), dd = le32(h + 12), v[8];
    a += cc; b += dd;
    for (int k = 1; k < 8; ++k) { v[k] = b ^ (le32(h + 16 + 4 * k) - a); a += cc; b += dd; }
    uint32_t sectors = v[1], levels = v[2] >> 2, copies = v[4], first = v[6], ssize = v[7];
    if (ssize != 2048 || first != 2048 || (uint64_t)first + (uint64_t)ssize * sectors != c->size) return -1;
    if (levels == 0 || levels > 255 || copies == 0 || copies > 255 || 16 + 16 * levels > ssize) return -1;
    size_t nb = (size_t)copies * levels * 4;
    dblk *B = malloc(nb * sizeof *B);
    unsigned char *ix = malloc(16 + 16 * (size_t)levels);
    if (!B || !ix) { free(B); free(ix); return -1; }
    size_t k = 0;
    for (unsigned j = 0; j < copies; ++j) {
        long s0 = sinus_sector(j, sectors);
        static const int near[5] = { 0, 1, -1, 2, -2 };
        int found = 0;
        for (int t = 0; t < 5 && !found; ++t) {
            long s = s0 + near[t];
            if (s < 0 || (uint64_t)s >= sectors) continue;
            uint64_t base = first + (uint64_t)ssize * (uint64_t)s;
            if (sr_rd(c, base, ix, 16 + 16 * (size_t)levels) != VG_OK) continue;
            uint32_t a2 = le32(ix), b2 = le32(ix + 4), c2 = le32(ix + 8), d2 = le32(ix + 12);
            size_t k0 = k;
            int ok = 1;
            for (uint32_t e = 0; e < 4 * levels && ok; ++e) {
                uint64_t o = (b2 + e * d2) ^ (le32(ix + 16 + 4 * e) - (a2 + e * c2));
                uint32_t m = mask_of(e / 4, e % 4, j);
                uint64_t n = o < c->size ? table_len(c, o, m) : 0;
                if (!n) { ok = 0; break; }
                dblk x = { o, n, m, e / 4, e % 4, j };
                B[k++] = x;
            }
            if (ok) found = 1; else k = k0;
        }
        if (!found) { free(B); free(ix); return -1; }
    }
    free(ix);
    qsort(B, k, sizeof *B, dblk_cmp);
    for (size_t i = 0; i + 1 < k; ++i) if (B[i].o + B[i].n > B[i + 1].o) { free(B); return -1; }
    *out = B; *nout = k;
    return 0;
}

static int is_dat(const vg_reader *c)
{
    unsigned char h[48];
    /* (a quick look first: the header's sizes) */
    if (c->size < 4096 || c->size % 2048 || sr_rd(c, 0, h, 48) != VG_OK) return 0;
    uint32_t a = le32(h), b = le32(h + 4), cc = le32(h + 8), dd = le32(h + 12), v[8];
    a += cc; b += dd;
    for (int k = 1; k < 8; ++k) { v[k] = b ^ (le32(h + 16 + 4 * k) - a); a += cc; b += dd; }
    if (v[7] != 2048 || v[6] != 2048 || 2048 + 2048ull * v[1] != c->size) return 0;
    dblk *B;
    size_t nb;
    if (dat_scan(c, &B, &nb)) return 0;
    free(B);
    return 1;
}

/* ---- segments ---- */

static int g_check(const sr_seg *s, char *err, size_t errlen)
{
    if ((s->kind == K_NUM && s->r_n == 0 && s->c_n == s->n) || (s->kind == K_WIN && s->arg == 0 && s->r_n == WINN && s->c_n == s->n)) return VG_OK;
    sr_seterr(err, errlen, "cpamask: a segment's sizes do not fit its kind");
    return VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)err; (void)errlen;
    memcpy(out, content, (size_t)s->n);
    if (s->kind == K_NUM) { uint32_t m = s->arg; num(out, (size_t)s->n, &m); }
    else {
        unsigned char key[WINN];
        memcpy(key, rec, WINN);
        uint64_t at = 0;   /* (each piece starts at a multiple of 10: its key bytes in order) */
        win(out, (size_t)s->n, key, &at, 0);
    }
    return VG_OK;
}

static const sr_plugin SP = { "cpamask", { 'V', 'G', 'C', 'P', 'M', 'K', '0', '1' }, 2, gen, NULL, NULL, g_check };

static int cpamask_recognise(const vg_reader *c) { return is_dat(c) || is_r2(c) || is_tt(c); }

static int dat_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    dblk *B;
    size_t nb;
    if (dat_scan(c, &B, &nb)) { sr_seterr(err, errlen, "cpamask: not a LEVELS0.DAT"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = l ? VG_OK : VG_ERR;
    if (!l) sr_seterr(err, errlen, "cpamask: out of memory");
    uint64_t at = 0;
    for (size_t i = 0; i < nb && rc == VG_OK; ++i) {
        char name[48];
        int k = snprintf(name, sizeof name, "level%02u/type%u/copy%02u", B[i].lev, B[i].typ, B[i].copy);
        rc = sr_list_add(l, (const unsigned char *)name, (size_t)k, at, B[i].n, err, errlen);
        at += B[i].n;
    }
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    free(B);
    return rc;
}

static int cpamask_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (is_dat(c)) return dat_list(c, fn, user, err, errlen);
    int r2 = is_r2(c);
    if (!r2 && !is_tt(c)) { sr_seterr(err, errlen, "cpamask: not a masked CPA level file"); return VG_ERR; }
    sr_list *l = sr_list_new();
    if (!l) { sr_seterr(err, errlen, "cpamask: out of memory"); return VG_ERR; }
    int rc = sr_list_add(l, (const unsigned char *)"data", 4, 0, c->size - (r2 ? 4 : 0), err, errlen);
    if (rc == VG_OK) rc = sr_list_emit(l, fn, user, err, errlen);
    sr_list_free(l);
    return rc;
}

/* n bytes at at, masked from m on, as K_NUM pieces (kept when not made again) */
static int num_pieces(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, uint32_t m, unsigned char *orig, unsigned char *plain,
                      char *err, size_t errlen)
{
    while (n) {
        size_t k = n < PIECE ? (size_t)n : PIECE;
        if (sr_rd(c, at, orig, k) != VG_OK) { sr_seterr(err, errlen, "cpamask: the file does not read"); return VG_ERR; }
        memcpy(plain, orig, k);
        uint32_t m0 = m;
        num(plain, k, &m);
        int r = sr_check(b, sr_build_count(b), K_NUM, m0, orig, k, plain, k, NULL, 0, err, errlen);
        if (r < 0) return VG_ERR;
        if (r && sr_put(b, K_NUM, m0, k, plain, k, NULL, 0, err, errlen) != VG_OK) return VG_ERR;
        if (!r && sr_keep(b, orig, k, plain, k, err, errlen) != VG_OK) return VG_ERR;
        at += k; n -= k;
    }
    return VG_OK;
}

static int dat_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    dblk *B;
    size_t nb;
    if (dat_scan(c, &B, &nb)) { sr_seterr(err, errlen, "cpamask: not a LEVELS0.DAT"); return VG_ERR; }
    int rc = VG_ERR;
    size_t big = 0;
    for (size_t i = 0; i < nb; ++i) if (B[i].n > big) big = (size_t)B[i].n;
    if (big > PIECE) big = PIECE;
    unsigned char *orig = malloc(big ? big : 1), *plain = malloc(big ? big : 1);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!orig || !plain) { sr_seterr(err, errlen, "cpamask: out of memory"); goto done; }
    uint64_t at = 0, tables = 0;
    for (size_t i = 0; i < nb; ++i) {
        if (B[i].o > at && sr_raw(b, c, at, B[i].o - at, err, errlen) != VG_OK) goto done;
        if (num_pieces(b, c, B[i].o, B[i].n, B[i].mask, orig, plain, err, errlen) != VG_OK) goto done;
        at = B[i].o + B[i].n;
        tables += B[i].n;
    }
    if (c->size > at && sr_raw(b, c, at, c->size - at, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "cpamask: LEVELS0.DAT, %zu tables (%llu bytes) unmasked", nb, (unsigned long long)tables);
done:
    sr_build_free(b);
    free(orig); free(plain); free(B);
    return rc;
}

static int cpamask_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    if (is_dat(c)) return dat_decode(c, content, record, err, errlen);
    int r2 = is_r2(c);
    if (!r2 && !is_tt(c)) { sr_seterr(err, errlen, "cpamask: not a masked CPA level file"); return VG_ERR; }
    int rc = VG_ERR;
    unsigned char *orig = malloc(PIECE), *plain = malloc(PIECE);
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b) goto done;
    if (!orig || !plain) { sr_seterr(err, errlen, "cpamask: out of memory"); goto done; }
    uint64_t at = 0;
    uint32_t m = 0;
    unsigned char key[WINN];
    uint64_t wat = 0;
    memcpy(key, WIN0, WINN);
    if (r2) {
        unsigned char s[4];
        if (sr_rd(c, 0, s, 4) != VG_OK || sr_raw(b, c, 0, 4, err, errlen) != VG_OK) goto done;
        m = le32(s);
        at = 4;
    }
    while (at < c->size) {
        size_t n = c->size - at < PIECE ? (size_t)(c->size - at) : PIECE;
        if (sr_rd(c, at, orig, n) != VG_OK) { sr_seterr(err, errlen, "cpamask: the file does not read"); goto done; }
        memcpy(plain, orig, n);
        int r;
        if (r2) {
            uint32_t m0 = m;
            num(plain, n, &m);
            r = sr_check(b, sr_build_count(b), K_NUM, m0, orig, n, plain, n, NULL, 0, err, errlen);
            if (r > 0) r = sr_put(b, K_NUM, m0, n, plain, n, NULL, 0, err, errlen) == VG_OK ? 1 : -1;
        } else {
            unsigned char k0[WINN];
            memcpy(k0, key, WINN);
            win(plain, n, key, &wat, 1);
            r = sr_check(b, sr_build_count(b), K_WIN, 0, orig, n, plain, n, k0, WINN, err, errlen);
            if (r > 0) r = sr_put(b, K_WIN, 0, n, plain, n, k0, WINN, err, errlen) == VG_OK ? 1 : -1;
        }
        if (r < 0) goto done;
        if (r == 0 && sr_keep(b, orig, n, plain, n, err, errlen) != VG_OK) goto done;
        at += n;
    }
    rc = sr_finish(b, c->size, err, errlen);
    if (rc == VG_OK) sr_seterr(err, errlen, "cpamask: unmasked (%s)", r2 ? "Rayman 2's number mask" : "Tonic Trouble's window mask");
done:
    sr_build_free(b);
    free(orig); free(plain);
    return rc;
}

static uint64_t cpamask_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_encoded_size(&SP, content, record, err, errlen); }
static void *cpamask_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return sr_enc_open(&SP, content, record, err, errlen); }
static int cpamask_encode(void *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen) { return sr_enc_read(e, at, buf, n, err, errlen); }
static void cpamask_encoder_close(void *e) { sr_enc_close(e); }

/* ---- arc-codecs-b (12-22): Ubisoft CPA masks ---- */
/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t cpamask_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_cpamask = {
    VG_PLUGIN_ABI, "CPAMASK", 1,
    "Ubisoft CPA engine masked level files (Rayman 2 .sna and LEVELS0.DAT: the number mask; Tonic Trouble .sna .gpt .rtb .bls .ptx: the window mask): unmasked; record CPAMASK/1",
    cpamask_recognise, cpamask_list, cpamask_decode, cpamask_encoded_size, cpamask_encoder_open, cpamask_encode, cpamask_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cpamask_record_kept
};

/* ---- record_kept (vgplugin.h): K_NUM (no record bytes) and K_WIN (the 10 key bytes) are made from parameters: exact;
 * RAW (the seed, the random filler between tables) is layout ---- */
static uint64_t cpamask_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 3u, NULL); }
