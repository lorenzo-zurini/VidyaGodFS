/* sampsaa.c - the SAMPSAA format plugin, version 1 (vgplugin.h): SA-MP's (San Andreas Multiplayer, 0.3.7) samp.saa, the
 * archive of the game data files the multiplayer client loads instead of GTA San Andreas' own (gta.dat, handling.cfg,
 * the .ide files, main.scm, script.img, vehicle.txd, ...). Its files are encrypted with XTEA under keys samp.dll ships
 * (USER 12-14: keys a game ships may be used); read from samp.dll's archive class (CArchiveFS), checked on the real file.
 * The content is the files, decrypted, back to back. It reads no side inputs.
 *
 * THE FORMAT (little-endian), n bytes:
 *   [0, 248)          a decoy header ("SAA2", a count, random bytes): never read by the game.
 *   [248, 256)        the header: two words a, b; a ^ b holds the id 0x83433 in its low 20 bits and the version 2 in the
 *                     next 3; b's bits 5 to 12 are the INVALID index that ends a chain.
 *   [256, n - 2176)   the files, each padded to a multiple of 2048 bytes, back to back.
 *   [n - 2176, n-128) the entry table: 256 entries of 8 bytes, encrypted (below) under the table key.
 *   [n - 128, n)      an RSA signature (kept as it is: nothing here makes or checks it).
 * An entry is the file name's hash (Bob Jenkins' lookup2 of the lowercase name, initial value 0x12345678) and an
 * obfuscated word w: d = (((w ^ 0x3D3E7) << 13) | ((w ^ 0xC107FFFF) >> 19)) ^ (hash & MASK) gives the file's size
 * (d >> 8) and the index of the file stored before it (d & 0xFF; INVALID for the first file). MASK is all ones when
 * the archive's signature verifies, which it must for the game to find anything (a table that only walks with MASK 0
 * is read with 0 and the record says so). A file starts at 256 plus the padded sizes of the files before it in its
 * chain. Most of the 256 entries are decoys whose chains lead nowhere; the real files are the one chain that tiles the
 * file area exactly, from the entry whose padded end is the table's start back to the INVALID index.
 *
 * The cipher: XTEA (32 cycles, tea.c) on 8-byte blocks of two little-endian words, chained through the KEY: after each
 * block the key's words 0 and 2 are XORed with the block's first ciphertext word and words 1 and 3 with its second.
 * The table starts from TABLE_KEY (16 bytes samp.dll keeps XORed with 0xAA); a file starts from the 16 bytes of the
 * DECRYPTED table at byte (hash mod 2032), and runs over its whole padded size.
 *
 * Members: the files, named from the names SA-MP's archive holds (NAMES below: their hashes match), else by the hash
 * in eight hex digits. In the content they are in file order, each exactly its size.
 *
 * RECORD (layout SAMPSAA/1, stable): "VGSAMP1\0", the MASK (one byte: 1 all ones, 0 zero), the last file's entry
 * index (one byte: where the walk back starts), the container's first 256
 * bytes, the entry table decrypted (2048 bytes), the signature (128 bytes), then for each file in file order the bytes
 * its padding decrypts to (padded size - size; the archive tool encrypted whatever its buffer held). The container is
 * made again from these and the content; its size is 256 + the padded sizes + 2176.
 *
 * Recognised: at least 2432 bytes and the header's id and version.
 */
#include "tea.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NENT 256u
#define TABLE (NENT * 8u)       /* 2048 */
#define SIG 128u
#define HEAD 256u
#define BLK 2048u
#define TAIL (TABLE + SIG)      /* 2176 */
#define RHEAD (8u + 2u + HEAD + TABLE + SIG)

static const unsigned char TABLE_KEY_X[16] = { 0xb9, 0xea, 0x40, 0x0a, 0xa3, 0x1f, 0x01, 0x23, 0xb0, 0xea, 0x46, 0x64, 0x78, 0xaf, 0x50, 0x80 };
static const unsigned char MAGIC[8] = { 'V', 'G', 'S', 'A', 'M', 'P', '1', 0 };

/* the names the archive's files are asked for by, lowercase (their lookup2 hashes name the entries) */
static const char *const NAMES[] = {
    "ar_stats.dat", "carmods.dat", "default.dat", "default.ide", "gta.dat", "handling.cfg", "lan2.ide", "law2.ide",
    "laxref.ide", "loadscs.txd", "logo.png", "main.scm", "melee.dat", "object.dat", "ped.dat", "peds.ide", "props.ide",
    "script.img", "shopping.dat", "stream.ini", "surface.dat", "timecyc.dat", "tracks2.dat", "tracks4.dat",
    "vehicle.txd", "vehicles.ide", "weapon.dat",
};
#define NNAMES (sizeof NAMES / sizeof NAMES[0])

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static void wr32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static uint64_t padded(uint64_t n) { return (n + BLK - 1) / BLK * BLK; }

/* ---- lookup2 (Bob Jenkins, 1996, public domain), as samp.dll hashes names ---- */
#define MIX(a, b, c) do { \
    a -= b; a -= c; a ^= (c >> 13); b -= c; b -= a; b ^= (a << 8); c -= a; c -= b; c ^= (b >> 13); \
    a -= b; a -= c; a ^= (c >> 12); b -= c; b -= a; b ^= (a << 16); c -= a; c -= b; c ^= (b >> 5); \
    a -= b; a -= c; a ^= (c >> 3); b -= c; b -= a; b ^= (a << 10); c -= a; c -= b; c ^= (b >> 15); } while (0)

static uint32_t lookup2(const unsigned char *k, uint32_t length, uint32_t initval)
{
    uint32_t a = 0x9E3779B9u, b = 0x9E3779B9u, c = initval, len = length;
    while (len >= 12) {
        a += rd32(k);
        b += rd32(k + 4);
        c += rd32(k + 8);
        MIX(a, b, c);
        k += 12;
        len -= 12;
    }
    c += length;
    switch (len) {
    case 11: c += (uint32_t)k[10] << 24; /* fall through */
    case 10: c += (uint32_t)k[9] << 16; /* fall through */
    case 9: c += (uint32_t)k[8] << 8; /* fall through */
    case 8: b += (uint32_t)k[7] << 24; /* fall through */
    case 7: b += (uint32_t)k[6] << 16; /* fall through */
    case 6: b += (uint32_t)k[5] << 8; /* fall through */
    case 5: b += k[4]; /* fall through */
    case 4: a += (uint32_t)k[3] << 24; /* fall through */
    case 3: a += (uint32_t)k[2] << 16; /* fall through */
    case 2: a += (uint32_t)k[1] << 8; /* fall through */
    case 1: a += k[0]; /* fall through */
    default: break;
    }
    MIX(a, b, c);
    return c;
}

/* ---- the chained XTEA ---- */
typedef struct chain { uint32_t k[4]; } chain;

static void chain_key(chain *c, const unsigned char key[16])
{
    for (int i = 0; i < 4; ++i) c->k[i] = rd32(key + 4 * i);
}

static void chain_dec(chain *c, unsigned char *p, size_t n)
{
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint32_t v[2] = { rd32(p + i), rd32(p + i + 4) }, c0 = v[0], c1 = v[1];
        vg_xtea_decrypt(c->k, v);
        wr32(p + i, v[0]);
        wr32(p + i + 4, v[1]);
        c->k[0] ^= c0; c->k[1] ^= c1; c->k[2] ^= c0; c->k[3] ^= c1;
    }
}

static void chain_enc(chain *c, unsigned char *p, size_t n)
{
    for (size_t i = 0; i + 8 <= n; i += 8) {
        uint32_t v[2] = { rd32(p + i), rd32(p + i + 4) };
        vg_xtea_encrypt(c->k, v);
        wr32(p + i, v[0]);
        wr32(p + i + 4, v[1]);
        c->k[0] ^= v[0]; c->k[1] ^= v[1]; c->k[2] ^= v[0]; c->k[3] ^= v[1];
    }
}

static void table_key(unsigned char key[16])
{
    for (int i = 0; i < 16; ++i) key[i] = TABLE_KEY_X[i] ^ 0xAA;
}

/* ---- the layout ---- */
typedef struct file { uint32_t hash, size, ent; uint64_t at, cat; } file;   /* at: in the container; cat: in the content */
typedef struct layout {
    file f[NENT];
    unsigned nf;
    uint64_t size, content;      /* the container's and the content's sizes */
} layout;

static uint32_t entry_word(const unsigned char *table, unsigned i, uint32_t mask)
{
    uint32_t h = rd32(table + 8 * i), w = rd32(table + 8 * i + 4);
    return (((w ^ 0x3D3E7u) << 13) | ((w ^ 0xC107FFFFu) >> 19)) ^ (h & mask);
}

/* the files of a decrypted table, ending at `end` (the table's start in the container); 0 when no one chain tiles
 * [256, end) */
static int walk(const unsigned char *table, uint32_t mask, unsigned invalid, uint64_t end, layout *L)
{
    uint64_t start[NENT];
    int ok[NENT];
    unsigned last = NENT, nlast = 0;
    for (unsigned i = 0; i < NENT; ++i) {               /* each entry's start, by its chain (at most 256 links) */
        uint64_t at = HEAD;
        unsigned idx = entry_word(table, i, mask) & 0xFF, steps = 0;
        ok[i] = 1;
        while (idx != invalid) {
            if (++steps > NENT) { ok[i] = 0; break; }
            uint32_t d = entry_word(table, idx, mask);
            at += padded(d >> 8);
            idx = d & 0xFF;
        }
        start[i] = at;
        if (ok[i] && at + padded(entry_word(table, i, mask) >> 8) == end) { last = i; ++nlast; }
    }
    if (nlast != 1) return 0;
    unsigned order[NENT], n = 0;
    for (unsigned i = last; i != invalid; i = entry_word(table, i, mask) & 0xFF) {
        if (n == NENT) return 0;
        order[n++] = i;
    }
    if (start[order[n - 1]] != HEAD) return 0;
    uint64_t cat = 0;
    L->nf = n;
    for (unsigned j = 0; j < n; ++j) {
        unsigned i = order[n - 1 - j];
        file *f = &L->f[j];
        f->ent = i;
        f->hash = rd32(table + 8 * i);
        f->size = entry_word(table, i, mask) >> 8;
        f->at = start[i];
        f->cat = cat;
        cat += f->size;
        if (j && f->at != L->f[j - 1].at + padded(L->f[j - 1].size)) return 0;
    }
    L->content = cat;
    L->size = end + TAIL;
    return 1;
}

static int read_header(const vg_reader *c, unsigned char h[HEAD])
{
    if (c->size < HEAD + TAIL || c->read(c->ctx, 0, h, HEAD) != VG_OK) return 0;
    uint32_t x = rd32(h + 248) ^ rd32(h + 252);
    return (x & 0xFFFFF) == 0x83433 && ((x >> 20) & 7) == 2;
}

static unsigned invalid_index(const unsigned char h[HEAD]) { return (rd32(h + 252) >> 5) & 0xFF; }

static int sa_recognise(const vg_reader *c)
{
    unsigned char h[HEAD];
    return read_header(c, h);
}

/* header, decrypted table, mask and layout of a container */
static int open_container(const vg_reader *c, unsigned char h[HEAD], unsigned char table[TABLE], int *maskbit, layout *L, char *err, size_t errlen)
{
    if (!read_header(c, h)) { seterr(err, errlen, "sampsaa: no SA-MP archive header (id 0x83433, version 2) at 248"); return 0; }
    uint64_t end = c->size - TAIL;
    if (c->read(c->ctx, end, table, TABLE) != VG_OK) { seterr(err, errlen, "sampsaa: the entry table does not read"); return 0; }
    unsigned char key[16];
    chain k;
    table_key(key);
    chain_key(&k, key);
    chain_dec(&k, table, TABLE);
    if (walk(table, 0xFFFFFFFFu, invalid_index(h), end, L)) { *maskbit = 1; return 1; }
    if (walk(table, 0, invalid_index(h), end, L)) { *maskbit = 0; return 1; }
    seterr(err, errlen, "sampsaa: no chain of entries tiles the file area");
    return 0;
}

static void member_name(uint32_t hash, char out[16])
{
    for (size_t i = 0; i < NNAMES; ++i)
        if (lookup2((const unsigned char *)NAMES[i], (uint32_t)strlen(NAMES[i]), 0x12345678u) == hash) {
            snprintf(out, 16, "%s", NAMES[i]);
            return;
        }
    snprintf(out, 16, "%08x", (unsigned)hash);
}

typedef struct named { char name[16]; unsigned j; } named;
static int cmp_named(const void *a, const void *b) { return strcmp(((const named *)a)->name, ((const named *)b)->name); }

/* the members in path order; 0 on two of one name */
static int names_of(const layout *L, named *nm)
{
    for (unsigned j = 0; j < L->nf; ++j) {
        member_name(L->f[j].hash, nm[j].name);
        nm[j].j = j;
    }
    qsort(nm, L->nf, sizeof *nm, cmp_named);
    for (unsigned j = 1; j < L->nf; ++j)
        if (strcmp(nm[j - 1].name, nm[j].name) == 0) return 0;
    return 1;
}

static int sa_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[HEAD], table[TABLE];
    int mb;
    layout *L = malloc(sizeof *L);
    named *nm = malloc(sizeof(named) * NENT);
    int rc = VG_ERR;
    if (!L || !nm) { seterr(err, errlen, "sampsaa: out of memory"); goto done; }
    if (!open_container(c, h, table, &mb, L, err, errlen)) goto done;
    if (!names_of(L, nm)) { seterr(err, errlen, "sampsaa: two files of one name"); goto done; }
    rc = VG_OK;
    for (unsigned j = 0; j < L->nf; ++j) {
        const file *f = &L->f[nm[j].j];
        vg_extent e = { f->cat, f->size };
        vg_member m = { nm[j].name, f->size, VG_FILE, VG_IN_CONTENT, NULL, f->size ? 1 : 0, &e };
        int r = fn(user, &m);
        if (r == VG_STOP) break;
        if (r != VG_OK) { rc = r; break; }
    }
done:
    free(L);
    free(nm);
    return rc;
}

static int sa_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    unsigned char h[HEAD], table[TABLE], sig[SIG], buf[BLK];
    int mb, rc = VG_ERR;
    layout *L = malloc(sizeof *L);
    named *nm = malloc(sizeof(named) * NENT);
    if (!L || !nm) { seterr(err, errlen, "sampsaa: out of memory"); goto done; }
    if (!open_container(c, h, table, &mb, L, err, errlen)) goto done;
    if (!names_of(L, nm)) { seterr(err, errlen, "sampsaa: two files of one name"); goto done; }
    if (c->read(c->ctx, c->size - SIG, sig, SIG) != VG_OK) { seterr(err, errlen, "sampsaa: the signature does not read"); goto done; }
    unsigned char hd[10];
    memcpy(hd, MAGIC, 8);
    hd[8] = (unsigned char)mb;
    hd[9] = (unsigned char)L->f[L->nf - 1].ent;
    if (record->write(record->ctx, hd, 10) != VG_OK || record->write(record->ctx, h, HEAD) != VG_OK || record->write(record->ctx, table, TABLE) != VG_OK ||
        record->write(record->ctx, sig, SIG) != VG_OK) {
        seterr(err, errlen, "sampsaa: out of room");
        goto done;
    }
    for (unsigned j = 0; j < L->nf; ++j) {
        const file *f = &L->f[j];
        chain k;
        chain_key(&k, table + f->hash % (TABLE - 16));
        uint64_t total = padded(f->size);
        for (uint64_t at = 0; at < total; at += BLK) {
            if (c->read(c->ctx, f->at + at, buf, BLK) != VG_OK) { seterr(err, errlen, "sampsaa: a file does not read"); goto done; }
            chain_dec(&k, buf, BLK);         /* (XTEA is one to one and the chain is the ciphertext's: it encrypts back) */
            size_t body = at < f->size ? (size_t)(f->size - at < BLK ? f->size - at : BLK) : 0;
            if (body && content->write(content->ctx, buf, body) != VG_OK) { seterr(err, errlen, "sampsaa: out of room"); goto done; }
            if (body < BLK && record->write(record->ctx, buf + body, BLK - body) != VG_OK) { seterr(err, errlen, "sampsaa: out of room"); goto done; }
        }
    }
    rc = VG_OK;
done:
    free(L);
    free(nm);
    return rc;
}

typedef struct enc {
    const vg_reader *content, *record;
    unsigned char h[HEAD], table[TABLE], etable[TABLE], sig[SIG];
    layout L;
    uint64_t padat[NENT];          /* where each file's padding starts in the record */
    unsigned cur;                  /* the file the chain is in (NENT: none) */
    uint64_t next;                 /* the next byte of it the chain makes */
    chain k;
    unsigned char buf[BLK];
} enc;

static int read_record(const vg_reader *content, const vg_reader *record, enc *e, char *err, size_t errlen)
{
    unsigned char hd[10];
    if (record->size < RHEAD || record->read(record->ctx, 0, hd, 10) != VG_OK || memcmp(hd, MAGIC, 8) != 0 || hd[8] > 1) { seterr(err, errlen, "sampsaa: not its record"); return 0; }
    if (record->read(record->ctx, 10, e->h, HEAD) != VG_OK || record->read(record->ctx, 10 + HEAD, e->table, TABLE) != VG_OK ||
        record->read(record->ctx, 10 + HEAD + TABLE, e->sig, SIG) != VG_OK) {
        seterr(err, errlen, "sampsaa: the record does not read");
        return 0;
    }
    uint32_t x = rd32(e->h + 248) ^ rd32(e->h + 252);
    if ((x & 0xFFFFF) != 0x83433 || ((x >> 20) & 7) != 2) { seterr(err, errlen, "sampsaa: a damaged record"); return 0; }
    /* the file area's end: the last file's start (by its chain) and padded size */
    uint32_t mask = hd[8] ? 0xFFFFFFFFu : 0;
    unsigned inv = invalid_index(e->h), last = hd[9];
    uint64_t end = HEAD;
    for (unsigned idx = last, steps = 0; idx != inv; idx = entry_word(e->table, idx, mask) & 0xFF) {
        if (++steps > NENT) { seterr(err, errlen, "sampsaa: a damaged record"); return 0; }
        end += padded(entry_word(e->table, idx, mask) >> 8);
    }
    if (!walk(e->table, mask, inv, end, &e->L) || e->L.f[e->L.nf - 1].ent != last || e->L.content != content->size) {
        seterr(err, errlen, "sampsaa: the record's table does not tile a file area of the content's size");
        return 0;
    }
    uint64_t r = RHEAD;
    for (unsigned j = 0; j < e->L.nf; ++j) {
        e->padat[j] = r;
        r += padded(e->L.f[j].size) - e->L.f[j].size;
    }
    if (r != record->size) { seterr(err, errlen, "sampsaa: the record's padding is not the files'"); return 0; }
    return 1;
}

static void *sa_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = calloc(1, sizeof *e);
    if (!e) { seterr(err, errlen, "sampsaa: out of memory"); return NULL; }
    if (!read_record(content, record, e, err, errlen)) { free(e); return NULL; }
    e->content = content;
    e->record = record;
    memcpy(e->etable, e->table, TABLE);
    unsigned char key[16];
    chain k;
    table_key(key);
    chain_key(&k, key);
    chain_enc(&k, e->etable, TABLE);
    e->cur = NENT;
    return e;
}

static uint64_t sa_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    enc *e = sa_encoder_open(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    uint64_t n = e->L.size;
    free(e);
    return n;
}

/* block `b` (2048 bytes, from the file's start) of file j, encrypted, into e->buf */
static int file_block(enc *e, unsigned j, uint64_t b)
{
    const file *f = &e->L.f[j];
    if (e->cur != j || e->next > b * BLK) {
        e->cur = j;
        e->next = 0;
        chain_key(&e->k, e->table + f->hash % (TABLE - 16));
    }
    while (e->next <= b * BLK) {
        uint64_t at = e->next;
        size_t body = at < f->size ? (size_t)(f->size - at < BLK ? f->size - at : BLK) : 0;
        if (body && e->content->read(e->content->ctx, f->cat + at, e->buf, body) != VG_OK) return 0;
        if (body < BLK && e->record->read(e->record->ctx, e->padat[j] + (at + body - f->size), e->buf + body, BLK - body) != VG_OK) return 0;
        chain_enc(&e->k, e->buf, BLK);
        e->next += BLK;
    }
    return 1;
}

static int sa_encode(void *hd, uint64_t at, void *out, size_t n, char *err, size_t errlen)
{
    enc *e = hd;
    if (at > e->L.size || n > e->L.size - at) { seterr(err, errlen, "sampsaa: a read past the end"); return VG_ERR; }
    unsigned char *o = out;
    uint64_t end = at + n, tab = e->L.size - TAIL;
    unsigned j = 0;
    while (at < end) {
        uint64_t to;
        if (at < HEAD) {
            to = end < HEAD ? end : HEAD;
            memcpy(o, e->h + at, (size_t)(to - at));
        } else if (at >= tab) {
            to = end;
            for (uint64_t p = at; p < to; ++p) o[p - at] = p < tab + TABLE ? e->etable[p - tab] : e->sig[p - tab - TABLE];
        } else {
            while (j + 1 < e->L.nf && e->L.f[j + 1].at <= at) ++j;
            while (j > 0 && e->L.f[j].at > at) --j;
            const file *f = &e->L.f[j];
            uint64_t b = (at - f->at) / BLK, bs = f->at + b * BLK;
            if (!file_block(e, j, b)) { seterr(err, errlen, "sampsaa: the content or the record does not read"); return VG_ERR; }
            to = end < bs + BLK ? end : bs + BLK;
            memcpy(o, e->buf + (at - bs), (size_t)(to - at));
        }
        o += to - at;
        at = to;
    }
    return VG_OK;
}

static void sa_encoder_close(void *hd) { free(hd); }

const vg_plugin vg_plugin_sampsaa = {
    VG_PLUGIN_ABI,
    "SAMPSAA",
    1,
    "SA-MP's samp.saa archive (San Andreas Multiplayer 0.3.7): XTEA with a chained key, the keys samp.dll ships, files named by their lookup2 hashes",
    sa_recognise,
    sa_list,
    sa_decode,
    sa_encoded_size,
    sa_encoder_open,
    sa_encode,
    sa_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};
