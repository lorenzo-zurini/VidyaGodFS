/* nca.c - the NCA format plugin, version 1 (vgplugin.h): a Nintendo Switch content archive in PLAINTEXT, as
 * `hactool --plaintext` writes it with each present section's encryption type then set to 1 (none) and its FS header
 * hash made again (the form Eden boots inside a plaintext NSP). It reads no side inputs. It never decrypts: an NCA
 * whose header is still encrypted is not recognised, and a section still encrypted is kept whole as a member.
 *
 * THE FORMAT (little-endian; structure as hactool's nca.h, ivfc.h, pfs0.h and bktr.h describe it: hactool is ISC,
 * Copyright (c) 2018 SciresM). A 0xC00-byte HEADER: two RSA-2048 signatures (0x200), "NCA3" at 0x200, the distribution,
 * content type, key generation and key area index, the NCA's size at 0x208, the program ID, SDK version, key generation 2,
 * signature key generation, the rights ID at 0x230; four SECTION ENTRIES at 0x240 (16 bytes: start and end in 0x200-byte
 * media units, a flag byte); four FS HEADER HASHES at 0x280 (SHA-256 of each section's FS header); the key area at 0x300;
 * then four FS HEADERS of 0x200 bytes at 0x400: version, FS type (0 RomFS, 1 partition FS), hash type (2
 * HierarchicalSha256, 3 IVFC), encryption type (1 none), metadata hash type, then the hash superblock at +8, the patch
 * info (BKTR) at +0x100, the generation and secure value at +0x140, the sparse info at +0x148, the compression info at
 * +0x178, the metadata hash info at +0x1A0. Each section's bytes follow at its start:
 *
 *   HierarchicalSha256 (type 2; ExeFS, logo, meta: a PFS0). Superblock: master hash (32), block size (4), layer count
 *     (4, always 2), then the layers' (offset, size) in the section: the hash table, then the data (the PFS0 image). The
 *     table is the SHA-256 of each block of the data, the last block hashed as it is (short); the master hash is the
 *     SHA-256 of the whole table.
 *   IVFC (type 3; a RomFS). Superblock: "IVFC", a version, the master hash's size (32), the level count + 1, six level
 *     headers (offset, size, log2 of the block size, 4 reserved bytes), 0x20 bytes, the master hash at +0xC0. The last
 *     level is the data (the RomFS image); every level before it holds the SHA-256 of each block of the next (its own
 *     block size; the last block padded with zeros to a whole block), zero-padded to the level's size; the master hash is
 *     the SHA-256 of each block of level 0.
 *   A section of any other kind (still encrypted, sparse, compressed, a patch RomFS (BKTR) over a base, a hash type of
 *     SHA-3) is kept whole: its bytes are the member. (Updates are stored with their patched RomFS whole, as a normal
 *     IVFC section: decoded like a base game's.)
 *
 * CONTENT: each section's payload, back to back in the order the sections lie in the NCA: a HierarchicalSha256 or IVFC
 * section's data layer (the PFS0 or RomFS image, without its hash levels), any other section's whole bytes. MEMBERS:
 * "section<i>.pfs0", "section<i>.romfs" (by the FS type), "section<i>.raw" (i the section's index): the converter decodes a PFS0 or RomFS image by
 * its own plugin (pfs0.c, romfs.c), so every file of the game is a member by its CID.
 *
 * RECORD: the NCA as SPANS covering it in order: ZERO (zeros), LIT (bytes kept in the record: the header's fields and
 * signatures, padding that is not zero), CONTENT (a range of the content) and HASH (SHA-256
 * hashes made again on rebuild: entries [x, x + n/32) of a hash REGION, a range of the NCA cut into blocks, each hashed,
 * a short last block padded with zeros or not). Every hash level, master hash and FS header hash is a HASH span: none is
 * stored. A hash that does not come out as the NCA holds it (a damaged NCA) is kept as a LIT span of its 32 bytes (a
 * fallback, counted), so any NCA whose sections lie inside it is made again bit for bit.
 *   Layout: a 64-byte header ("VGNCA01\0", the NCA's, the content's and the literal bytes' sizes (64-bit), the number
 *   of regions and of spans (32-bit), the number of hashes kept as literals and 12 bytes of zeros), the regions (32
 *   bytes: the range's offset and size, the block size, 64-bit, the pad flag and 4 zero bytes), the spans (24 bytes: its
 *   size, its x (content offset, literal offset or first hash), 64-bit, its kind and region, 32-bit), then the literal
 *   bytes. The encoder makes hashes on demand and keeps each one it made (the levels of a 16 GiB RomFS: 32 MiB), so the
 *   header's master hashes cost one pass over the data the first time they are read.
 *
 * Bounds: regions at most 256, spans at most 2^22, the hashing a record asks for at most twice the NCA (each region's
 * referenced hashes times its block size), and no region may hash bytes that depend on itself (checked as a graph).
 */
#include "sha256.h"
#include "vgsegplug.h"

#define WHO "nca"
static const char MAGIC[8] = { 'V', 'G', 'N', 'C', 'A', '0', '1', 0 };

#define HDR 0xC00u
#define MEDIA 0x200u
#define RHEAD 64u
#define RREG 32u
#define RSPAN 24u
#define MAX_REG 256u
#define MAX_SPAN (1u << 22)
#define MAX_DEPTH 16
#define CACHE_MAX (256ull << 20)      /* one region's hashes kept, at most */
#define LIT_MAX (256ull << 20)        /* literal bytes a decode keeps, at most */
#define ZRUN 32u                      /* zeros a ZERO span takes at least */
#define CHUNK (64u << 10)

enum { SP_ZERO = 0, SP_LIT = 1, SP_CONTENT = 2, SP_HASH = 3 };
enum { SEC_NONE = 0, SEC_SHA = 1, SEC_IVFC = 2, SEC_RAW = 4 };

typedef struct region { uint64_t at, n, bs; uint32_t pad; } region;
typedef struct span { uint64_t at, n, x; uint32_t kind, reg; } span;

static void p32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = (unsigned char)(v >> (8 * i)); }
static void p64(unsigned char *p, uint64_t v) { p32(p, (uint32_t)v); p32(p + 4, (uint32_t)(v >> 32)); }
static uint64_t nblocks(const region *r) { return r->bs ? r->n / r->bs + (r->n % r->bs != 0) : 0; }

/* ---- the header: what each section is --------------------------------------------------------------------------- */

typedef struct section {
    int kind;                  /* SEC_* (SEC_NONE: absent) */
    uint64_t s0, s1;           /* its range of the NCA */
    uint64_t data_at, data_n;  /* its payload (a member), NCA offsets */
    const char *ext;
} section;

typedef struct plan {
    section sec[4];
    region reg[64];
    size_t nreg;
    span piece[64];            /* CONTENT and HASH spans, unsorted (at set) */
    size_t npiece;
} plan;

static int add_region(plan *p, uint64_t at, uint64_t n, uint64_t bs, uint32_t pad)
{
    if (p->nreg == 64) return -1;
    region r = { at, n, bs, pad };
    p->reg[p->nreg] = r;
    return (int)p->nreg++;
}
static void add_piece(plan *p, uint32_t kind, uint64_t at, uint64_t n, uint64_t x, int reg)
{
    if (p->npiece == 64 || !n) return;
    span s = { at, n, x, kind, reg < 0 ? 0u : (uint32_t)reg };
    p->piece[p->npiece++] = s;
}
/* a HASH piece of at most cap bytes at `at`: as many of region r's hashes as fit (and it has) */
static void add_hashes(plan *p, uint64_t at, uint64_t cap, int r)
{
    if (r < 0) return;
    uint64_t k = nblocks(&p->reg[r]);
    if (k > cap / 32) k = cap / 32;
    add_piece(p, SP_HASH, at, k * 32, 0, r);
}

static int nonzero(const unsigned char *p, size_t n) { for (size_t i = 0; i < n; ++i) if (p[i]) return 1; return 0; }

/* a range [a, a+n) inside [0, lim) */
static int inside(uint64_t a, uint64_t n, uint64_t lim) { return a <= lim && n <= lim - a; }

/* the section i's structure from its FS header; the kind it is read as */
static int read_section(const unsigned char *h, int i, plan *p)
{
    section *S = &p->sec[i];
    const unsigned char *fs = h + 0x400 + 0x200 * i, *sb = fs + 8;
    uint64_t len = S->s1 - S->s0;
    int fs_pfs = fs[2] == 1;
    S->ext = fs_pfs ? "pfs0" : "romfs";
    int sparse = nonzero(fs + 0x148, 0x30), compressed = nonzero(fs + 0x178, 0x28);
    uint64_t patch = le64(fs + 0x108);   /* a patch RomFS's indirect table: not ours (kept whole) */
    if (fs[4] != 1 || sparse || compressed || patch) return SEC_RAW;
    if (fs[3] == 2) {
        uint64_t bs = le32(sb + 0x20), layers = le32(sb + 0x24);
        uint64_t ht = le64(sb + 0x28), htn = le64(sb + 0x30), da = le64(sb + 0x38), dn = le64(sb + 0x40);
        if (layers != 2 || !bs || !inside(ht, htn, len) || !inside(da, dn, len) || (ht < da + dn && da < ht + htn && htn && dn)) return SEC_RAW;
        int data = add_region(p, S->s0 + da, dn, bs, 0);
        int table = add_region(p, S->s0 + ht, htn, htn ? htn : 1, 0);
        add_hashes(p, S->s0 + ht, htn, data);
        add_hashes(p, 0x400 + 0x200 * (uint64_t)i + 8, 32, table);
        S->data_at = S->s0 + da; S->data_n = dn;
        return SEC_SHA;
    }
    if (fs[3] == 3) {
        uint32_t mhs = le32(sb + 8), nl = le32(sb + 12);
        if (memcmp(sb, "IVFC", 4) != 0 || nl < 3 || nl > 7 || mhs % 32 || 0xC0 + mhs > 0x138) return SEC_RAW;
        uint32_t count = nl - 1;
        uint64_t at[6], n[6], bs[6];
        for (uint32_t k = 0; k < count; ++k) {
            const unsigned char *L = sb + 16 + 24 * k;
            uint32_t order = le32(L + 16);
            at[k] = le64(L); n[k] = le64(L + 8);
            if (order < 5 || order > 24 || !inside(at[k], n[k], len)) return SEC_RAW;
            bs[k] = 1ull << order;
            for (uint32_t j = 0; j < k; ++j) if (at[k] < at[j] + n[j] && at[j] < at[k] + n[k] && n[k] && n[j]) return SEC_RAW;
        }
        int r[6];
        for (uint32_t k = 0; k < count; ++k) r[k] = add_region(p, S->s0 + at[k], n[k], bs[k], 1);
        for (uint32_t k = 0; k + 1 < count; ++k) add_hashes(p, S->s0 + at[k], n[k], r[k + 1]);
        add_hashes(p, 0x400 + 0x200 * (uint64_t)i + 8 + 0xC0, mhs, r[0]);
        S->data_at = S->s0 + at[count - 1]; S->data_n = n[count - 1];
        return SEC_IVFC;
    }
    return SEC_RAW;
}

/* the plan of an NCA of `size` bytes from its header h (0xC00 bytes): every section and its pieces. VG_OK or VG_ERR. */
static int make_plan(const unsigned char *h, uint64_t size, plan *p, char *err, size_t errlen)
{
    memset(p, 0, sizeof *p);
    if (size < HDR || memcmp(h + 0x200, "NCA3", 4) != 0) { seterr(err, errlen, "nca: not a plaintext NCA (no \"NCA3\" at 0x200)"); return VG_ERR; }
    if (le64(h + 0x208) != size) { seterr(err, errlen, "nca: its header gives %llu bytes, the file is %llu", (unsigned long long)le64(h + 0x208), (unsigned long long)size); return VG_ERR; }
    int present = 0;
    for (int i = 0; i < 4; ++i) {
        uint64_t st = le32(h + 0x240 + 16 * i), en = le32(h + 0x244 + 16 * i);
        if (!en) continue;
        st *= MEDIA; en *= MEDIA;
        if (st < HDR || en <= st || en > size) { seterr(err, errlen, "nca: section %d's range is outside the NCA", i); return VG_ERR; }
        for (int j = 0; j < i; ++j)
            if (p->sec[j].kind && st < p->sec[j].s1 && p->sec[j].s0 < en) { seterr(err, errlen, "nca: sections %d and %d overlap", j, i); return VG_ERR; }
        p->sec[i].s0 = st; p->sec[i].s1 = en;
        p->sec[i].kind = SEC_RAW;
        present++;
    }
    if (!present) { seterr(err, errlen, "nca: no sections"); return VG_ERR; }
    for (int i = 0; i < 4; ++i) {
        section *S = &p->sec[i];
        if (!S->kind) continue;
        size_t r0 = p->nreg, q0 = p->npiece;
        S->kind = read_section(h, i, p);
        if (S->kind == SEC_RAW) {   /* whatever it added is taken back: the whole section is the member */
            p->nreg = r0; p->npiece = q0;
            S->data_at = S->s0; S->data_n = S->s1 - S->s0;
            S->ext = "raw";
        }
        add_piece(p, SP_CONTENT, S->data_at, S->data_n, 0, -1);
        /* the FS header's hash */
        int fr = add_region(p, 0x400 + 0x200 * (uint64_t)i, 0x200, 0x200, 0);
        add_hashes(p, 0x280 + 0x20 * (uint64_t)i, 32, fr);
    }
    return VG_OK;
}

static int read_plan(const vg_reader *c, plan *p, char *err, size_t errlen)
{
    unsigned char h[HDR];
    if (c->size < HDR || rd(c, 0, h, HDR) != VG_OK) { seterr(err, errlen, "nca: shorter than its header"); return VG_ERR; }
    return make_plan(h, c->size, p, err, errlen);
}

/* ---- the encoder: spans over content + literals, hashes made on demand ------------------------------------------- */

typedef struct hcache { unsigned char *h, *have; int tried; } hcache;

typedef struct nenc {
    const vg_reader *content;
    const vg_reader *lit;      /* literal bytes from lit_base */
    uint64_t lit_base, lit_n;
    uint64_t size, content_n;
    region *reg;
    size_t nreg;
    span *sp;
    size_t nsp;
    hcache *hc;
    unsigned char *scratch[MAX_DEPTH + 1];
    char *err;
    size_t errlen;
} nenc;

static const unsigned char ZEROS[4096];

static int enc_read(nenc *e, uint64_t at, unsigned char *buf, size_t n, int depth);

/* hash j of region r into out */
static int hash_get(nenc *e, uint32_t r, uint64_t j, unsigned char out[32], int depth)
{
    const region *R = &e->reg[r];
    hcache *C = &e->hc[r];
    uint64_t nb = nblocks(R);
    if (j >= nb) { seterr(e->err, e->errlen, "nca: hash %llu of a region of %llu blocks", (unsigned long long)j, (unsigned long long)nb); return VG_ERR; }
    if (!C->tried) {
        C->tried = 1;
        if (nb * 32 <= CACHE_MAX) { C->h = malloc((size_t)nb * 32); C->have = calloc((size_t)(nb + 7) / 8, 1); }
        if (!C->h || !C->have) { free(C->h); free(C->have); C->h = C->have = NULL; }
    }
    if (C->have && (C->have[j / 8] >> (j % 8) & 1)) { memcpy(out, C->h + j * 32, 32); return VG_OK; }
    if (depth >= MAX_DEPTH) { seterr(e->err, e->errlen, "nca: hashes nested too deep"); return VG_ERR; }
    if (!e->scratch[depth] && !(e->scratch[depth] = malloc(CHUNK))) { seterr(e->err, e->errlen, "nca: out of memory"); return VG_ERR; }
    unsigned char *b = e->scratch[depth];
    uint64_t from = R->at + j * R->bs, left = R->n - j * R->bs < R->bs ? R->n - j * R->bs : R->bs, pad = R->pad ? R->bs - left : 0;
    vg_sha256 s;
    vg_sha256_init(&s);
    while (left) {
        size_t k = left < CHUNK ? (size_t)left : CHUNK;
        if (enc_read(e, from, b, k, depth + 1) != VG_OK) return VG_ERR;
        vg_sha256_update(&s, b, k);
        from += k; left -= k;
    }
    while (pad) { size_t k = pad < sizeof ZEROS ? (size_t)pad : sizeof ZEROS; vg_sha256_update(&s, ZEROS, k); pad -= k; }
    vg_sha256_final(&s, out);
    if (C->have) { memcpy(C->h + j * 32, out, 32); C->have[j / 8] |= (unsigned char)(1u << (j % 8)); }
    return VG_OK;
}

/* the span holding byte `at` (the spans tile [0, size)) */
static size_t find_span(const nenc *e, uint64_t at)
{
    size_t lo = 0, hi = e->nsp;
    while (hi - lo > 1) { size_t m = lo + (hi - lo) / 2; if (e->sp[m].at <= at) lo = m; else hi = m; }
    return lo;
}

static int enc_read(nenc *e, uint64_t at, unsigned char *buf, size_t n, int depth)
{
    if (!n) return VG_OK;
    if (at > e->size || n > e->size - at) { seterr(e->err, e->errlen, "nca: a read past the end"); return VG_ERR; }
    size_t i = find_span(e, at);
    while (n) {
        const span *s = &e->sp[i];
        uint64_t off = at - s->at;
        size_t k = s->n - off < n ? (size_t)(s->n - off) : n;
        switch (s->kind) {
        case SP_ZERO: memset(buf, 0, k); break;
        case SP_LIT:
            if (rd(e->lit, e->lit_base + s->x + off, buf, k) != VG_OK) { seterr(e->err, e->errlen, "nca: the record's literal bytes do not read"); return VG_ERR; }
            break;
        case SP_CONTENT:
            if (rd(e->content, s->x + off, buf, k) != VG_OK) { seterr(e->err, e->errlen, "nca: the content does not read"); return VG_ERR; }
            break;
        default: {
            uint64_t o = off;
            unsigned char h[32];
            while (o < off + k) {
                uint64_t j = s->x + o / 32, w = o % 32, m = 32 - w < off + k - o ? 32 - w : off + k - o;
                if (hash_get(e, s->reg, j, h, depth) != VG_OK) return VG_ERR;
                memcpy(buf + (o - off), h + w, (size_t)m);
                o += m;
            }
        }
        }
        buf += k; at += k; n -= k; ++i;
    }
    return VG_OK;
}

static void enc_free(nenc *e)
{
    if (!e) return;
    if (e->hc) for (size_t r = 0; r < e->nreg; ++r) { free(e->hc[r].h); free(e->hc[r].have); }
    for (int d = 0; d <= MAX_DEPTH; ++d) free(e->scratch[d]);
    free(e->hc); free(e->reg); free(e->sp);
    memset(e, 0, sizeof *e);
}

/* checks regions + spans (spans' at set from their sizes) and makes the caches: VG_OK, or VG_ERR with err */
static int enc_check(nenc *e)
{
    uint64_t at = 0, cx = 0;
    for (size_t i = 0; i < e->nsp; ++i) {
        span *s = &e->sp[i];
        if (!s->n || s->n > e->size - at) { seterr(e->err, e->errlen, "nca: the record's spans do not cover the NCA"); return VG_ERR; }
        s->at = at;
        at += s->n;
        switch (s->kind) {
        case SP_ZERO: if (s->x || s->reg) goto bad; break;
        case SP_LIT: if (s->reg || s->x > e->lit_n || s->n > e->lit_n - s->x) goto bad; break;
        case SP_CONTENT: if (s->reg || s->x != cx) goto bad; cx += s->n; break;
        case SP_HASH:
            if (s->reg >= e->nreg || s->n % 32 || s->x > nblocks(&e->reg[s->reg]) || s->n / 32 > nblocks(&e->reg[s->reg]) - s->x) goto bad;
            break;
        default: goto bad;
        }
    }
    if (at != e->size || cx != e->content_n) { seterr(e->err, e->errlen, "nca: the record's spans do not cover the NCA and its content"); return VG_ERR; }
    /* the hashing it asks for, and that no region hashes itself (through others) */
    uint64_t work = 0;
    for (size_t r = 0; r < e->nreg; ++r) {
        const region *R = &e->reg[r];
        if (!R->bs || !inside(R->at, R->n, e->size)) goto bad;
    }
    for (size_t i = 0; i < e->nsp; ++i)
        if (e->sp[i].kind == SP_HASH) {
            const region *R = &e->reg[e->sp[i].reg];
            uint64_t per = R->pad ? R->bs : (R->bs < R->n ? R->bs : R->n);
            uint64_t k = e->sp[i].n / 32;
            if (per && k > (UINT64_MAX - work) / per) goto heavy;
            work += k * per;
        }
    if (work > 2 * e->size + (1u << 20)) goto heavy;
    {
        size_t nr = e->nreg;
        unsigned char *dep = calloc(nr * nr + 1, 1);
        uint32_t *lvl = calloc(nr + 1, sizeof *lvl);
        if (!dep || !lvl) { free(dep); free(lvl); seterr(e->err, e->errlen, "nca: out of memory"); return VG_ERR; }
        for (size_t r = 0; r < nr; ++r) {
            const region *R = &e->reg[r];
            if (!R->n) continue;
            for (size_t i = find_span(e, R->at); i < e->nsp && e->sp[i].at < R->at + R->n; ++i)
                if (e->sp[i].kind == SP_HASH) dep[r * nr + e->sp[i].reg] = 1;
        }
        int changed = 1;
        size_t round = 0;
        while (changed && round++ <= nr) {
            changed = 0;
            for (size_t r = 0; r < nr; ++r)
                for (size_t q = 0; q < nr; ++q)
                    if (dep[r * nr + q] && lvl[r] <= lvl[q]) { lvl[r] = lvl[q] + 1; changed = 1; }
        }
        free(dep); free(lvl);
        if (changed) { seterr(e->err, e->errlen, "nca: the record's hashes depend on themselves"); return VG_ERR; }
    }
    e->hc = calloc(e->nreg + 1, sizeof *e->hc);
    if (!e->hc) { seterr(e->err, e->errlen, "nca: out of memory"); return VG_ERR; }
    return VG_OK;
bad:
    seterr(e->err, e->errlen, "nca: the record's spans or regions are broken");
    return VG_ERR;
heavy:
    seterr(e->err, e->errlen, "nca: the record asks for more hashing than its NCA holds");
    return VG_ERR;
}

/* ---- the record ----------------------------------------------------------------------------------------------- */

typedef struct rhead { uint64_t size, content_n, lit_n; uint32_t nreg, nsp; uint32_t fallbacks; } rhead;

static int read_rhead(const vg_reader *rec, rhead *h, char *err, size_t errlen)
{
    unsigned char b[RHEAD];
    if (rec->size < RHEAD || rd(rec, 0, b, RHEAD) != VG_OK || memcmp(b, MAGIC, 8) != 0) { seterr(err, errlen, "nca: not an NCA record"); return VG_ERR; }
    h->size = le64(b + 8); h->content_n = le64(b + 16); h->lit_n = le64(b + 24);
    h->nreg = le32(b + 32); h->nsp = le32(b + 36); h->fallbacks = le32(b + 40);
    if (h->nreg > MAX_REG || h->nsp > MAX_SPAN || !h->nsp || nonzero(b + 44, 20) ||
        rec->size != RHEAD + (uint64_t)h->nreg * RREG + (uint64_t)h->nsp * RSPAN + h->lit_n) { seterr(err, errlen, "nca: the record's header is broken"); return VG_ERR; }
    return VG_OK;
}

static uint64_t nca_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    rhead h;
    if (read_rhead(record, &h, err, errlen) != VG_OK) return UINT64_MAX;
    if (content->size != h.content_n) { seterr(err, errlen, "nca: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)h.content_n); return UINT64_MAX; }
    return h.size;
}

static int enc_load(nenc *e, const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    memset(e, 0, sizeof *e);
    e->err = err; e->errlen = errlen;
    rhead h;
    if (read_rhead(record, &h, err, errlen) != VG_OK) return VG_ERR;
    if (content->size != h.content_n) { seterr(err, errlen, "nca: the content is %llu bytes, the record wants %llu", (unsigned long long)content->size, (unsigned long long)h.content_n); return VG_ERR; }
    e->content = content; e->lit = record;
    e->size = h.size; e->content_n = h.content_n; e->lit_n = h.lit_n;
    e->nreg = h.nreg; e->nsp = h.nsp;
    e->lit_base = RHEAD + (uint64_t)h.nreg * RREG + (uint64_t)h.nsp * RSPAN;
    size_t tn = (size_t)h.nreg * RREG + (size_t)h.nsp * RSPAN;
    unsigned char *t = malloc(tn + 1);
    e->reg = calloc(h.nreg + 1, sizeof *e->reg);
    e->sp = calloc(h.nsp, sizeof *e->sp);
    if (!t || !e->reg || !e->sp) { free(t); enc_free(e); seterr(err, errlen, "nca: out of memory"); return VG_ERR; }
    if (rd(record, RHEAD, t, tn) != VG_OK) { free(t); enc_free(e); seterr(err, errlen, "nca: the record does not read"); return VG_ERR; }
    int ok = 1;
    for (uint32_t r = 0; r < h.nreg; ++r) {
        const unsigned char *q = t + r * RREG;
        region R = { le64(q), le64(q + 8), le64(q + 16), le32(q + 24) };
        if (R.pad > 1 || le32(q + 28)) ok = 0;
        e->reg[r] = R;
    }
    for (uint32_t i = 0; i < h.nsp; ++i) {
        const unsigned char *q = t + (size_t)h.nreg * RREG + (size_t)i * RSPAN;
        span s = { 0, le64(q), le64(q + 8), le32(q + 16), le32(q + 20) };
        e->sp[i] = s;
    }
    free(t);
    e->err = err; e->errlen = errlen;
    if (!ok) { enc_free(e); seterr(err, errlen, "nca: the record's regions are broken"); return VG_ERR; }
    if (enc_check(e) != VG_OK) { enc_free(e); return VG_ERR; }
    return VG_OK;
}

static void *nca_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    nenc *e = malloc(sizeof *e);
    if (!e) { seterr(err, errlen, "nca: out of memory"); return NULL; }
    if (enc_load(e, content, record, err, errlen) != VG_OK) { free(e); return NULL; }
    return e;
}

static int nca_encode(void *enc, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    nenc *e = enc;
    e->err = err; e->errlen = errlen;
    return enc_read(e, at, buf, n, 0);
}

static void nca_encoder_close(void *enc)
{
    if (!enc) return;
    enc_free(enc);
    free(enc);
}

/* ---- list ------------------------------------------------------------------------------------------------------ */

static int nca_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    plan p;
    if (read_plan(c, &p, err, errlen) != VG_OK) return VG_ERR;
    /* content: the payloads in the order they lie in the NCA */
    int ord[4], n = 0;
    for (int i = 0; i < 4; ++i) if (p.sec[i].kind) ord[n++] = i;
    for (int a = 1; a < n; ++a) for (int b = a; b > 0 && p.sec[ord[b]].data_at < p.sec[ord[b - 1]].data_at; --b) { int t = ord[b]; ord[b] = ord[b - 1]; ord[b - 1] = t; }
    uint64_t cat[4] = { 0 }, x = 0;
    for (int k = 0; k < n; ++k) { cat[ord[k]] = x; x += p.sec[ord[k]].data_n; }
    for (int i = 0; i < 4; ++i) {
        const section *S = &p.sec[i];
        if (!S->kind) continue;
        char path[32];
        snprintf(path, sizeof path, "section%d.%s", i, S->ext);
        vg_extent ex = { cat[i], S->data_n };
        vg_member m = { path, S->data_n, VG_FILE, VG_IN_CONTENT, NULL, S->data_n ? 1u : 0u, S->data_n ? &ex : NULL };
        int r = fn(user, &m);
        if (r == VG_STOP) return VG_OK;
        if (r != VG_OK) { seterr(err, errlen, "nca: listing stopped"); return VG_ERR; }
    }
    return VG_OK;
}

/* ---- decode ---------------------------------------------------------------------------------------------------- */

typedef struct grow { unsigned char *p; size_t n, cap; } grow;
static int grow_put(grow *g, const void *b, size_t n)
{
    if (g->n + n > g->cap) {
        size_t c = g->cap ? g->cap : 4096;
        while (c < g->n + n) c *= 2;
        unsigned char *q = realloc(g->p, c);
        if (!q) return VG_ERR;
        g->p = q; g->cap = c;
    }
    memcpy(g->p + g->n, b, n);
    g->n += n;
    return VG_OK;
}

typedef struct spans { span *s; size_t n, cap; } spans;
static int spans_add(spans *S, uint32_t kind, uint64_t at, uint64_t n, uint64_t x, uint32_t reg)
{
    if (!n) return VG_OK;
    if (S->n && kind == SP_LIT && S->s[S->n - 1].kind == SP_LIT && S->s[S->n - 1].x + S->s[S->n - 1].n == x) { S->s[S->n - 1].n += n; return VG_OK; }
    if (S->n && kind == SP_ZERO && S->s[S->n - 1].kind == SP_ZERO) { S->s[S->n - 1].n += n; return VG_OK; }
    if (S->n == S->cap) {
        size_t c = S->cap ? S->cap * 2 : 64;
        span *q = realloc(S->s, c * sizeof *q);
        if (!q) return VG_ERR;
        S->s = q; S->cap = c;
    }
    span s = { at, n, x, kind, reg };
    S->s[S->n++] = s;
    return VG_OK;
}

/* the gap [a, b) of the container as ZERO and LIT spans */
static int fill_gap(const vg_reader *c, uint64_t a, uint64_t b, spans *S, grow *lit, unsigned char *buf)
{
    uint64_t zrun = 0, zfrom = a;
    while (a < b) {
        size_t k = b - a < CHUNK ? (size_t)(b - a) : CHUNK;
        if (rd(c, a, buf, k) != VG_OK) return VG_ERR;
        for (size_t i = 0; i < k; ++i) {
            if (!buf[i]) { if (!zrun) zfrom = a + i; ++zrun; continue; }
            if (zrun >= ZRUN) { if (spans_add(S, SP_ZERO, zfrom, zrun, 0, 0) != VG_OK) return VG_ERR; }
            else if (zrun) { if (spans_add(S, SP_LIT, zfrom, zrun, lit->n, 0) != VG_OK || grow_put(lit, ZEROS, (size_t)zrun) != VG_OK) return VG_ERR; }
            zrun = 0;
            if (spans_add(S, SP_LIT, a + i, 1, lit->n, 0) != VG_OK || grow_put(lit, buf + i, 1) != VG_OK) return VG_ERR;
            if (lit->n > LIT_MAX) return VG_ERR;
        }
        a += k;
    }
    if (zrun >= ZRUN) return spans_add(S, SP_ZERO, zfrom, zrun, 0, 0);
    if (zrun) return spans_add(S, SP_LIT, zfrom, zrun, lit->n, 0) != VG_OK || grow_put(lit, ZEROS, (size_t)zrun) != VG_OK ? VG_ERR : VG_OK;
    return VG_OK;
}

/* a reader of the decode's content: the container's bytes at its CONTENT spans */
typedef struct cview { const vg_reader *c; const span *s; size_t n; } cview;
static int cview_read(void *ctx, uint64_t at, void *buf, size_t n)
{
    const cview *v = ctx;
    unsigned char *o = buf;
    size_t lo = 0, hi = v->n;
    while (hi - lo > 1) { size_t m = lo + (hi - lo) / 2; if (v->s[m].x <= at) lo = m; else hi = m; }
    for (size_t i = lo; n && i < v->n; ++i) {
        const span *s = &v->s[i];
        if (at < s->x || at >= s->x + s->n) return VG_ERR;
        size_t k = s->x + s->n - at < n ? (size_t)(s->x + s->n - at) : n;
        if (rd(v->c, s->at + (at - s->x), o, k) != VG_OK) return VG_ERR;
        o += k; at += k; n -= k;
    }
    return n ? VG_ERR : VG_OK;
}
typedef struct mview { const unsigned char *p; } mview;
static int mview_read(void *ctx, uint64_t at, void *buf, size_t n) { memcpy(buf, ((const mview *)ctx)->p + at, n); return VG_OK; }

static int cmp_at(const void *a, const void *b)
{
    const span *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at;
}

static int write_record(vg_writer *w, uint64_t size, uint64_t content_n, const grow *lit, const region *reg, size_t nreg,
                        const span *sp, size_t nsp, uint32_t fallbacks)
{
    unsigned char h[RHEAD] = { 0 };
    memcpy(h, MAGIC, 8);
    p64(h + 8, size); p64(h + 16, content_n); p64(h + 24, lit->n);
    p32(h + 32, (uint32_t)nreg); p32(h + 36, (uint32_t)nsp); p32(h + 40, fallbacks);
    if (w->write(w->ctx, h, RHEAD) != VG_OK) return VG_ERR;
    for (size_t r = 0; r < nreg; ++r) {
        unsigned char q[RREG] = { 0 };
        p64(q, reg[r].at); p64(q + 8, reg[r].n); p64(q + 16, reg[r].bs); p32(q + 24, reg[r].pad);
        if (w->write(w->ctx, q, RREG) != VG_OK) return VG_ERR;
    }
    for (size_t i = 0; i < nsp; ++i) {
        unsigned char q[RSPAN];
        p64(q, sp[i].n); p64(q + 8, sp[i].x); p32(q + 16, sp[i].kind); p32(q + 20, sp[i].reg);
        if (w->write(w->ctx, q, RSPAN) != VG_OK) return VG_ERR;
    }
    return lit->n ? w->write(w->ctx, lit->p, lit->n) : VG_OK;
}

#define VERIFY_WHOLE (256ull << 20)   /* decode makes the whole NCA again from its record when it is this big or less */

static int grow_write(void *ctx, const void *b, size_t n) { return grow_put(ctx, b, n); }

/* the spans T with region r's hash spans checked against the NCA: a hash that differs becomes a LIT span of its bytes */
static int settle_region(nenc *e, const vg_reader *c, uint32_t r, const spans *S, spans *T, grow *lit, uint32_t *fallbacks)
{
    for (size_t i = 0; i < S->n; ++i) {
        span s = S->s[i];
        if (s.kind != SP_HASH || s.reg != r) {
            if (spans_add(T, s.kind, s.at, s.n, s.x, s.reg) != VG_OK) goto oom;
            continue;
        }
        for (uint64_t k = 0; k < s.n / 32; ++k) {
            unsigned char h[32], o[32];
            if (hash_get(e, r, s.x + k, h, 0) != VG_OK) return VG_ERR;
            if (rd(c, s.at + 32 * k, o, 32) != VG_OK) { seterr(e->err, e->errlen, "nca: the NCA does not read"); return VG_ERR; }
            if (memcmp(h, o, 32) == 0) {
                span *l = T->n ? &T->s[T->n - 1] : NULL;
                if (l && l->kind == SP_HASH && l->reg == r && l->at + l->n == s.at + 32 * k && l->x + l->n / 32 == s.x + k) l->n += 32;
                else if (spans_add(T, SP_HASH, s.at + 32 * k, 32, s.x + k, r) != VG_OK) goto oom;
            } else {
                ++*fallbacks;
                if (spans_add(T, SP_LIT, s.at + 32 * k, 32, lit->n, 0) != VG_OK || grow_put(lit, o, 32) != VG_OK) goto oom;
            }
        }
    }
    return VG_OK;
oom:
    seterr(e->err, e->errlen, "nca: out of memory");
    return VG_ERR;
}

/* bytes [a, a+n) as the encoder makes them equal the NCA's */
static int same_bytes(nenc *e, const vg_reader *c, uint64_t a, uint64_t n, unsigned char *o, unsigned char *b)
{
    while (n) {
        size_t k = n < (1u << 20) ? (size_t)n : (1u << 20);
        if (enc_read(e, a, o, k, 0) != VG_OK || rd(c, a, b, k) != VG_OK || memcmp(o, b, k) != 0) return 0;
        a += k; n -= k;
    }
    return 1;
}

static int nca_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    plan p;
    if (read_plan(c, &p, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    spans S = { 0 };
    grow lit = { 0 }, rec = { 0 };
    unsigned char *buf = malloc(1u << 20), *o = malloc(1u << 20);
    span *cs = NULL;
    uint32_t *lvl = NULL, *ord = NULL;
    nenc v, e;                 /* v: the hashes made and checked; e: the record read back */
    memset(&v, 0, sizeof v);
    memset(&e, 0, sizeof e);
    uint32_t fallbacks = 0;
    if (!buf || !o) goto oom;
    /* the pieces in place, the gaps between them */
    qsort(p.piece, p.npiece, sizeof *p.piece, cmp_at);
    uint64_t at = 0, cx = 0;
    for (size_t i = 0; i < p.npiece; ++i) {
        span *q = &p.piece[i];
        if (q->at < at) { seterr(err, errlen, "nca: its hash levels and data overlap"); goto done; }
        if (fill_gap(c, at, q->at, &S, &lit, buf) != VG_OK) goto gap;
        if (q->kind == SP_CONTENT) { q->x = cx; cx += q->n; }
        if (spans_add(&S, q->kind, q->at, q->n, q->x, q->reg) != VG_OK) goto oom;
        at = q->at + q->n;
    }
    if (fill_gap(c, at, c->size, &S, &lit, buf) != VG_OK) goto gap;
    /* the content's view of the container, for the hashes made from it */
    size_t ncs = 0;
    if (!(cs = malloc((S.n + 1) * sizeof *cs))) goto oom;
    for (size_t i = 0; i < S.n; ++i) if (S.s[i].kind == SP_CONTENT) cs[ncs++] = S.s[i];
    cview cv = { c, cs, ncs };
    vg_reader cvr = { &cv, cx, cview_read };
    /* every hash made again and compared, region by region from the data up (a region's hashes are made from bytes
     * whose own hash spans are settled before it) */
    size_t nreg = p.nreg;
    lvl = calloc(nreg + 1, sizeof *lvl); ord = calloc(nreg + 1, sizeof *ord);
    v.hc = calloc(nreg + 1, sizeof *v.hc);
    if (!lvl || !ord || !v.hc) goto oom;
    for (size_t round = 0; round <= nreg; ++round)
        for (size_t r = 0; r < nreg; ++r)
            for (size_t i = 0; i < S.n; ++i)
                if (S.s[i].kind == SP_HASH && S.s[i].at < p.reg[r].at + p.reg[r].n && p.reg[r].at < S.s[i].at + S.s[i].n && lvl[r] <= lvl[S.s[i].reg])
                    lvl[r] = lvl[S.s[i].reg] + 1;
    for (size_t r = 0; r < nreg; ++r) ord[r] = (uint32_t)r;
    for (size_t a = 1; a < nreg; ++a) for (size_t b = a; b > 0 && lvl[ord[b]] < lvl[ord[b - 1]]; --b) { uint32_t t = ord[b]; ord[b] = ord[b - 1]; ord[b - 1] = t; }
    mview lv = { NULL };
    vg_reader litr = { &lv, 0, mview_read };
    v.content = &cvr; v.lit = &litr;
    v.size = c->size; v.content_n = cx;
    v.reg = p.reg; v.nreg = nreg;
    v.err = err; v.errlen = errlen;
    for (size_t oi = 0; oi < nreg; ++oi) {
        spans T = { 0 };
        lv.p = lit.p; litr.size = lit.n;
        v.sp = S.s; v.nsp = S.n; v.lit_n = lit.n;
        if (settle_region(&v, c, ord[oi], &S, &T, &lit, &fallbacks) != VG_OK) { free(T.s); goto done; }
        free(S.s);
        S = T;
    }
    /* the record, read back as the encoder reads it: its regions and spans must be the ones just settled (then the
     * hashes made above are its hashes), and it makes the NCA again: whole when the NCA is small, else its header, every
     * literal and zero span and the first MiB of every hash span */
    vg_writer rw = { &rec, grow_write };
    if (write_record(&rw, c->size, cx, &lit, p.reg, nreg, S.s, S.n, fallbacks) != VG_OK) goto oom;
    mview rv = { rec.p };
    vg_reader rr = { &rv, rec.n, mview_read };
    if (enc_load(&e, &cvr, &rr, err, errlen) != VG_OK) goto done;
    int same = e.nreg == nreg && e.nsp == S.n;
    for (size_t r = 0; r < nreg && same; ++r)
        same = e.reg[r].at == p.reg[r].at && e.reg[r].n == p.reg[r].n && e.reg[r].bs == p.reg[r].bs && e.reg[r].pad == p.reg[r].pad;
    for (size_t i = 0; i < S.n && same; ++i)
        same = e.sp[i].at == S.s[i].at && e.sp[i].n == S.s[i].n && e.sp[i].x == S.s[i].x && e.sp[i].kind == S.s[i].kind && e.sp[i].reg == S.s[i].reg;
    if (!same) { seterr(err, errlen, "nca: the record does not read back as written"); goto done; }
    if (c->size > VERIFY_WHOLE) { hcache *t = e.hc; e.hc = v.hc; v.hc = t; }
    if (c->size <= VERIFY_WHOLE) same = same_bytes(&e, c, 0, c->size, o, buf);
    else {
        same = same_bytes(&e, c, 0, HDR, o, buf);
        for (size_t i = 0; i < e.nsp && same; ++i)
            if (e.sp[i].kind != SP_CONTENT) same = same_bytes(&e, c, e.sp[i].at, e.sp[i].kind == SP_HASH && e.sp[i].n > (1u << 20) ? (1u << 20) : e.sp[i].n, o, buf);
    }
    if (!same) { seterr(err, errlen, "nca: the record does not make the NCA again"); goto done; }
    /* the content: the payloads in place order */
    for (size_t i = 0; i < ncs; ++i)
        for (uint64_t a = cs[i].at; a < cs[i].at + cs[i].n;) {
            size_t k = cs[i].at + cs[i].n - a < (1u << 20) ? (size_t)(cs[i].at + cs[i].n - a) : (1u << 20);
            if (rd(c, a, buf, k) != VG_OK) { seterr(err, errlen, "nca: the NCA does not read"); goto done; }
            if (content->write(content->ctx, buf, k) != VG_OK) { seterr(err, errlen, "nca: the content's writer refused"); goto done; }
            a += k;
        }
    if (record->write(record->ctx, rec.p, rec.n) != VG_OK) { seterr(err, errlen, "nca: the record's writer refused"); goto done; }
    rc = VG_OK;
    goto done;
gap:
    seterr(err, errlen, "nca: its bytes outside the sections do not read (or are more than %llu kept)", (unsigned long long)LIT_MAX);
    goto done;
oom:
    seterr(err, errlen, "nca: out of memory");
done:
    if (v.hc) for (size_t r = 0; r < p.nreg; ++r) { free(v.hc[r].h); free(v.hc[r].have); }
    free(v.hc);
    for (int d = 0; d <= MAX_DEPTH; ++d) free(v.scratch[d]);
    enc_free(&e);
    free(S.s); free(lit.p); free(rec.p); free(buf); free(o); free(cs); free(lvl); free(ord);
    return rc;
}

static int nca_recognise(const vg_reader *c)
{
    plan p;
    return read_plan(c, &p, NULL, 0) == VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t nca_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_nca = {
    VG_PLUGIN_ABI, "NCA", 1,
    "Nintendo Switch NCA in plaintext (hactool --plaintext, sections' encryption none): its sections' PFS0 and RomFS "
    "images as members, every hash level, master hash and FS header hash made again; any other section kept whole",
    nca_recognise, nca_list, nca_decode, nca_encoded_size, nca_encoder_open, nca_encode, nca_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = nca_record_kept
};

/* ---- record_kept (vgplugin.h): the NCA's spans and its literal header fields, signatures and padding are layout; hashes
 * made again are nothing; a HASH that did not come out as the NCA holds it is kept as a literal span of 32 bytes (a
 * damaged NCA's fallback, counted in the header): those 32 bytes each are kept. The record is read by the encoder's own
 * load, its content's size taken from the header. ---- */
static uint64_t nca_record_kept(const vg_reader *record)
{
    char err[160];
    rhead h;
    if (read_rhead(record, &h, err, sizeof err) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, h.content_n, NULL };   /* never read */
    nenc *e = malloc(sizeof *e);
    if (!e) return UINT64_MAX;
    int rc = enc_load(e, &none, record, err, sizeof err);
    if (rc == VG_OK) enc_free(e);
    free(e);
    return rc == VG_OK ? (uint64_t)h.fallbacks * 32 : UINT64_MAX;
}
