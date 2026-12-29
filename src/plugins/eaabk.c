/* eaabk.c - the EAABK format plugin, versions 1, 2 and 3 (vgplugin.h; version 3 at the end of this file): Electronic Arts' audio banks (.abk, "ABKC"), as Need for
 * Speed: Underground ships them (Sound/CAR_<n>/ENG_<n>/<name>.abk and Sound/TURBO/<name>.abk: 60 files): an engine module (the bank's
 * sound scripts and its compiled code) with a "BNKl" sound bank inside it. A listed-only format: every sound's data is
 * one range of the file, so list gives VG_IN_CONTAINER extents and there is no decode, no encoder and no record. It reads
 * no side inputs. (The census had judged these plain, "EA audio streams"; the plain audit of 12-22 found the bank.)
 *
 * THE FORMAT (little-endian; read from the real files, no published description). The ABKC header: "ABKC", 1, 1, ...;
 * the file's size at 0x14 and the bank's offset B at 0x18 (32-bit each; the rest of the module is not interpreted). At B
 * the BNKl bank: "BNKl", its version (16-bit: 5), the number of slots N (16-bit), the bank's size S (32-bit, from B),
 * 8 bytes, then from B + 20 N 32-bit offsets, each from its own position to the slot's sound header (0: an empty slot;
 * slot 0 is empty in every bank seen: N - 1 sounds). A sound
 * header is EA's PT patch: "PT\0\0", then tags until FF (a tag byte, a length byte, that many bytes of a big-endian
 * value; FC, FD and FE open sub-patches and carry no length). Tag 0x88 is where the sound's data begins, from B.
 *
 * MEMBERS: every sound's data, named by its slot, "<slot>.snd" (zero-padded to the width of the last slot), its range
 * from its data's start to the next other data start in bank order (or the bank's end, B + S; two slots naming the same
 * data, as NFSU2's and NFSMW's engine banks do, get the same range): the bytes the game
 * plays (16-bit PCM in the files seen, codec tag 0xA0 = 8), with the padding to the next sound. The module, the bank's
 * header and slot table, the sound headers and anything after the bank stay in the container.
 *
 * Recognised: "ABKC" at 0, the size at 0x14 equal to the file's, "BNKl" at B, the bank inside the file, at least one
 * sound, every sound header read to its FF inside the bank and every data start inside the bank, after the headers. Bounds: at most 4096 slots, 256 tags a header.
 *
 * VERSION 2 lists an ABKC module as version 1 does (the same members), and also a file of BARE banks: Harry Potter:
 * Quidditch World Cup's Audio/banks.dat (57 MB, the game finds its banks by the offsets in banks.fat, packed inside
 * cats.ccd: not read here). Its ITEMS lie on 128-byte boundaries (zeros between them): a BNKl bank (as above, its data
 * offsets from the bank's start), or a STREAM TABLE: a count N (1 to 4096), N offsets from the table's start (ascending,
 * multiples of 128, the first past the offsets), each to an EA SCHl stream (blocks "SC?l" of a tag and a 32-bit size,
 * header included, from "SCHl" to "SCEl"; easchl.c describes them) ending before the next one begins: the sounds a bank
 * streams rather than holds. The walk starts with a bank at 0 and goes from each item's end to the next 128-byte
 * boundary; it stops at the first boundary that holds neither a bank nor a table (banks.dat ends with 64,768 bytes of
 * neither, which stay in the file) or at the file's end. MEMBERS: "<item offset, 8 hexadecimal digits>/<slot>.snd" for a
 * bank's sounds (zero-padded to its last slot's width, ranges as above) and "<item offset>/<n>.asf" for a table's
 * streams (zero-padded to its count's width; each stream from its "SCHl" to its "SCEl"'s end). A bank or a table whose
 * streams break refuses the file. Bounds: 65536 items, banks of 64 MiB, 2^20 blocks a stream.
 */
#include "arcnames.h"
#include "cutshort.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ABK_MAX_SLOTS 4096u
#define ABK_MAX_TAGS 256u

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    int n = snprintf(err, errlen, "eaabk: ");
    if (n > 0 && (size_t)n < errlen) vsnprintf(err + n, errlen - (size_t)n, fmt, ap);
    va_end(ap);
}

static uint32_t rd16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t rd32(const unsigned char *p) { return rd16(p) | rd16(p + 2) << 16; }

typedef struct snd { uint32_t slot; uint64_t at, n; } snd;

/* (version 4) what a walk accepts beyond version 3, and what it found: ptany, a PT header with any platform byte ("PT",
 * a byte, 00: 00 PC, 05 and 07 in SSX Tricky's banks); cut, the bytes a bank or module says the file has when that is
 * more than the file's (cut short). NULL: versions 1 to 3. */
typedef struct eopt { int ptany; uint64_t cut; } eopt;

/* the sounds (slot, data start, size) of the BNKl bank at B (b: its first 16 bytes, "BNKl" checked), sorted by data
 * start; their count, or -1 (why in err). *size_out: the bank's size. */
static long bank_walk_o(const vg_reader *c, uint64_t B, uint32_t n, uint64_t S, int head, eopt *o, snd **out, uint64_t *size_out, char *err, size_t errlen);
static long bank_walk_t(const vg_reader *c, uint64_t B, uint32_t n, uint64_t S, int head, snd **out, uint64_t *size_out, char *err, size_t errlen)
{
    return bank_walk_o(c, B, n, S, head, NULL, out, size_out, err, errlen);
}
/* (the walk itself: a bank of S bytes; head: version 3's banks whose head holds the headers' and the data's sizes, where
 * an FFFFFFFF slot is empty too and a PT header may be "PT" 07 00) */
static long bank_walk_o(const vg_reader *c, uint64_t B, uint32_t n, uint64_t S, int head, eopt *o, snd **out, uint64_t *size_out, char *err, size_t errlen)
{
    const unsigned tb = 20;
    *out = NULL;
    if (o && n && n <= ABK_MAX_SLOTS && S >= tb + 4ull * n && B <= c->size && S > c->size - B) { o->cut = B + S; vg_cut_short(err, errlen, B + S, c->size); return -1; }
    if (n == 0 || n > ABK_MAX_SLOTS || S < tb + 4ull * n || S > c->size - B) { seterr(err, errlen, "a bank of %u slots and %llu bytes that does not fit", n, (unsigned long long)S); return -1; }
    if (size_out) *size_out = S;
    unsigned char *bank = malloc((size_t)S);
    snd *s = calloc(n, sizeof *s);
    long k = -1;
    if (!bank || !s) { seterr(err, errlen, "out of memory"); goto done; }
    if (c->read(c->ctx, B, bank, (size_t)S) != VG_OK) { seterr(err, errlen, "the bank does not read"); goto done; }
    uint64_t hdr_end = tb + 4ull * n;
    long m = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t rel = rd32(bank + tb + 4 * i);
        if (!rel || (head && rel == 0xFFFFFFFFu)) continue;
        uint64_t p = tb + 4ull * i + rel;
        if (p > S - 4 || !(memcmp(bank + p, "PT\0\0", 4) == 0 || (head && memcmp(bank + p, "PT\x07\0", 4) == 0) ||
                           (o && o->ptany && bank[p] == 'P' && bank[p + 1] == 'T' && bank[p + 3] == 0))) { seterr(err, errlen, "slot %u's header is not a PT patch", i); goto done; }
        p += 4;
        uint64_t data = UINT64_MAX;
        unsigned tags = 0;
        for (;;) {
            if (p >= S || ++tags > ABK_MAX_TAGS) { seterr(err, errlen, "slot %u's header runs past the bank", i); goto done; }
            const unsigned t = bank[p++];
            if (t == 0xFF) break;
            if (t == 0xFC || t == 0xFD || t == 0xFE) continue;
            if (p >= S) { seterr(err, errlen, "slot %u's header runs past the bank", i); goto done; }
            const unsigned l = bank[p++];
            if (l > 8 || l > S - p) { seterr(err, errlen, "slot %u's tag %02X of %u bytes", i, t, l); goto done; }
            uint64_t v = 0;
            for (unsigned q = 0; q < l; ++q) v = v << 8 | bank[p + q];
            p += l;
            if (t == 0x88 && data == UINT64_MAX) data = v;
        }
        if (data == UINT64_MAX) { seterr(err, errlen, "slot %u names no data", i); goto done; }
        if (p > hdr_end) hdr_end = p;
        s[m].slot = i;
        s[m].at = data;
        ++m;
    }
    if (m == 0) { seterr(err, errlen, "no sound"); goto done; }
    /* (sort by data start; slots are few) */
    for (long i = 1; i < m; ++i) for (long j = i; j > 0 && s[j - 1].at > s[j].at; --j) { snd t = s[j]; s[j] = s[j - 1]; s[j - 1] = t; }
    for (long i = 0; i < m; ++i)
        if (s[i].at < hdr_end || s[i].at >= S) { seterr(err, errlen, "slot %u's data at %llu is not after the headers and inside the bank", s[i].slot, (unsigned long long)s[i].at); goto done; }
    for (long i = 0; i < m; ++i) {
        long j = i + 1;
        while (j < m && s[j].at == s[i].at) ++j;   /* (slots that share one sound's data: the same range) */
        const uint64_t end = j < m ? s[j].at : S;
        s[i].n = end - s[i].at;
    }
    for (long i = 0; i < m; ++i) s[i].at += B;
    k = m;
    *out = s;
    s = NULL;
done:
    free(bank);
    free(s);
    return k;
}

/* an ABKC module's sounds (bank_walk's) */
static long walk_o(const vg_reader *c, eopt *o, snd **out, char *err, size_t errlen)
{
    *out = NULL;
    unsigned char h[32];
    if (o && c->size >= 32 && c->read(c->ctx, 0, h, 32) == VG_OK && memcmp(h, "ABKC", 4) == 0 && rd32(h + 0x14) > c->size) {
        o->cut = rd32(h + 0x14); vg_cut_short(err, errlen, o->cut, c->size); return -1;
    }
    if (c->size < 64 || c->read(c->ctx, 0, h, 32) != VG_OK || memcmp(h, "ABKC", 4) != 0) { seterr(err, errlen, "not an ABKC bank"); return -1; }
    if (rd32(h + 0x14) != c->size) { seterr(err, errlen, "the header's size %u is not the file's", rd32(h + 0x14)); return -1; }
    const uint64_t B = rd32(h + 0x18);
    unsigned char b[16];
    if (B < 32 || B > c->size - 16 || c->read(c->ctx, B, b, 16) != VG_OK || memcmp(b, "BNKl", 4) != 0) { seterr(err, errlen, "no BNKl bank where the header says"); return -1; }
    return bank_walk_o(c, B, rd16(b + 6), rd32(b + 8), 0, o, out, NULL, err, errlen);
}
static long walk(const vg_reader *c, snd **out, char *err, size_t errlen) { return walk_o(c, NULL, out, err, errlen); }

/* ---- version 2: files of bare banks and stream tables ---- */

#define SEQ_ALIGN 128u
#define SEQ_MAX_ITEMS 65536u
#define SEQ_MAX_STREAMS 4096u
#define SCHL_MAX_BLOCKS (1u << 20)
#define SEQ_MAX_BANK (64u << 20)

typedef struct ent { char name[32]; uint64_t at, n; } ent;
typedef struct entv { ent *v; size_t n, cap; } entv;

static int ent_push(entv *E, const char *name, uint64_t at, uint64_t n)
{
    if (E->n == E->cap) {
        if (E->n >= VG_MAX_MEMBERS) return VG_ERR;
        size_t cap = E->cap ? E->cap * 2 : 256;
        ent *v = realloc(E->v, cap * sizeof *v);
        if (!v) return VG_ERR;
        E->v = v;
        E->cap = cap;
    }
    ent *e = &E->v[E->n++];
    snprintf(e->name, sizeof e->name, "%s", name);
    e->at = at;
    e->n = n;
    return VG_OK;
}

static int width(uint64_t v)
{
    int w = 1;
    for (; v >= 10; v /= 10) ++w;
    return w;
}

/* the end of the SCHl stream at p (its "SCEl" block's end), or 0 when its blocks break before it */
static uint64_t schl_end(const vg_reader *c, uint64_t p)
{
    for (uint32_t k = 0; k < SCHL_MAX_BLOCKS; ++k) {
        unsigned char b[8];
        if (p > c->size - 8 || c->read(c->ctx, p, b, 8) != VG_OK) return 0;
        if (b[0] != 'S' || b[1] != 'C' || b[3] != 'l' || (k == 0) != (b[2] == 'H')) return 0;
        const uint64_t n = rd32(b + 4);
        if (n < 8 || n > c->size - p) return 0;
        p += n;
        if (b[2] == 'E') return p;
    }
    return 0;
}

/* whether a stream table begins at pos: its count and offsets (into *offs, malloc'd), else 0 */
static uint32_t table_at(const vg_reader *c, uint64_t pos, uint32_t **offs)
{
    *offs = NULL;
    unsigned char h[4];
    if (pos > c->size - 8 || c->read(c->ctx, pos, h, 4) != VG_OK) return 0;
    const uint32_t n = rd32(h);
    if (n == 0 || n > SEQ_MAX_STREAMS || 4ull + 4ull * n > c->size - pos) return 0;
    unsigned char *t = malloc(4u * n);
    uint32_t *o = malloc((size_t)n * sizeof *o);
    if (!t || !o || c->read(c->ctx, pos + 4, t, 4u * n) != VG_OK) { free(t); free(o); return 0; }
    uint32_t ok = n;
    for (uint32_t i = 0; i < n && ok; ++i) {
        o[i] = rd32(t + 4 * i);
        if (o[i] % SEQ_ALIGN || (i == 0 ? o[i] < 4u + 4u * n : o[i] <= o[i - 1]) || o[i] > c->size - pos) ok = 0;
    }
    free(t);
    unsigned char m[4];
    if (ok && (pos + o[0] > c->size - 4 || c->read(c->ctx, pos + o[0], m, 4) != VG_OK || memcmp(m, "SCHl", 4) != 0)) ok = 0;
    if (!ok) { free(o); return 0; }
    *offs = o;
    return n;
}

/* every member of a file of bare banks (version 2) into E. VG_OK, or VG_ERR with err set */
static int seq_walk_o(const vg_reader *c, entv *E, eopt *eo, char *err, size_t errlen);
static int seq_walk(const vg_reader *c, entv *E, char *err, size_t errlen) { return seq_walk_o(c, E, NULL, err, errlen); }
static int seq_walk_o(const vg_reader *c, entv *E, eopt *eo, char *err, size_t errlen)
{
    memset(E, 0, sizeof *E);
    uint64_t pos = 0;
    int rc = VG_ERR;
    for (uint32_t item = 0; pos < c->size; ++item) {
        if (item >= SEQ_MAX_ITEMS) { seterr(err, errlen, "more than %u banks and tables", SEQ_MAX_ITEMS); goto fail; }
        unsigned char b[16];
        uint64_t end;
        char nm[32];
        if (c->size - pos >= 16 && c->read(c->ctx, pos, b, 16) == VG_OK && memcmp(b, "BNKl", 4) == 0) {
            if (rd32(b + 8) > SEQ_MAX_BANK) { seterr(err, errlen, "the bank at %llu is larger than %u bytes", (unsigned long long)pos, SEQ_MAX_BANK); goto fail; }
            snd *s;
            uint64_t S = 0;
            const long k = bank_walk_o(c, pos, rd16(b + 6), rd32(b + 8), 0, eo, &s, &S, err, errlen);
            if (k <= 0) goto fail;
            uint32_t last = 0;
            for (long i = 0; i < k; ++i) if (s[i].slot > last) last = s[i].slot;
            const int w = width(last);
            for (long i = 0; i < k; ++i) {
                snprintf(nm, sizeof nm, "%08llx/%0*u.snd", (unsigned long long)pos, w, s[i].slot);
                if (ent_push(E, nm, s[i].at, s[i].n) != VG_OK) { free(s); seterr(err, errlen, "too many members, or out of memory"); goto fail; }
            }
            free(s);
            end = pos + S;
        } else if (item == 0) {
            seterr(err, errlen, "no BNKl bank at the start");
            goto fail;
        } else {
            uint32_t *o;
            const uint32_t n = table_at(c, pos, &o);
            if (n == 0) break;   /* neither: the walk ends, the rest stays in the file */
            const int w = width(n - 1);
            end = 0;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t at = pos + o[i];
                const uint64_t e = at >= end ? schl_end(c, at) : 0;
                if (e == 0 || (i + 1 < n && e > pos + o[i + 1])) { free(o); seterr(err, errlen, "the stream table at %llu: stream %u does not run to its end before the next", (unsigned long long)pos, i); goto fail; }
                snprintf(nm, sizeof nm, "%08llx/%0*u.asf", (unsigned long long)pos, w, i);
                if (ent_push(E, nm, at, e - at) != VG_OK) { free(o); seterr(err, errlen, "too many members, or out of memory"); goto fail; }
                end = e;
            }
            free(o);
        }
        pos = end + (SEQ_ALIGN - end % SEQ_ALIGN) % SEQ_ALIGN;
    }
    if (E->n == 0) { seterr(err, errlen, "no sound"); goto fail; }
    return VG_OK;
fail:
    free(E->v);
    memset(E, 0, sizeof *E);
    return rc;
}

static int eaabk_recognise(const vg_reader *c)
{
    snd *s;
    const long n = walk(c, &s, NULL, 0);
    free(s);
    return n > 0;
}

static int by_slot(const void *a, const void *b)
{
    const snd *x = a, *y = b;
    return x->slot < y->slot ? -1 : x->slot > y->slot;
}

static int eaabk_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    snd *s;
    const long n = walk(c, &s, err, errlen);
    if (n <= 0) return VG_ERR;
    qsort(s, (size_t)n, sizeof *s, by_slot);   /* (names zero-padded to one width: slot order is path order) */
    int w = 1;
    for (uint32_t v = s[n - 1].slot; v >= 10; v /= 10) ++w;
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%0*u.snd", w, s[i].slot);
        vg_extent x = { s[i].at, s[i].n };
        vg_member m = { nm, s[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    free(s);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_eaabk = {
    VG_PLUGIN_ABI,
    "EAABK",
    1,
    "Electronic Arts audio bank (.abk, \"ABKC\" with a \"BNKl\" sound bank: Need for Speed: Underground): each sound's "
    "data by its slot, listed",
    eaabk_recognise,
    eaabk_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

static int eaabk2_recognise(const vg_reader *c)
{
    unsigned char h[4];
    if (c->size < 20 || c->read(c->ctx, 0, h, 4) != VG_OK) return 0;
    if (memcmp(h, "ABKC", 4) == 0) return eaabk_recognise(c);
    if (memcmp(h, "BNKl", 4) != 0) return 0;
    entv E;
    if (seq_walk(c, &E, NULL, 0) != VG_OK) return 0;
    free(E.v);
    return 1;
}

static int eaabk2_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    unsigned char h[4];
    if (c->size >= 4 && c->read(c->ctx, 0, h, 4) == VG_OK && memcmp(h, "ABKC", 4) == 0) return eaabk_list(c, fn, user, err, errlen);
    entv E;
    if (seq_walk(c, &E, err, errlen) != VG_OK) return VG_ERR;
    vgarc_entry *e = calloc(E.n, sizeof *e);
    if (!e) { free(E.v); seterr(err, errlen, "out of memory"); return VG_ERR; }
    for (size_t i = 0; i < E.n; ++i) {
        e[i].name = (const unsigned char *)E.v[i].name;
        e[i].name_n = strlen(E.v[i].name);
        e[i].at = E.v[i].at;
        e[i].n = E.v[i].n;
    }
    int rc = vgarc_emit(e, E.n, 0, VG_IN_CONTAINER, "eaabk", fn, user, err, errlen);
    free(e);
    free(E.v);
    return rc;
}

const vg_plugin vg_plugin_eaabk2 = {
    VG_PLUGIN_ABI,
    "EAABK",
    2,
    "Electronic Arts audio banks: an \"ABKC\" module's \"BNKl\" bank as version 1, and files of bare BNKl banks and SCHl "
    "stream tables on 128-byte boundaries (Harry Potter: Quidditch World Cup's banks.dat): each sound and stream, listed",
    eaabk2_recognise,
    eaabk2_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- version 3: also a bare BNKl bank of version 4 (Need for Speed: Porsche Unleashed) ----
 *
 * VERSION 3 lists everything version 2 does, in the same way, and also a file that is one BNKl bank of VERSION 4, as Need
 * for Speed: Porsche Unleashed ships its sounds (GameData/Sounds/*.bnk: 4 files on the disc, refused by version 2, which
 * reads a version 5 bank's head), and SSX Tricky's data/audio/*.bnk (152 banks inside audio.big on the Xbox disc: the
 * same layout with version 5): "BNKl", 4 (16-bit; or 5 when the head's two sizes add up to the file and the data's size
 * is not 0), the number of slots N (16-bit), the headers' size H and the data's size D (32-bit each; H + D is the file's
 * size), a 32-bit word (0 or FFFFFFFF), then from 20 the N slot offsets as in version 5 (each from its own position; 0 or
 * FFFFFFFF an empty slot), the PT headers ("PT" and 00 00, or 07 00 in SSX Tricky's), and from H the sounds' data (tag 0x88 their starts, from the bank's
 * start). MEMBERS: "<slot>.snd" (zero-padded to the last slot's width), each sound's range as version 1's. */

static int is_v4(const vg_reader *c);
static long walk4(const vg_reader *c, snd **out, char *err, size_t errlen)
{
    *out = NULL;
    unsigned char b[16];
    if (c->size < 20 || c->read(c->ctx, 0, b, 16) != VG_OK || memcmp(b, "BNKl", 4) != 0 || (rd16(b + 4) != 4 && rd16(b + 4) != 5)) { seterr(err, errlen, "not a version 4 BNKl bank"); return -1; }
    const uint64_t H = rd32(b + 8), D = rd32(b + 12);
    if (H + D != c->size || H < 20 + 4ull * rd16(b + 6)) { seterr(err, errlen, "a version 4 bank whose sizes (%llu and %llu) are not the file's", (unsigned long long)H, (unsigned long long)D); return -1; }
    return bank_walk_t(c, 0, rd16(b + 6), c->size, 1, out, NULL, err, errlen);
}

/* a bank with the 16-byte head: version 4, or version 5 whose head's two sizes add up to the file (SSX Tricky; a version 5
 * bank with version 1's head has its size at 8 and no data size at 12) */
static int is_v4(const vg_reader *c)
{
    unsigned char h[16];
    if (c->size < 20 || c->read(c->ctx, 0, h, 16) != VG_OK || memcmp(h, "BNKl", 4) != 0) return 0;
    if (rd16(h + 4) == 4) return 1;
    return rd16(h + 4) == 5 && rd32(h + 12) != 0 && (uint64_t)rd32(h + 8) + rd32(h + 12) == c->size && rd32(h + 8) >= 20 + 4ull * rd16(h + 6);
}

static int eaabk3_recognise(const vg_reader *c)
{
    if (!is_v4(c)) return eaabk2_recognise(c);
    snd *s;
    const long n = walk4(c, &s, NULL, 0);
    free(s);
    return n > 0;
}

static int eaabk3_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    if (!is_v4(c)) return eaabk2_list(c, fn, user, err, errlen);
    snd *s;
    const long n = walk4(c, &s, err, errlen);
    if (n <= 0) return VG_ERR;
    qsort(s, (size_t)n, sizeof *s, by_slot);
    int w = 1;
    for (uint32_t v = s[n - 1].slot; v >= 10; v /= 10) ++w;
    int r = VG_OK;
    for (long i = 0; i < n && r == VG_OK; ++i) {
        char nm[32];
        snprintf(nm, sizeof nm, "%0*u.snd", w, s[i].slot);
        vg_extent x = { s[i].at, s[i].n };
        vg_member m = { nm, s[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
        r = fn(user, &m);
    }
    free(s);
    return r == VG_STOP ? VG_OK : r;
}

const vg_plugin vg_plugin_eaabk3 = {
    VG_PLUGIN_ABI,
    "EAABK",
    3,
    "Electronic Arts audio banks: everything version 2 lists, and a bare version 4 \"BNKl\" bank (Need for Speed: Porsche "
    "Unleashed's .bnk): each sound, listed",
    eaabk3_recognise,
    eaabk3_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};

/* ---- version 4 (arc-misc4, 12-29): PT headers of another platform, and banks cut short ----
 *
 * VERSION 4 lists everything version 3 does, in the same way (the same members, names and ranges), and also:
 *   - a bank whose PT headers carry another platform byte: "PT", a byte, 00, where versions 1 to 3 take 00 00 (and 07 00
 *     in version 4 banks). SSX Tricky's data/audio/realitylpz.bnk inside music.big on the Xbox disc is such a bank: a
 *     version 5 bank with version 1's head (its size at 8, none at 12) and "PT" 05 00 headers, 88 slots, of which 48
 *     hold sounds (its other 27 banks there have "PT" 07 00 and the 16-byte head, which version 3 already lists). Its
 *     members are version 2's for a file of bare banks: "00000000/<slot>.snd".
 *   - CUT SHORT: an ABKC module whose header's size, or a bank whose head's size, is more than the file has is recognised
 *     and refused in list with "cut short: the format says N bytes, the file has M" (cutshort.h).
 * Listed only: no record, so no record_kept (vgplugin.h: NULL for a listed-only plugin). The converter needs nothing new:
 * the same magics ("ABKC", "BNKl"). */
static int v4_walk(const vg_reader *c, entv *E, snd **S, long *ns, eopt *o, char *err, size_t errlen)
{
    unsigned char h[4];
    *S = NULL; *ns = 0;
    memset(E, 0, sizeof *E);
    if (c->size < 4 || c->read(c->ctx, 0, h, 4) != VG_OK) { seterr(err, errlen, "not an audio bank"); return VG_ERR; }
    if (memcmp(h, "ABKC", 4) == 0) { *ns = walk_o(c, o, S, err, errlen); return *ns > 0 ? VG_OK : VG_ERR; }
    if (memcmp(h, "BNKl", 4) != 0) { seterr(err, errlen, "not an audio bank"); return VG_ERR; }
    unsigned char b[16];
    if (c->size >= 16 && c->read(c->ctx, 0, b, 16) == VG_OK && rd16(b + 4) == 4 && rd16(b + 6) && rd16(b + 6) <= ABK_MAX_SLOTS &&
        rd32(b + 8) >= 20 + 4ull * rd16(b + 6) && (uint64_t)rd32(b + 8) + rd32(b + 12) > c->size) {
        /* (a version 4 bank whose head's two sizes add up to more than the file; a version 5 bank's size at 8 is seen by
         * the bank walk below) */
        o->cut = (uint64_t)rd32(b + 8) + rd32(b + 12);
        vg_cut_short(err, errlen, o->cut, c->size);
        return VG_ERR;
    }
    if (is_v4(c)) {
        *ns = bank_walk_o(c, 0, rd16(b + 6), c->size, 1, o, S, NULL, err, errlen);
        return *ns > 0 ? VG_OK : VG_ERR;
    }
    return seq_walk_o(c, E, o, err, errlen);
}

static int eaabk4_recognise(const vg_reader *c)
{
    entv E; snd *S; long ns;
    eopt o = { 1, 0 };
    const int r = v4_walk(c, &E, &S, &ns, &o, NULL, 0);
    free(E.v); free(S);
    return r == VG_OK || o.cut != 0;
}

static int eaabk4_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    entv E; snd *S; long ns;
    eopt o = { 1, 0 };
    if (v4_walk(c, &E, &S, &ns, &o, err, errlen) != VG_OK) { free(E.v); free(S); return VG_ERR; }
    int r = VG_OK;
    if (S) {   /* an ABKC module or a 16-byte-head bank: "<slot>.snd" as versions 1 and 3 */
        qsort(S, (size_t)ns, sizeof *S, by_slot);
        const int w = width(S[ns - 1].slot);
        for (long i = 0; i < ns && r == VG_OK; ++i) {
            char nm[32];
            snprintf(nm, sizeof nm, "%0*u.snd", w, S[i].slot);
            vg_extent x = { S[i].at, S[i].n };
            vg_member m = { nm, S[i].n, VG_FILE, VG_IN_CONTAINER, NULL, 1, &x };
            r = fn(user, &m);
        }
        free(S);
        return r == VG_STOP ? VG_OK : r;
    }
    vgarc_entry *e = calloc(E.n, sizeof *e);
    if (!e) { free(E.v); seterr(err, errlen, "out of memory"); return VG_ERR; }
    for (size_t i = 0; i < E.n; ++i) {
        e[i].name = (const unsigned char *)E.v[i].name;
        e[i].name_n = strlen(E.v[i].name);
        e[i].at = E.v[i].at;
        e[i].n = E.v[i].n;
    }
    int rc = vgarc_emit(e, E.n, 0, VG_IN_CONTAINER, "eaabk", fn, user, err, errlen);
    free(e);
    free(E.v);
    return rc;
}

const vg_plugin vg_plugin_eaabk4 = {
    VG_PLUGIN_ABI,
    "EAABK",
    4,
    "Electronic Arts audio banks: everything version 3 lists, and banks whose PT headers name another platform (SSX "
    "Tricky's realitylpz.bnk); banks cut short refused: each sound, listed",
    eaabk4_recognise,
    eaabk4_list,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = NULL   /* listed only: no record */
};
