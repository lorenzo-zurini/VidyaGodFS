/* casc.c - the CASC format plugin, versions 1 and 2 (vgplugin.h): the data files of Blizzard's CASC local storage (Data/data/
 * data.000, data.001, ...: Warcraft III 1.29 to 1.31 and Reforged, and the other CASC games), each on its own. It reads
 * no side inputs.
 *
 * THE FORMAT (CascLib documents it; MIT). A data file is ENTRIES back to back, with free space between them where entries
 * were removed (zeros, or what was there before). An entry is a 30-byte header (its encoding key, byte-reversed, 16
 * bytes; its size including the header, 32-bit little-endian; 2 bytes of flags; two 32-bit checksums), then its data:
 * nothing for the 16 header-only entries a data file begins with (its segment headers), else a BLTE stream: "BLTE", the
 * header's size (big-endian; 0: one chunk, the rest of the entry), a flag byte (0x0F), the chunk count (24 bits), and per
 * chunk its stored size, its decoded size (32-bit big-endian) and the MD5 of its stored bytes; then the chunks. A chunk's
 * first byte is its mode: 'N' its bytes as they are, 'Z' a zlib stream, '4' LZ4, 'F' a BLTE stream inside, 'E' encrypted
 * (Salsa20 or ARC4 by a key name). The entry's decoded bytes (its chunks' decoded bytes in order) are a file of the game,
 * named in the storage only by the encoding key (the names are in the ENCODING and ROOT files, entries themselves).
 *
 * Over the shared engine (vgseg.h): an 'N' chunk's bytes are a STORED piece, a 'Z' chunk's a ZLIB piece (the zlib family,
 * else the deflate model, else its tokens). An entry all of whose chunks are 'N' or 'Z' is a member, named by its
 * encoding key in hex (as the storage's indexes spell it, ".blte" decoded: its file's bytes), flat. An entry with any
 * other chunk ('E' encrypted: kept, never decrypted here; '4', 'F': not made by this version), or a 'Z' chunk that does
 * not inflate to its stated size (each is inflated once as the file is read, list included), is left whole in the gaps
 * and listed nowhere. Everything that is not a piece is a GAP kept in the record: headers, BLTE headers, mode bytes, the
 * unlisted entries, free space that is not zeros. A run of FREE_ZERO zero bytes or more in the free space is a STORED
 * piece of zeros (no member's): its zeros come from the content (where they cost nothing stored), not from the record.
 *
 * FINDING THE ENTRIES. From byte 0, entry after entry while each header reads as one (its size fits the file and, with
 * data, a BLTE stream whose chunk table fills it exactly). Where none does, the free space runs to the next place whose
 * 30-byte header is followed by a BLTE stream that reads so (the scan looks at every "BLTE" in the free space).
 *
 * RECORD LAYOUT CASC/1: vgseg.h's record (magic "VGCASC01"). Members: VG_IN_CONTENT ranges of the content.
 *
 * Bounds: chunks of at most VGS_PIECE_MAX bytes each way; at most VG_MAX_MEMBERS entries; at most VG_MAX_EXTENTS
 * pieces. Recognised: two header-only entries of 30 bytes first, or a first BLTE entry whose header has the shape above.
 *
 * VERSION 2 names the members by their game paths, read from the storage's own name tables. SIDE INPUTS (nsides = 3):
 * 1 the build configuration (Data/config/xx/yy/<the Build Key .build.info names>: text, its "vfs-root = <ckey> <ekey>"
 * and "vfs-<n> = ..." lines), 2 and 3 the storage's two data files (data.000 and data.001, in either order; the
 * container is one of them). The names are in TVFS files (entries of those data files, found there by their encoding
 * key's first 9 bytes, BLTE-decoded): a TVFS file is "TVFS", its version, header size, key sizes, flags, then the
 * places and sizes of its PATH table, VFS table and CFT table (big-endian). The path table is a tree of name fragments:
 * a 0 byte is a separator, a length byte and that many bytes a fragment (two fragments in a row have a separator between
 * them), 0xFF and 4 bytes a node value: a folder (top bit set; the low bits its size from the value on, its children
 * follow, appended to the path without a separator) or a file (its VFS table offset: spans, each a content offset and
 * length and a CFT table offset; the CFT entry holds the span's encoding key). A file whose one span names another TVFS
 * file of the build is a mounted folder: that TVFS's paths go under it (WC3: "war3.mpq", "enus-war3local.mpq", ...).
 * A member's path is its TVFS path, the mount's ':' as a folder ("war3.mpq/units/human/footman/footman.mdx"); an entry
 * several paths name is a member under each (one range of the content for all); an entry no path names keeps its key
 * ("_keys/<32 hex digits>": the TVFS files themselves, the encoding table, leftovers). Paths of more than one span are
 * not named (none occurs in the library).
 *
 * RECORD LAYOUT CASC/2: version 1's record exactly, with the magic "VGCASC02": the names come from the side inputs, the
 * content and the record are version 1's (the encoder reads no side input).
 */
#include "vgsegplug.h"

#include <zlib.h>

#define WHO "casc"
#define FREE_ZERO 4096u
#define SCAN (1u << 20)
#define CHUNKS_MAX (1u << 20)
static const char MAGIC[8] = { 'V', 'G', 'C', 'A', 'S', 'C', '0', '1' };

static uint32_t be24(const unsigned char *p) { return (uint32_t)p[0] << 16 | (uint32_t)p[1] << 8 | p[2]; }

/* An entry at p: 1 when it reads as one (its size in *size; with BLTE data, its chunk table's shape: nchunks (0: one
 * chunk, no table) and where its chunks begin), 0 when not. hdr_only: a 30-byte entry is accepted. */
typedef struct entry { uint64_t at, size, chunks_at; uint32_t nchunks, hsize; unsigned char key[16]; } entry;

static int entry_at(const vg_reader *c, uint64_t p, int hdr_only, entry *e, unsigned char *tab, size_t tabcap)
{
    unsigned char h[30 + 12];
    if (p > c->size || c->size - p < 30 || rd(c, p, h, 30) != VG_OK) return 0;
    const uint64_t size = le32(h + 16);
    if (size < 30 || size > c->size - p) return 0;
    e->at = p;
    e->size = size;
    memcpy(e->key, h, 16);
    e->nchunks = 0;
    e->hsize = 0;
    if (size == 30) return hdr_only;
    if (size < 30 + 9 || rd(c, p + 30, h + 30, size >= 30 + 12 ? 12 : 8) != VG_OK || memcmp(h + 30, "BLTE", 4) != 0) return 0;
    const uint32_t hs = be32(h + 34);
    if (hs == 0) {   /* one chunk: the rest of the entry */
        e->chunks_at = p + 38;
        return 1;
    }
    if (size < 30 + 12 || h[38] != 0x0F) return 0;
    const uint32_t n = be24(h + 39);
    if (!n || n > CHUNKS_MAX || hs != 12 + 24ull * n || hs > size - 30) return 0;
    if (!tab) { e->nchunks = n; e->hsize = hs; e->chunks_at = p + 30 + hs; return 1; }   /* (recognise: the shape only) */
    if ((size_t)24 * n > tabcap || rd(c, p + 42, tab, (size_t)24 * n) != VG_OK) return 0;
    uint64_t sum = 0;
    for (uint32_t i = 0; i < n; ++i) {
        const uint64_t cs = be32(tab + 24 * i);
        if (!cs) return 0;
        sum += cs;
    }
    if (sum != size - 30 - hs) return 0;
    e->nchunks = n;
    e->hsize = hs;
    e->chunks_at = p + 30 + hs;
    return 1;
}

/* a 'Z' chunk's stream at [at, at + n) inflates to exactly dn bytes (its zlib header, its stream; bytes may follow) */
static int z_ok(const vg_reader *c, uint64_t at, uint64_t n, uint64_t dn, unsigned char *buf)
{
    z_stream z;
    memset(&z, 0, sizeof z);
    if (inflateInit(&z) != Z_OK) return 0;
    unsigned char *out = buf + SCAN / 2;
    uint64_t made = 0;
    int r = Z_OK;
    while (r == Z_OK) {
        if (!z.avail_in) {
            if (!n) break;
            const size_t k = n < SCAN / 2 ? (size_t)n : SCAN / 2;
            if (rd(c, at, buf, k) != VG_OK) break;
            z.next_in = buf;
            z.avail_in = (uInt)k;
            at += k;
            n -= k;
        }
        z.next_out = out;
        z.avail_out = SCAN / 2;
        r = inflate(&z, Z_NO_FLUSH);
        made += SCAN / 2 - z.avail_out;
        if (made > dn) break;
    }
    inflateEnd(&z);
    return r == Z_STREAM_END && made == dn;
}

typedef struct cstats { uint64_t entries, listed, unlisted, empty, zeros, zero_bytes, free_bytes, bad_z, by_mode[256]; } cstats;

/* zero runs of at least FREE_ZERO in [a, b) as stored pieces of the zeros file (P's last file must be it) */
static int zero_runs(const vg_reader *c, uint64_t a, uint64_t b, vgs_parse *Z, cstats *S, unsigned char *buf)
{
    uint64_t run = a;   /* where the current run of zeros began */
    int inrun = 0;
    for (uint64_t at = a; at < b;) {
        const size_t k = b - at < SCAN ? (size_t)(b - at) : SCAN;
        if (rd(c, at, buf, k) != VG_OK) return VG_ERR;
        for (size_t i = 0; i < k; ++i) {
            if (!buf[i]) { if (!inrun) { inrun = 1; run = at + i; } }
            else if (inrun) {
                inrun = 0;
                const uint64_t n = at + i - run;
                if (n >= FREE_ZERO) { vgs_add_piece(Z, run, n, n, VGS_STORED); ++S->zeros; S->zero_bytes += n; }
            }
        }
        at += k;
    }
    if (inrun && b - run >= FREE_ZERO) { vgs_add_piece(Z, run, b - run, b - run, VGS_STORED); ++S->zeros; S->zero_bytes += b - run; }
    S->free_bytes += b - a;
    return VG_OK;
}

/* the next entry at or after p that reads as one with BLTE data (a "BLTE" 30 bytes after its start); c->size: none */
static uint64_t resync(const vg_reader *c, uint64_t p, unsigned char *buf, unsigned char *tab, size_t tabcap)
{
    entry e;
    for (uint64_t at = p + 30; at + 4 <= c->size;) {
        const size_t k = c->size - at < SCAN + 3 ? (size_t)(c->size - at) : SCAN + 3;
        if (rd(c, at, buf, k) != VG_OK) return c->size;
        for (size_t i = 0; i + 4 <= k; ++i)
            if (buf[i] == 'B' && buf[i + 1] == 'L' && buf[i + 2] == 'T' && buf[i + 3] == 'E' && entry_at(c, at + i - 30, 0, &e, tab, tabcap)) return at + i - 30;
        at += k - 3;
    }
    return c->size;
}

static int parse(const vg_reader *c, vgs_parse *P, vgs_parse *Z, cstats *st, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    if (Z) memset(Z, 0, sizeof *Z);
    cstats S;
    memset(&S, 0, sizeof S);
    const size_t tabcap = 24u * CHUNKS_MAX;
    unsigned char *tab = malloc(tabcap), *buf = malloc(SCAN + 3);
    int rc = VG_ERR;
    if (!tab || !buf) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (Z) vgs_add_file(Z, "", 0);
    entry e;
    if (!entry_at(c, 0, 1, &e, tab, tabcap)) { seterr(err, errlen, WHO ": not a CASC data file"); goto out; }
    uint64_t p = 0;
    static const char hx[] = "0123456789abcdef";
    while (p < c->size) {
        if (!entry_at(c, p, 1, &e, tab, tabcap)) {
            const uint64_t q = resync(c, p, buf, tab, tabcap);
            if (Z && zero_runs(c, p, q, Z, &S, buf) != VG_OK) { seterr(err, errlen, WHO ": the file does not read"); goto out; }
            if (!Z) S.free_bytes += q - p;
            p = q;
            continue;
        }
        ++S.entries;
        if (S.entries > VG_MAX_MEMBERS) { seterr(err, errlen, WHO ": more than %u entries", VG_MAX_MEMBERS); goto out; }
        if (e.size == 30) { ++S.empty; p += 30; continue; }
        /* the chunks: listed when every one is 'N' or 'Z' */
        const uint32_t n = e.nchunks ? e.nchunks : 1;
        int ok = 1;
        uint64_t q = e.chunks_at;
        for (uint32_t i = 0; i < n; ++i) {
            const uint64_t cs = e.nchunks ? be32(tab + 24 * i) : e.at + e.size - e.chunks_at;
            unsigned char m;
            if (!cs || rd(c, q, &m, 1) != VG_OK) { ok = 0; break; }
            ++S.by_mode[m];
            if (m != 'N' && m != 'Z') ok = 0;
            if (cs - 1 > VGS_PIECE_MAX || (e.nchunks && be32(tab + 24 * i + 4) > VGS_PIECE_MAX)) ok = 0;
            if (m == 'N' && e.nchunks && be32(tab + 24 * i + 4) != cs - 1) ok = 0;
            if (ok && m == 'Z' && e.nchunks && !z_ok(c, q + 1, cs - 1, be32(tab + 24 * i + 4), buf)) { ok = 0; ++S.bad_z; }
            q += cs;
        }
        if (ok && !e.nchunks) {   /* one chunk, no table: a 'Z' chunk's decoded size is not stated (inflated in list too) */
            unsigned char m;
            if (rd(c, e.chunks_at, &m, 1) != VG_OK || m != 'N') ok = 0;
        }
        if (ok) {
            char name[33];
            for (int i = 0; i < 16; ++i) { name[2 * i] = hx[e.key[15 - i] >> 4]; name[2 * i + 1] = hx[e.key[15 - i] & 15]; }
            vgs_add_file(P, name, 32);
            q = e.chunks_at;
            for (uint32_t i = 0; i < n; ++i) {
                const uint64_t cs = e.nchunks ? be32(tab + 24 * i) : e.at + e.size - e.chunks_at;
                unsigned char m;
                if (rd(c, q, &m, 1) != VG_OK) { ok = 0; break; }
                const uint64_t dn = e.nchunks ? be32(tab + 24 * i + 4) : cs - 1;
                if (cs > 1 || dn) vgs_add_piece(P, q + 1, cs - 1, dn, m == 'N' ? VGS_STORED : VGS_ZLIB);
                q += cs;
            }
            ++S.listed;
        } else ++S.unlisted;
        p = e.at + e.size;
    }
    if (P->oom || (Z && Z->oom)) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    rc = VG_OK;
out:
    free(tab); free(buf);
    if (rc != VG_OK) { vgs_parse_free(P); if (Z) vgs_parse_free(Z); }
    if (st) *st = S;
    return rc;
}

/* P with Z's pieces (the zeros, a file of its own) after its own, Z's file last: the plan both list and decode use */
static int join(vgs_parse *P, const vgs_parse *Z)
{
    vgs_add_file(P, "", 0);
    for (size_t i = 0; i < Z->np; ++i) vgs_add_piece(P, Z->p[i].at, Z->p[i].n, Z->p[i].dn, Z->p[i].kind);
    return P->oom ? VG_ERR : VG_OK;
}

static int casc_recognise(const vg_reader *c)
{
    entry e;
    if (!entry_at(c, 0, 1, &e, NULL, 0)) return 0;
    /* a header-only first entry: a second one must follow (the 16 segment headers) */
    if (e.size == 30) return entry_at(c, 30, 1, &e, NULL, 0) && e.size == 30;
    return 1;
}

static int casc_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P, Z;
    if (parse(c, &P, &Z, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = join(&P, &Z);
    vgs_parse_free(&Z);
    if (rc != VG_OK) { vgs_parse_free(&P); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    P.nf -= 1;   /* (the zeros' file is no member: its pieces stay in the plan) */
    rc = vgs_list_parsed(&P, c->size, VGARC_FLAT, WHO, fn, user, err, errlen);
    P.nf += 1;
    vgs_parse_free(&P);
    return rc;
}

static int casc_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P, Z;
    if (parse(c, &P, &Z, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = join(&P, &Z);
    vgs_parse_free(&Z);
    if (rc != VG_OK) { vgs_parse_free(&P); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    vgs_stats st;
    rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, &st, err, errlen);
    vgs_parse_free(&P);
    if (rc == VG_OK && st.raw) {   /* (parse unlists an entry whose 'Z' chunk does not inflate: none should be left) */
        seterr(err, errlen, WHO ": %llu chunks do not decode to their stated sizes", (unsigned long long)st.raw);
        return VG_ERR;
    }
    return rc;
}

VGS_ENCODERS(casc, MAGIC, WHO)

/* (for tests and reports) what parse makes of a data file: entries, listed, unlisted, header-only, zero runs, their
 * bytes, free bytes, then the chunks of modes 'N', 'Z', '4', 'F', 'E' */
int vg_casc_stats(const vg_reader *c, uint64_t out[12], char *err, size_t errlen)
{
    vgs_parse P, Z;
    cstats S;
    if (parse(c, &P, &Z, &S, err, errlen) != VG_OK) return VG_ERR;
    vgs_parse_free(&P);
    vgs_parse_free(&Z);
    out[0] = S.entries; out[1] = S.listed; out[2] = S.unlisted; out[3] = S.empty; out[4] = S.zeros; out[5] = S.zero_bytes;
    out[6] = S.free_bytes; out[7] = S.by_mode['N']; out[8] = S.by_mode['Z']; out[9] = S.by_mode['4']; out[10] = S.by_mode['F'];
    out[11] = S.by_mode['E'];
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t casc2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_casc = {
    VG_PLUGIN_ABI, "CASC", 1,
    "Blizzard CASC data file (Data/data/data.NNN): every BLTE entry of plain and zlib chunks as its decoded file, named by "
    "its encoding key; encrypted and other entries kept as they are, unlisted; free space's zeros from the content",
    casc_recognise, casc_list, casc_decode, casc_encoded_size, casc_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = casc_record_kept
};

/* ---- version 2: paths from the storage's TVFS files ---------------------------------------------------------- */

static const char MAGIC2[8] = { 'V', 'G', 'C', 'A', 'S', 'C', '0', '2' };
#define TVFS_MAX (64u << 20)
#define TVFS_DEPTH 8
#define CFG_MAX (4u << 20)

static uint32_t be32v(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }

/* a key's first 9 bytes in the order the storage's tables spell them (a data file header holds them reversed) */
typedef struct k9 { unsigned char b[9]; } k9;
static k9 key9_of(const unsigned char key[16]) { k9 k; for (int i = 0; i < 9; ++i) k.b[i] = key[15 - i]; return k; }
static int k9cmp(const void *a, const void *b) { return memcmp(a, b, 9); }

/* the entries of the side data files, by key */
typedef struct sentry { k9 key; uint32_t side; uint64_t at; } sentry;
static int sentry_cmp(const void *a, const void *b) { return memcmp(((const sentry *)a)->key.b, ((const sentry *)b)->key.b, 9); }

typedef struct sidx { sentry *e; size_t n, cap; int oom; } sidx;

static void sidx_walk(const vg_reader *c, uint32_t side, sidx *X, unsigned char *tab, size_t tabcap, unsigned char *buf)
{
    entry e;
    uint64_t p = 0;
    while (p < c->size) {
        if (!entry_at(c, p, 1, &e, tab, tabcap)) { p = resync(c, p, buf, tab, tabcap); continue; }
        if (e.size > 30) {
            if (X->n == X->cap) {
                const size_t c2 = X->cap ? X->cap * 2 : 4096;
                sentry *ne = c2 > VG_MAX_MEMBERS * 4u ? NULL : realloc(X->e, c2 * sizeof *ne);
                if (!ne) { X->oom = 1; return; }
                X->e = ne; X->cap = c2;
            }
            X->e[X->n++] = (sentry){ key9_of(e.key), side, e.at };
        }
        p = e.at + e.size;
    }
}

/* an entry's decoded bytes ('N' and 'Z' chunks only), malloc'd; NULL when it does not decode within TVFS_MAX */
static unsigned char *blte_read(const vg_reader *c, uint64_t at, size_t *outn, unsigned char *tab, size_t tabcap)
{
    entry e;
    if (!entry_at(c, at, 0, &e, tab, tabcap) || !e.nchunks) return NULL;
    uint64_t total = 0;
    for (uint32_t i = 0; i < e.nchunks; ++i) total += be32(tab + 24 * i + 4);
    if (total > TVFS_MAX) return NULL;
    unsigned char *out = malloc(total ? (size_t)total : 1), *in = NULL;
    size_t o = 0;
    uint64_t q = e.chunks_at;
    for (uint32_t i = 0; i < e.nchunks; ++i) {
        const uint64_t cs = be32(tab + 24 * i), ds = be32(tab + 24 * i + 4);
        if (!out || !cs || cs > TVFS_MAX) goto bad;
        free(in);
        in = malloc((size_t)cs);
        if (!in || rd(c, q, in, (size_t)cs) != VG_OK) goto bad;
        if (in[0] == 'N') { if (cs - 1 != ds) goto bad; memcpy(out + o, in + 1, (size_t)ds); }
        else if (in[0] == 'Z') { uLongf dn = (uLongf)ds; if (uncompress(out + o, &dn, in + 1, (uLong)(cs - 1)) != Z_OK || dn != ds) goto bad; }
        else goto bad;
        o += (size_t)ds;
        q += cs;
    }
    free(in);
    *outn = o;
    return out;
bad:
    free(in); free(out);
    return NULL;
}

/* the names found: (key, path) pairs */
typedef struct nentry { k9 key; char *path; } nentry;
typedef struct names2 { nentry *e; size_t n, cap; int oom; } names2;
static int nentry_cmp(const void *a, const void *b)
{
    const nentry *x = a, *y = b;
    const int c = memcmp(x->key.b, y->key.b, 9);
    return c ? c : strcmp(x->path, y->path);
}

typedef struct tvctx {
    const vg_reader *sides;     /* [1] and [2]: the data files */
    sidx *X;
    const k9 *vfs; size_t nvfs; /* the build's TVFS keys, sorted */
    names2 *N;
    unsigned char *tab; size_t tabcap; unsigned char *buf;
    char *path;
    int bad;
} tvctx;

static unsigned char *tvfs_load(tvctx *T, const k9 *key, size_t *n)
{
    sentry probe = { *key, 0, 0 };
    const sentry *s = bsearch(&probe, T->X->e, T->X->n, sizeof *T->X->e, sentry_cmp);
    if (!s) return NULL;
    unsigned char *t = blte_read(&T->sides[s->side], s->at, n, T->tab, T->tabcap);
    if (t && (*n < 38 || memcmp(t, "TVFS", 4) != 0)) { free(t); return NULL; }
    return t;
}

static void name_add(tvctx *T, const unsigned char *key, const char *path, size_t pl)
{
    names2 *N = T->N;
    if (N->n == N->cap) {
        const size_t c2 = N->cap ? N->cap * 2 : 4096;
        nentry *ne = c2 > VG_MAX_MEMBERS * 4u ? NULL : realloc(N->e, c2 * sizeof *ne);
        if (!ne) { N->oom = 1; return; }
        N->e = ne; N->cap = c2;
    }
    nentry *e = &N->e[N->n];
    memcpy(e->key.b, key, 9);
    e->path = malloc(pl + 1);
    if (!e->path) { N->oom = 1; return; }
    memcpy(e->path, path, pl);
    e->path[pl] = 0;
    ++N->n;
}

static void tvfs_parse(tvctx *T, const unsigned char *t, size_t n, size_t base, int depth);

/* the path table [p, end) of TVFS t, its paths after path[0, base) */
static void tvfs_walk(tvctx *T, const unsigned char *t, size_t n, size_t p, size_t end, size_t base, int depth, int level)
{
    const uint32_t eks = t[6];
    const uint64_t vo = be32v(t + 20), vs = be32v(t + 24), co = be32v(t + 28), cs = be32v(t + 32);
    const unsigned cftsz = cs <= 0xFF ? 1 : cs <= 0xFFFF ? 2 : cs <= 0xFFFFFF ? 3 : 4;
    if (level > 512 || end > n || vo > n || vs > n - vo || co > n || cs > n - co || eks < 9) { T->bad = 1; return; }
    size_t cur = base;
    int prev = 0;
    while (p < end && !T->bad && !T->N->oom) {
        if (t[p] == 0) { if (cur + 1 > VG_MAX_PATH) { T->bad = 1; return; } T->path[cur++] = '/'; ++p; prev = 0; }
        if (p < end && t[p] != 0xFF) {
            const size_t L = t[p];
            if (L > end - p - 1 || cur + L + 2 > VG_MAX_PATH) { T->bad = 1; return; }
            if (prev) T->path[cur++] = '/';
            memcpy(T->path + cur, t + p + 1, L);
            cur += L;
            p += 1 + L;
            prev = 1;
        }
        if (p < end && t[p] == 0) { if (cur + 1 > VG_MAX_PATH) { T->bad = 1; return; } T->path[cur++] = '/'; ++p; prev = 0; }
        if (p < end && t[p] == 0xFF) {
            if (end - p < 5) { T->bad = 1; return; }
            const uint32_t v = be32v(t + p + 1);
            p += 5;
            if (v & 0x80000000u) {
                const size_t sz = v & 0x7FFFFFFFu;
                if (sz < 4 || sz - 4 > end - p) { T->bad = 1; return; }
                tvfs_walk(T, t, n, p, p + sz - 4, cur, depth, level + 1);
                p += sz - 4;
            } else {
                /* a file: its spans */
                if (v >= vs) { T->bad = 1; return; }
                size_t q = (size_t)(vo + v);
                const unsigned ns = t[q++];
                if (ns == 0 || (uint64_t)ns * (8 + cftsz) > vo + vs - q) { T->bad = 1; return; }
                if (ns == 1) {
                    uint32_t cft = 0;
                    for (unsigned k = 0; k < cftsz; ++k) cft = cft << 8 | t[q + 8 + k];
                    if (cft >= cs || eks > cs - cft) { T->bad = 1; return; }
                    const unsigned char *key = t + co + cft;
                    const k9 *mnt = bsearch(key, T->vfs, T->nvfs, sizeof *T->vfs, k9cmp);
                    if (mnt && depth < TVFS_DEPTH) {
                        size_t sn = 0;
                        unsigned char *sub = tvfs_load(T, mnt, &sn);
                        if (sub) {
                            if (cur + 1 > VG_MAX_PATH) { free(sub); T->bad = 1; return; }
                            T->path[cur] = '/';   /* (the mount's ':' as a folder) */
                            tvfs_parse(T, sub, sn, cur + 1, depth + 1);
                            free(sub);
                        } else name_add(T, key, T->path, cur);
                    } else name_add(T, key, T->path, cur);
                }
            }
            cur = base;
            prev = 0;
        }
    }
}

static void tvfs_parse(tvctx *T, const unsigned char *t, size_t n, size_t base, int depth)
{
    if (n < 38 || memcmp(t, "TVFS", 4) != 0) { T->bad = 1; return; }
    const uint64_t po = be32v(t + 12), ps = be32v(t + 16);
    if (po > n || ps > n - po) { T->bad = 1; return; }
    tvfs_walk(T, t, n, (size_t)po, (size_t)(po + ps), base, depth, 0);
}

/* the build configuration's TVFS keys (vfs-root first), sorted after; *root its root's key */
static int cfg_keys(const vg_reader *cfg, k9 **out, size_t *n, k9 *root)
{
    if (cfg->size == 0 || cfg->size > CFG_MAX) return -1;
    char *t = malloc((size_t)cfg->size + 1);
    if (!t || rd(cfg, 0, t, (size_t)cfg->size) != VG_OK) { free(t); return -1; }
    t[cfg->size] = 0;
    size_t cap = 64, k = 0;
    k9 *v = malloc(cap * sizeof *v);
    int have_root = 0;
    for (char *line = t; line && *line && v;) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (!strncmp(line, "vfs-", 4) && !strstr(line, "-size")) {
            /* "vfs-<x> = <ckey> <ekey>" */
            char *eq = strstr(line, " = ");
            char *sp = eq ? strchr(eq + 3, ' ') : NULL;
            if (sp && strlen(sp + 1) >= 18) {
                k9 key;
                int ok = 1;
                for (int i = 0; i < 9 && ok; ++i) {
                    unsigned x;
                    if (sscanf(sp + 1 + 2 * i, "%2x", &x) != 1) ok = 0;
                    key.b[i] = (unsigned char)x;
                }
                if (ok) {
                    if (k == cap) { cap *= 2; k9 *nv = realloc(v, cap * sizeof *nv); if (!nv) { free(v); v = NULL; break; } v = nv; }
                    v[k++] = key;
                    if (!strncmp(line, "vfs-root ", 9)) { *root = key; have_root = 1; }
                }
            }
        }
        line = nl ? nl + 1 : NULL;
    }
    free(t);
    if (!v || !have_root) { free(v); return -1; }
    qsort(v, k, sizeof *v, k9cmp);
    *out = v;
    *n = k;
    return 0;
}

static void names_free(names2 *N) { for (size_t i = 0; i < N->n; ++i) free(N->e[i].path); free(N->e); memset(N, 0, sizeof *N); }

/* every (key, path) the storage names, sorted by key then path */
static int names_read(const vg_reader *sides, names2 *N, char *err, size_t errlen)
{
    memset(N, 0, sizeof *N);
    sidx X = { 0 };
    k9 *vfs = NULL, root;
    size_t nvfs = 0;
    const size_t tabcap = 24u * CHUNKS_MAX;
    unsigned char *tab = malloc(tabcap), *buf = malloc(SCAN + 3);
    char *path = malloc(VG_MAX_PATH + 8);
    int rc = VG_ERR;
    if (!tab || !buf || !path) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (cfg_keys(&sides[0], &vfs, &nvfs, &root) != 0) { seterr(err, errlen, WHO ": side input 1 is not a build configuration with a vfs-root"); goto out; }
    for (uint32_t s = 1; s <= 2; ++s) {
        entry e;
        if (!entry_at(&sides[s], 0, 1, &e, NULL, 0)) { seterr(err, errlen, WHO ": side input %u is not a CASC data file", s + 1); goto out; }
        sidx_walk(&sides[s], s, &X, tab, tabcap, buf);
    }
    if (X.oom) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    qsort(X.e, X.n, sizeof *X.e, sentry_cmp);
    tvctx T = { sides, &X, vfs, nvfs, N, tab, tabcap, buf, path, 0 };
    size_t rn = 0;
    unsigned char *rt = tvfs_load(&T, &root, &rn);
    if (!rt) { seterr(err, errlen, WHO ": the build's vfs-root is not in the data files"); goto out; }
    tvfs_parse(&T, rt, rn, 0, 0);
    free(rt);
    if (T.bad || N->oom) { seterr(err, errlen, WHO ": the TVFS name tables do not read"); goto out; }
    qsort(N->e, N->n, sizeof *N->e, nentry_cmp);
    rc = VG_OK;
out:
    free(X.e); free(vfs); free(tab); free(buf); free(path);
    if (rc != VG_OK) names_free(N);
    return rc;
}

/* P with each entry under its paths (its pieces again for each: the plan keeps one piece per range) */
static int renamed(const vgs_parse *P, const names2 *N, vgs_parse *R)
{
    memset(R, 0, sizeof *R);
    for (size_t i = 0; i < P->nf; ++i) {
        const vgs_file *f = &P->f[i];
        /* the key: the file's name, 32 hex digits (version 1's) */
        k9 key;
        const char *nm = P->names + f->name_at;
        if (f->name_n != 32) return VG_ERR;
        for (int j = 0; j < 9; ++j) { unsigned x; if (sscanf(nm + 2 * j, "%2x", &x) != 1) return VG_ERR; key.b[j] = (unsigned char)x; }
        nentry probe = { key, (char *)"" };
        size_t lo = 0, hi = N->n;
        while (lo < hi) { const size_t mid = (lo + hi) / 2; if (memcmp(N->e[mid].key.b, key.b, 9) < 0) lo = mid + 1; else hi = mid; }
        (void)probe;
        size_t k = lo;
        int named = 0;
        for (; k < N->n && !memcmp(N->e[k].key.b, key.b, 9); ++k) {
            vgs_add_file(R, N->e[k].path, strlen(N->e[k].path));
            for (size_t q = f->first; q < f->first + f->count; ++q) vgs_add_piece(R, P->p[q].at, P->p[q].n, P->p[q].dn, P->p[q].kind);
            named = 1;
        }
        if (!named) {
            char kn[6 + 32];
            memcpy(kn, "_keys/", 6);
            memcpy(kn + 6, nm, 32);
            vgs_add_file(R, kn, sizeof kn);
            for (size_t q = f->first; q < f->first + f->count; ++q) vgs_add_piece(R, P->p[q].at, P->p[q].n, P->p[q].dn, P->p[q].kind);
        }
    }
    return R->oom ? VG_ERR : VG_OK;
}

static int casc2_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    names2 N;
    if (names_read(sides, &N, err, errlen) != VG_OK) return VG_ERR;
    vgs_parse P, Z, R;
    if (parse(c, &P, &Z, NULL, err, errlen) != VG_OK) { names_free(&N); return VG_ERR; }
    int rc = renamed(&P, &N, &R);
    vgs_parse_free(&P);
    names_free(&N);
    if (rc == VG_OK) rc = join(&R, &Z);
    vgs_parse_free(&Z);
    if (rc != VG_OK) { vgs_parse_free(&R); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    R.nf -= 1;
    rc = vgs_list_parsed(&R, c->size, 0, WHO, fn, user, err, errlen);
    R.nf += 1;
    vgs_parse_free(&R);
    return rc;
}

static int casc2_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    (void)sides;   /* (the content and record are version 1's: the names are list's alone) */
    vgs_parse P, Z;
    if (parse(c, &P, &Z, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = join(&P, &Z);
    vgs_parse_free(&Z);
    if (rc != VG_OK) { vgs_parse_free(&P); seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    vgs_stats st;
    rc = vgs_decode_parsed(c, &P, MAGIC2, WHO, content, record, &st, err, errlen);
    vgs_parse_free(&P);
    if (rc == VG_OK && st.raw) { seterr(err, errlen, WHO ": %llu chunks do not decode to their stated sizes", (unsigned long long)st.raw); return VG_ERR; }
    return rc;
}

static uint64_t casc2_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vgs_encoded_size(MAGIC2, WHO, content, record, err, errlen);
}

static void *casc2_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vgs_encoder_open(MAGIC2, WHO, content, record, err, errlen);
}

const vg_plugin vg_plugin_casc2 = {
    VG_PLUGIN_ABI, "CASC", 2,
    "Blizzard CASC data file (side inputs: the build configuration, then the storage's two data files): every BLTE entry "
    "of plain and zlib chunks as its decoded file under each game path the storage's TVFS tables give it (else its key)",
    casc_recognise, NULL, NULL, NULL, NULL, vgs_encode, vgs_encoder_close,
    3, casc2_list_sides, casc2_decode_sides, casc2_encoded_size_sides, casc2_encoder_open_sides,
    .record_kept = casc2_record_kept
};

/* ---- record_kept (vgplugin.h) of version 2's records (vgseg.h's, magic MAGIC2); version 1's is VGS_ENCODERS' ---- */
static uint64_t casc2_record_kept(const vg_reader *record) { return vgs_record_kept(MAGIC2, record); }
