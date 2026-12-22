/* casc.c - the CASC format plugin, version 1 (vgplugin.h): the data files of Blizzard's CASC local storage (Data/data/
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

const vg_plugin vg_plugin_casc = {
    VG_PLUGIN_ABI, "CASC", 1,
    "Blizzard CASC data file (Data/data/data.NNN): every BLTE entry of plain and zlib chunks as its decoded file, named by "
    "its encoding key; encrypted and other entries kept as they are, unlisted; free space's zeros from the content",
    casc_recognise, casc_list, casc_decode, casc_encoded_size, casc_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */
};
