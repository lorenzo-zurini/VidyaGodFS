/* iostore.c - the IOSTORE format plugin, versions 1 to 3 (vgplugin.h; version 3, exact or refused, is described at its section): Unreal Engine 4.26+ / 5 I/O store containers, the
 * .ucas file of a .utoc/.ucas pair (Xenogears' Weltall port: Weltall/Content/Paks/Weltall-Linux.ucas and global.ucas).
 * SIDE INPUT 1 (nsides = 1): the .utoc of the same name, read only (it is a file of its own, stored as it is).
 *
 * THE FORMAT. The .utoc: a 144-byte header ("-==--==--==--==-", the version 1-8, the header's size, the counts of chunks
 * and compression blocks, the block entry's size (12), the compression method names' count and length, the compression
 * block size, the directory index's size, the partition count, the container ID, the encryption key's GUID, the flags
 * (1 compressed, 2 encrypted, 4 signed, 8 indexed), the perfect hash seeds' count (version 4 on), the partition size
 * (version 3 on), the count of chunks without a perfect hash (version 5 on)); then the chunk IDs (12 bytes each: an
 * 8-byte ID, a 2-byte index, a byte of padding, the chunk type), the chunks' offsets and lengths (5 + 5 bytes,
 * big-endian, in an address space of decoded bytes), the seeds (4 bytes each), the chunks without a perfect hash (4
 * bytes each), the compression blocks (5 bytes the block's place in the .ucas, 3 its stored size, 3 its decoded size,
 * 1 its method: 0 none, else the method names' index + 1, all little-endian), the method names (32 bytes each,
 * "Oodle"), the signatures (when signed), the directory index (when indexed: the mount point, the directories, the
 * files with the chunk each names, the string table) and the chunks' metadata. The .ucas: the blocks, each at its
 * place, with alignment fill between them. A chunk starts at a block of the decoded address space (its offset a
 * multiple of the block size) and takes the blocks that cover its length.
 *
 * Over the shared engine (vgseg.h): every block of a chunk whose blocks are all stored (method 0, stored size = decoded
 * size) is a STORED piece; a chunk is a member (the directory index's name under its mount point, or for a chunk no file
 * names "_chunks/<type>/<its 12 bytes in hex>"). A block of any other method (Oodle Kraken in Weltall) is not decoded
 * by this version: it is left a GAP (its bytes in the record, as the alignment fill between blocks is) and its chunk is
 * listed nowhere.
 *
 * THE OODLE HOOK (for a later layout, when src/plugins has an Oodle codec of its own): each block is already its own unit
 * here (parse() makes one piece per block, `method` tells them apart). A version 2 needs from the codec exactly:
 *     long oodlex_decode(const unsigned char *src, size_t n, unsigned char *dst, size_t dn);
 *         one Oodle LZ block (Kraken, Mermaid, Selkie, Leviathan: its own header names the codec) of known decoded size
 *         dn: dn, or -1 when it does not decode to exactly dn bytes;
 *     int oodlex_rebuild(const unsigned char *dec, size_t dn, const unsigned char *rec, size_t rn, unsigned char *out, size_t n);
 *         the block's n bytes made again from its decoded bytes and its record (0, or -1);
 *     long oodlex_record(const unsigned char *src, size_t n, const unsigned char *dec, size_t dn, unsigned char **rec);
 *         the record that makes src again from dec (its size, malloc'd into *rec; empty when an encoder setting alone
 *         makes it), or -1;
 * and vgseg.h a piece kind for it (VGS_OODLE: the unit's record as vgseg keeps a Yaz0 piece's ops). The chunks whose
 * blocks are then all decodable become members; that is a new record layout (IOSTORE/2), this one stays.
 *
 * RECORD LAYOUT IOSTORE/1: vgseg.h's record (magic "VGIOSTO1"): the gaps (alignment fill, undecoded blocks, the
 * container's tail) and the index of the stored pieces. Members: VG_IN_CONTENT ranges (the stored blocks' bytes, back to
 * back in container order).
 *
 * VERSION 2 decodes the Oodle blocks too, through the plugins' own Oodle codec (oodle.h: ood_decode, ood_record,
 * ood_build), so that every chunk whose blocks are stored or Oodle is a member (Weltall: all 897). It is not over vgseg:
 * the container is SEGMENTS in container order: LAYOUT (bytes kept in the record: the alignment fill's non-zero bytes,
 * the tail), ZERO (a run of zeros of at least 64 bytes in the fill: nothing kept), STORED (a stored block: its bytes are
 * the content's), OODLE (an Oodle block: its decoded bytes in the content, its OOD/1 record in the record, made again by
 * ood_build), OODRAW (an Oodle block the codec decodes but whose record it cannot make: its decoded bytes in the content
 * and its bytes kept in the record) and RAW (a block of another method, or one that does not decode: its bytes in the
 * record, its chunk unlisted). List decodes every Oodle block (to know which decode); decode makes and checks every
 * record. Version 1 is unchanged.
 *
 * RECORD LAYOUT IOSTORE/2: every segment's record bytes in container order; then the INDEX, per segment four varints
 * (its kind: 0 LAYOUT, 1 ZERO, 2 STORED, 3 OODLE, 4 OODRAW, 5 RAW; its bytes in the container, in the content, in the
 * record), zlib-compressed; then a 48-byte trailer: "VGIOSTO2", the container's size, the content's size, the number of
 * segments, the index's place and its compressed size (64-bit little-endian).
 *
 * Refused: an encrypted container, more than one partition, a .utoc whose tables run past it, a block outside the .ucas,
 * a chunk whose offset is not on a block or whose blocks' decoded sizes do not add up to its length. Recognise: never
 * (the .ucas has no magic: the converter pairs it with its .utoc, see the report).
 */
#include "cutshort.h"
#include "oodle.h"
#include "vgsegplug.h"

#define WHO "iostore"
#define UTOC_MAX (256u << 20)
static const char MAGIC[8] = { 'V', 'G', 'I', 'O', 'S', 'T', 'O', '1' };
static const unsigned char TOC_MAGIC[16] = { '-', '=', '=', '-', '-', '=', '=', '-', '-', '=', '=', '-', '-', '=', '=', '-' };

static uint64_t be40(const unsigned char *p) { uint64_t v = 0; for (int i = 0; i < 5; ++i) v = v << 8 | p[i]; return v; }
static uint64_t le40(const unsigned char *p) { uint64_t v = 0; for (int i = 4; i >= 0; --i) v = v << 8 | p[i]; return v; }
static uint32_t le24(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16; }

typedef struct toc {
    unsigned char *t;          /* the whole .utoc */
    uint64_t n;
    uint32_t version, nchunks, nblocks, nmethods, bsize, flags;
    const unsigned char *ids, *ol, *blocks, *dir;
    uint64_t dirn;
    uint32_t nfiles_named;     /* (stats) */
} toc;

/* the table [at, at + n) of the .utoc, or NULL */
static const unsigned char *span(const toc *T, uint64_t *at, uint64_t n)
{
    if (*at > T->n || n > T->n - *at) return NULL;
    const unsigned char *p = T->t + *at;
    *at += n;
    return p;
}

static int toc_read(const vg_reader *side, toc *T, char *err, size_t errlen)
{
    memset(T, 0, sizeof *T);
    if (side->size < 144 || side->size > UTOC_MAX) { seterr(err, errlen, WHO ": the .utoc is smaller than its header or over %u bytes", UTOC_MAX); return VG_ERR; }
    T->n = side->size;
    T->t = malloc((size_t)T->n);
    if (!T->t) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
    if (rd(side, 0, T->t, (size_t)T->n) != VG_OK) { seterr(err, errlen, WHO ": the .utoc does not read"); return VG_ERR; }
    const unsigned char *h = T->t;
    if (memcmp(h, TOC_MAGIC, 16) != 0) { seterr(err, errlen, WHO ": the side input is not a .utoc"); return VG_ERR; }
    T->version = h[16];
    const uint32_t hsize = le32(h + 20), besize = le32(h + 32), mlen = le32(h + 40), parts = le32(h + 52);
    T->nchunks = le32(h + 24);
    T->nblocks = le32(h + 28);
    T->nmethods = le32(h + 36);
    T->bsize = le32(h + 44);
    T->dirn = le32(h + 48);
    T->flags = h[80];
    const uint64_t nseeds = T->version >= 4 ? le32(h + 84) : 0, nnoph = T->version >= 5 ? le32(h + 96) : 0;
    if (T->version < 1 || T->version > 8 || hsize < 144 || besize != 12 || T->bsize == 0 || (T->nmethods && mlen == 0)) {
        seterr(err, errlen, WHO ": a .utoc of version %u, header %u, block entries of %u bytes is not read", T->version, hsize, besize);
        return VG_ERR;
    }
    if (T->flags & 2) { seterr(err, errlen, WHO ": the container is encrypted"); return VG_ERR; }
    if (T->version >= 3 && parts > 1) { seterr(err, errlen, WHO ": the container has %u partitions", parts); return VG_ERR; }
    if (T->nchunks > VG_MAX_MEMBERS || T->nblocks > VG_MAX_EXTENTS) { seterr(err, errlen, WHO ": too many chunks or blocks"); return VG_ERR; }
    uint64_t at = hsize;
    T->ids = span(T, &at, 12ull * T->nchunks);
    T->ol = T->ids ? span(T, &at, 10ull * T->nchunks) : NULL;
    if (T->ol && !span(T, &at, 4 * nseeds)) T->ol = NULL;
    if (T->ol && !span(T, &at, 4 * nnoph)) T->ol = NULL;
    T->blocks = T->ol ? span(T, &at, 12ull * T->nblocks) : NULL;
    const unsigned char *names = T->blocks ? span(T, &at, (uint64_t)mlen * T->nmethods) : NULL;
    if (!T->blocks || (T->nmethods && !names)) { seterr(err, errlen, WHO ": the .utoc's tables run past its end"); return VG_ERR; }
    if (T->flags & 4) {   /* signed: the hash size, the TOC's and the blocks' signatures, a SHA-1 per block */
        const unsigned char *hs = span(T, &at, 4);
        if (!hs) { seterr(err, errlen, WHO ": the .utoc's signatures run past its end"); return VG_ERR; }
        const uint64_t hn = le32(hs);
        if (!span(T, &at, 2 * hn) || !span(T, &at, 20ull * T->nblocks)) { seterr(err, errlen, WHO ": the .utoc's signatures run past its end"); return VG_ERR; }
    }
    if (T->version >= 2 && (T->flags & 8) && T->dirn) {
        T->dir = span(T, &at, T->dirn);
        if (!T->dir) { seterr(err, errlen, WHO ": the directory index runs past the .utoc"); return VG_ERR; }
    } else T->dirn = 0;
    return VG_OK;
}

/* ---- the directory index: per chunk, the name a file gives it ---------------------------------------------------- */

typedef struct dread { const unsigned char *p; uint64_t n, at; int bad; } dread;
static uint32_t d32(dread *r)
{
    if (r->at + 4 > r->n) { r->bad = 1; return 0; }
    const uint32_t v = le32(r->p + r->at);
    r->at += 4;
    return v;
}
/* an FString as UTF-8 into a malloc'd string (length in *len), or NULL */
static char *dstr(dread *r, size_t *len)
{
    const int32_t l = (int32_t)d32(r);
    if (r->bad) return NULL;
    if (l == 0) { *len = 0; return calloc(1, 1); }
    if (l > 0) {
        if ((uint64_t)l > r->n - r->at || l > (int32_t)VG_MAX_PATH) { r->bad = 1; return NULL; }
        char *s = malloc((size_t)l + 1);
        if (!s) { r->bad = 1; return NULL; }
        memcpy(s, r->p + r->at, (size_t)l);
        s[l] = 0;
        r->at += (uint64_t)l;
        *len = strlen(s);
        return s;
    }
    if (l == INT32_MIN || (uint64_t)(-(int64_t)l) * 2 > r->n - r->at || -l > (int32_t)VG_MAX_PATH) { r->bad = 1; return NULL; }
    const size_t units = (size_t)-l;
    char *s = malloc(units * 3 + 1);
    if (!s) { r->bad = 1; return NULL; }
    size_t k = vgs_utf16_to_utf8(r->p + r->at, units, 0, s);
    s[k] = 0;
    r->at += 2 * units;
    *len = strlen(s);
    return s;
}

typedef struct dents { uint32_t name, child, sibling, file; } dents;
typedef struct fents { uint32_t name, next, chunk; } fents;
typedef struct names { char **s; size_t *len; uint32_t n; } names;

/* names[chunk] (malloc'd paths, or NULL) from the directory index; VG_OK or VG_ERR */
static int dir_names(toc *T, char **byc, char *err, size_t errlen)
{
    if (!T->dirn) return VG_OK;
    dread r = { T->dir, T->dirn, 0, 0 };
    size_t mlen = 0;
    char *mount = dstr(&r, &mlen);
    const uint32_t nd = d32(&r);
    dents *D = NULL;
    fents *F = NULL;
    names S = { NULL, NULL, 0 };
    uint32_t *stack = NULL;
    size_t *plen = NULL;
    int rc = VG_ERR;
    if (!mount || r.bad || nd > VG_MAX_MEMBERS || (uint64_t)nd * 16 > r.n - r.at) goto bad;
    D = malloc((nd ? nd : 1) * sizeof *D);
    if (!D) goto oom;
    for (uint32_t i = 0; i < nd; ++i) { D[i].name = d32(&r); D[i].child = d32(&r); D[i].sibling = d32(&r); D[i].file = d32(&r); }
    const uint32_t nf = d32(&r);
    if (r.bad || nf > VG_MAX_MEMBERS || (uint64_t)nf * 12 > r.n - r.at) goto bad;
    F = malloc((nf ? nf : 1) * sizeof *F);
    if (!F) goto oom;
    for (uint32_t i = 0; i < nf; ++i) { F[i].name = d32(&r); F[i].next = d32(&r); F[i].chunk = d32(&r); }
    S.n = d32(&r);
    if (r.bad || S.n > VG_MAX_MEMBERS || (uint64_t)S.n * 4 > r.n - r.at) goto bad;
    S.s = calloc(S.n ? S.n : 1, sizeof *S.s);
    S.len = calloc(S.n ? S.n : 1, sizeof *S.len);
    if (!S.s || !S.len) goto oom;
    for (uint32_t i = 0; i < S.n; ++i) { S.s[i] = dstr(&r, &S.len[i]); if (!S.s[i]) goto bad; }
    /* the mount point without its leading "../" parts (UE's "../../../" is the game's root) */
    const char *mp = mount;
    while (!strncmp(mp, "../", 3)) mp += 3;
    if (*mp == '/') ++mp;
    const size_t mpl = strlen(mp);
    /* depth-first over the directories: a stack of (directory, its path's length) */
    stack = malloc((nd ? nd : 1) * sizeof *stack);
    plen = malloc((nd ? nd : 1) * sizeof *plen);
    char *path = malloc(VG_MAX_PATH + 1);
    if (!stack || !plen || !path) { free(path); goto oom; }
    size_t sp = 0;
    uint64_t steps = 0;
    if (nd) { stack[sp] = 0; plen[sp++] = 0; }
    memcpy(path, mp, mpl);
    while (sp) {
        const uint32_t di = stack[--sp];
        size_t pl = plen[sp];
        /* (the path of this directory: rebuilt into path from its parent's length kept with it) */
        if (di >= nd || ++steps > (uint64_t)nd + 1) { free(path); goto bad; }
        size_t base = mpl + pl;
        if (D[di].name != UINT32_MAX) {
            if (D[di].name >= S.n || base + S.len[D[di].name] + 1 > VG_MAX_PATH) { free(path); goto bad; }
            memcpy(path + base, S.s[D[di].name], S.len[D[di].name]);
            base += S.len[D[di].name];
            path[base++] = '/';
        }
        uint64_t fsteps = 0;
        for (uint32_t f = D[di].file; f != UINT32_MAX; f = F[f].next) {
            if (f >= nf || ++fsteps > nf || F[f].name >= S.n || F[f].chunk >= T->nchunks || base + S.len[F[f].name] > VG_MAX_PATH) { free(path); goto bad; }
            if (byc[F[f].chunk]) continue;   /* (a chunk two files name: the first) */
            char *p = malloc(base + S.len[F[f].name] + 1);
            if (!p) { free(path); goto oom; }
            memcpy(p, path, base);
            memcpy(p + base, S.s[F[f].name], S.len[F[f].name]);
            p[base + S.len[F[f].name]] = 0;
            byc[F[f].chunk] = p;
            ++T->nfiles_named;
        }
        /* children (the order they are walked in changes no name) */
        uint64_t csteps = 0;
        for (uint32_t c = D[di].child; c != UINT32_MAX; c = D[c].sibling) {
            if (c >= nd || ++csteps > nd || sp >= nd) { free(path); goto bad; }
            stack[sp] = c;
            plen[sp++] = base - mpl;
        }
        /* a child's path begins with this directory's: until it is walked only this directory's descendants write
         * into the buffer, and only past this directory's path, so the kept length finds it there */
    }
    free(path);
    rc = VG_OK;
    goto out;
bad:
    seterr(err, errlen, WHO ": the directory index does not read");
    goto out;
oom:
    seterr(err, errlen, WHO ": out of memory");
out:
    free(mount); free(D); free(F); free(stack); free(plen);
    if (S.s) for (uint32_t i = 0; i < S.n; ++i) free(S.s[i]);
    free(S.s); free(S.len);
    return rc;
}

/* ---- parse: the stored chunks as files of pieces ------------------------------------------------------------------ */

static const char *type_name(unsigned t)
{
    static const char *const N[] = { "Invalid", "ExportBundleData", "BulkData", "OptionalBulkData", "MemoryMappedBulkData",
                                     "ScriptObjects", "ContainerHeader", "ExternalFile", "ShaderCodeLibrary", "ShaderCode",
                                     "PackageStoreEntry", "DerivedData", "EditorDerivedData", "PackageResource" };
    return t < sizeof N / sizeof *N ? N[t] : "Other";
}

typedef struct iostats { uint64_t chunks, listed, unlisted, blocks, stored, other, other_bytes; } iostats;

static int parse(const vg_reader *c, const vg_reader *side, vgs_parse *P, iostats *st, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    iostats S = { 0 };
    toc T;
    char **byc = NULL;
    int rc = VG_ERR;
    if (toc_read(side, &T, err, errlen) != VG_OK) goto out;
    byc = calloc(T.nchunks ? T.nchunks : 1, sizeof *byc);
    if (!byc) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    if (dir_names(&T, byc, err, errlen) != VG_OK) goto out;
    /* every block inside the .ucas */
    for (uint32_t b = 0; b < T.nblocks; ++b) {
        const unsigned char *e = T.blocks + 12ull * b;
        const uint64_t at = le40(e), cs = le24(e + 5);
        if (at > c->size || cs > c->size - at) { seterr(err, errlen, WHO ": block %u lies outside the .ucas", b); goto out; }
        if (e[11] > T.nmethods) { seterr(err, errlen, WHO ": block %u names compression method %u of %u", b, e[11], T.nmethods); goto out; }
    }
    S.blocks = T.nblocks;
    unsigned char *used = calloc(T.nblocks ? T.nblocks : 1, 1);
    if (!used) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    for (uint32_t i = 0; i < T.nchunks; ++i) {
        const uint64_t off = be40(T.ol + 10ull * i), len = be40(T.ol + 10ull * i + 5);
        ++S.chunks;
        if (off % T.bsize) { free(used); seterr(err, errlen, WHO ": chunk %u does not start on a block", i); goto out; }
        const uint64_t first = off / T.bsize, count = len ? (len - 1) / T.bsize + 1 : 0;
        if (first > T.nblocks || count > T.nblocks - first) { free(used); seterr(err, errlen, WHO ": chunk %u runs past the blocks", i); goto out; }
        int stored = 1;
        uint64_t sum = 0;
        for (uint64_t b = first; b < first + count; ++b) {
            const unsigned char *e = T.blocks + 12 * b;
            if (used[b]) { free(used); seterr(err, errlen, WHO ": block %llu belongs to two chunks", (unsigned long long)b); goto out; }
            used[b] = 1;
            sum += le24(e + 8);
            if (e[11] != 0 || le24(e + 5) != le24(e + 8)) stored = 0;
        }
        if (sum != len) { free(used); seterr(err, errlen, WHO ": chunk %u's blocks decode to %llu bytes, not %llu", i, (unsigned long long)sum, (unsigned long long)len); goto out; }
        if (!stored) { ++S.unlisted; continue; }
        ++S.listed;
        char nm[64];
        const char *name = byc[i];
        size_t nl;
        if (name) nl = strlen(name);
        else {
            static const char hx[] = "0123456789abcdef";
            int k = snprintf(nm, sizeof nm, "_chunks/%s/", type_name(T.ids[12ull * i + 11]));
            for (int j = 0; j < 12; ++j) { nm[k++] = hx[T.ids[12ull * i + j] >> 4]; nm[k++] = hx[T.ids[12ull * i + j] & 15]; }
            nm[k] = 0;
            name = nm;
            nl = (size_t)k;
        }
        vgs_add_file(P, name, nl);
        for (uint64_t b = first; b < first + count; ++b) {
            const unsigned char *e = T.blocks + 12 * b;
            vgs_add_piece(P, le40(e), le24(e + 5), le24(e + 8), VGS_STORED);
        }
    }
    for (uint32_t b = 0; b < T.nblocks; ++b) {
        const unsigned char *e = T.blocks + 12ull * b;
        if (e[11] == 0) ++S.stored;
        else { ++S.other; S.other_bytes += le24(e + 5); }
    }
    free(used);
    if (P->oom) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    rc = VG_OK;
out:
    if (byc) for (uint32_t i = 0; i < T.nchunks; ++i) free(byc[i]);
    free(byc);
    free(T.t);
    if (rc != VG_OK) vgs_parse_free(P);
    if (st) *st = S;
    return rc;
}

static int iostore_recognise(const vg_reader *c) { (void)c; return 0; }

static int iostore_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, sides, &P, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_list_parsed(&P, c->size, 0, WHO, fn, user, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static int iostore_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    vgs_parse P;
    if (parse(c, sides, &P, NULL, err, errlen) != VG_OK) return VG_ERR;
    int rc = vgs_decode_parsed(c, &P, MAGIC, WHO, content, record, NULL, err, errlen);
    vgs_parse_free(&P);
    return rc;
}

static uint64_t iostore_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vgs_encoded_size(MAGIC, WHO, content, record, err, errlen);
}

static void *iostore_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return vgs_encoder_open(MAGIC, WHO, content, record, err, errlen);
}

/* (for tests and reports) what parse makes of a pair */
int vg_iostore_stats(const vg_reader *ucas, const vg_reader *utoc, uint64_t out[7], char *err, size_t errlen)
{
    vgs_parse P;
    iostats S;
    if (parse(ucas, utoc, &P, &S, err, errlen) != VG_OK) return VG_ERR;
    vgs_parse_free(&P);
    out[0] = S.chunks; out[1] = S.listed; out[2] = S.unlisted; out[3] = S.blocks; out[4] = S.stored; out[5] = S.other; out[6] = S.other_bytes;
    return VG_OK;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t iostore2_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_iostore = {
    VG_PLUGIN_ABI, "IOSTORE", 1,
    "Unreal Engine I/O store container (.ucas; side input 1: its .utoc): every chunk whose blocks are stored, as its "
    "file in the directory index (else _chunks/<type>/<id>); compressed (Oodle) blocks kept as they are, unlisted",
    iostore_recognise, NULL, NULL, NULL, NULL, vgs_encode, vgs_encoder_close,
    1, iostore_list_sides, iostore_decode_sides, iostore_encoded_size_sides, iostore_encoder_open_sides,
    .record_kept = NULL   /* not counted: the builder keeps its own rule */
};

/* ---- version 2: the Oodle blocks decoded ------------------------------------------------------------------------- */

#include <zlib.h>

static const unsigned char MAGIC2[8] = { 'V', 'G', 'I', 'O', 'S', 'T', 'O', '2' };
#define TRAILER2 48u
#define ZERO_MIN 64u
#define BLK_MAX (16u << 20)
#define SEGS_MAX (1u << 26)
enum { K_LAYOUT = 0, K_ZERO = 1, K_STORED = 2, K_OODLE = 3, K_OODRAW = 4, K_RAW = 5 };

/* the blocks in container order, each with its chunk (UINT32_MAX: none) and whether that chunk is listed */
typedef struct blk2 { uint64_t at, cs, us; uint32_t chunk, index; int method, oodle, listed, decodes; } blk2;

typedef struct plan2 {
    toc T;
    char **byc;
    blk2 *b;                    /* in container order */
    uint32_t *order;            /* block number -> its place in b */
    int *chunk_ok;              /* per chunk: listed */
} plan2;

static void plan2_free(plan2 *Q)
{
    if (Q->byc) for (uint32_t i = 0; i < Q->T.nchunks; ++i) free(Q->byc[i]);
    free(Q->byc); free(Q->b); free(Q->order); free(Q->chunk_ok); free(Q->T.t);
    memset(Q, 0, sizeof *Q);
}

static int blk_cmp(const void *a, const void *b)
{
    const blk2 *x = a, *y = b;
    return x->at < y->at ? -1 : x->at > y->at ? 1 : 0;
}

/* the plan: blocks, their methods, which decode (decoding every Oodle block once), which chunks are listed */
static int plan2_make(const vg_reader *c, const vg_reader *side, plan2 *Q, char *err, size_t errlen)
{
    memset(Q, 0, sizeof *Q);
    if (toc_read(side, &Q->T, err, errlen) != VG_OK) goto fail;
    toc *T = &Q->T;
    Q->byc = calloc(T->nchunks ? T->nchunks : 1, sizeof *Q->byc);
    Q->b = calloc(T->nblocks ? T->nblocks : 1, sizeof *Q->b);
    Q->order = calloc(T->nblocks ? T->nblocks : 1, sizeof *Q->order);
    Q->chunk_ok = calloc(T->nchunks ? T->nchunks : 1, sizeof *Q->chunk_ok);
    if (!Q->byc || !Q->b || !Q->order || !Q->chunk_ok) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    if (dir_names(T, Q->byc, err, errlen) != VG_OK) goto fail;
    /* which method index is Oodle */
    const uint32_t mlen = le32(T->t + 40);
    const unsigned char *mnames = T->blocks + 12ull * T->nblocks;
    for (uint32_t b = 0; b < T->nblocks; ++b) {
        const unsigned char *e = T->blocks + 12ull * b;
        blk2 *x = &Q->b[b];
        x->at = le40(e); x->cs = le24(e + 5); x->us = le24(e + 8); x->method = e[11]; x->index = b; x->chunk = UINT32_MAX;
        if (x->at > c->size || x->cs > c->size - x->at) { seterr(err, errlen, WHO ": block %u lies outside the .ucas", b); goto fail; }
        if (x->method > (int)T->nmethods) { seterr(err, errlen, WHO ": block %u names compression method %d of %u", b, x->method, T->nmethods); goto fail; }
        if (x->method) {
            const unsigned char *nm = mnames + (uint64_t)mlen * (unsigned)(x->method - 1);
            x->oodle = mlen >= 5 && !memcmp(nm, "Oodle", 5) && (mlen == 5 || nm[5] == 0);
        }
    }
    /* chunks: their blocks */
    for (uint32_t i = 0; i < T->nchunks; ++i) {
        const uint64_t off = be40(T->ol + 10ull * i), len = be40(T->ol + 10ull * i + 5);
        if (off % T->bsize) { seterr(err, errlen, WHO ": chunk %u does not start on a block", i); goto fail; }
        const uint64_t first = off / T->bsize, count = len ? (len - 1) / T->bsize + 1 : 0;
        if (first > T->nblocks || count > T->nblocks - first) { seterr(err, errlen, WHO ": chunk %u runs past the blocks", i); goto fail; }
        uint64_t sum = 0;
        int ok = 1;
        for (uint64_t b = first; b < first + count; ++b) {
            blk2 *x = &Q->b[b];
            if (x->chunk != UINT32_MAX) { seterr(err, errlen, WHO ": block %llu belongs to two chunks", (unsigned long long)b); goto fail; }
            x->chunk = i;
            sum += x->us;
            if (x->method == 0 ? x->cs != x->us : !x->oodle) ok = 0;
        }
        if (sum != len) { seterr(err, errlen, WHO ": chunk %u's blocks decode to %llu bytes, not %llu", i, (unsigned long long)sum, (unsigned long long)len); goto fail; }
        Q->chunk_ok[i] = ok;
    }
    /* every Oodle block of a chunk still listed: decoded once */
    {
        unsigned char *src = malloc(BLK_MAX), *dst = malloc(BLK_MAX);
        if (!src || !dst) { free(src); free(dst); seterr(err, errlen, WHO ": out of memory"); goto fail; }
        for (uint32_t b = 0; b < T->nblocks; ++b) {
            blk2 *x = &Q->b[b];
            if (!x->oodle) { x->decodes = x->method == 0 && x->cs == x->us; continue; }
            char e2[128];
            x->decodes = x->cs <= BLK_MAX && x->us <= BLK_MAX && rd(c, x->at, src, (size_t)x->cs) == VG_OK
                         && ood_decode(src, (size_t)x->cs, dst, (size_t)x->us, e2, sizeof e2) == 0;
            if (!x->decodes && x->chunk != UINT32_MAX) Q->chunk_ok[x->chunk] = 0;
        }
        free(src); free(dst);
    }
    for (uint32_t b = 0; b < T->nblocks; ++b) Q->b[b].listed = Q->b[b].chunk != UINT32_MAX && Q->chunk_ok[Q->b[b].chunk];
    qsort(Q->b, T->nblocks, sizeof *Q->b, blk_cmp);
    for (uint32_t k = 0; k < T->nblocks; ++k) {
        Q->order[Q->b[k].index] = k;
        if (k && Q->b[k].at < Q->b[k - 1].at + Q->b[k - 1].cs) { seterr(err, errlen, WHO ": two blocks overlap"); goto fail; }
    }
    return VG_OK;
fail:
    plan2_free(Q);
    return VG_ERR;
}

/* a block's kind as version 2 keeps it (before the record is made: OODLE may become OODRAW) */
static int kind_of(const blk2 *x)
{
    if (x->listed) return x->method == 0 ? K_STORED : K_OODLE;
    return K_RAW;
}

static int iostore2_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    plan2 Q;
    if (plan2_make(c, sides, &Q, err, errlen) != VG_OK) return VG_ERR;
    /* content places: listed blocks' decoded bytes in container order */
    uint64_t *cat = malloc((Q.T.nblocks ? Q.T.nblocks : 1) * sizeof *cat);
    vgarc_entry *e = calloc(Q.T.nchunks ? Q.T.nchunks : 1, sizeof *e);
    char (*nm)[64] = calloc(Q.T.nchunks ? Q.T.nchunks : 1, 64);
    int rc = VG_ERR;
    if (!cat || !e || !nm) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (uint32_t k = 0; k < Q.T.nblocks; ++k) { cat[k] = at; if (Q.b[k].listed) at += Q.b[k].us; }
    size_t n = 0;
    for (uint32_t i = 0; i < Q.T.nchunks; ++i) {
        if (!Q.chunk_ok[i]) continue;
        const uint64_t off = be40(Q.T.ol + 10ull * i), len = be40(Q.T.ol + 10ull * i + 5);
        const uint64_t first = off / Q.T.bsize, count = len ? (len - 1) / Q.T.bsize + 1 : 0;
        /* its blocks lie back to back in the content (consecutive in the container: checked) */
        uint64_t a = count ? cat[Q.order[first]] : 0;
        for (uint64_t b = first + 1; b < first + count; ++b)
            if (Q.order[b] != Q.order[b - 1] + 1) { seterr(err, errlen, WHO ": chunk %u's blocks are not consecutive", i); goto out; }
        if (Q.byc[i]) { e[n].name = (const unsigned char *)Q.byc[i]; e[n].name_n = strlen(Q.byc[i]); }
        else {
            static const char hx[] = "0123456789abcdef";
            int k = snprintf(nm[i], 64, "_chunks/%s/", type_name(Q.T.ids[12ull * i + 11]));
            for (int j = 0; j < 12; ++j) { nm[i][k++] = hx[Q.T.ids[12ull * i + j] >> 4]; nm[i][k++] = hx[Q.T.ids[12ull * i + j] & 15]; }
            e[n].name = (const unsigned char *)nm[i];
            e[n].name_n = (size_t)k;
        }
        e[n].at = a;
        e[n].n = len;
        ++n;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTENT, WHO, fn, user, err, errlen);
out:
    free(cat); free(e); free(nm);
    plan2_free(&Q);
    return rc;
}

/* ---- the segments, as decode writes them and the encoder reads them ---- */

typedef struct seg2 { uint32_t kind; uint64_t cn, dn, rn; } seg2;
typedef struct segs2 { seg2 *s; size_t n, cap; int oom; } segs2;

static void seg_add(segs2 *S, uint32_t kind, uint64_t cn, uint64_t dn, uint64_t rn)
{
    if (!cn) return;
    if (kind == K_LAYOUT && S->n && S->s[S->n - 1].kind == K_LAYOUT) { S->s[S->n - 1].cn += cn; S->s[S->n - 1].rn += rn; return; }
    if (kind == K_ZERO && S->n && S->s[S->n - 1].kind == K_ZERO) { S->s[S->n - 1].cn += cn; return; }
    if (S->n == S->cap) {
        const size_t c2 = S->cap ? S->cap * 2 : 256;
        seg2 *x = c2 > SEGS_MAX ? NULL : realloc(S->s, c2 * sizeof *x);
        if (!x) { S->oom = 1; return; }
        S->s = x; S->cap = c2;
    }
    S->s[S->n++] = (seg2){ kind, cn, dn, rn };
}

static int put2(vg_writer *w, const void *p, size_t n) { return n ? w->write(w->ctx, p, n) : VG_OK; }

/* the fill [a, b): zero runs of ZERO_MIN or more as ZERO, the rest LAYOUT (its bytes to the record) */
static int fill(const vg_reader *c, uint64_t a, uint64_t b, segs2 *S, vg_writer *record, unsigned char *buf)
{
    while (a < b) {
        const size_t k = b - a < (1u << 20) ? (size_t)(b - a) : (1u << 20);
        if (rd(c, a, buf, k) != VG_OK) return VG_ERR;
        size_t i = 0;
        while (i < k) {
            size_t j = i;
            while (j < k && buf[j] == 0) ++j;
            if (j - i >= ZERO_MIN || (j == k && j > i && a + k < b)) {   /* (a run cut by the buffer: zero as it is) */
                seg_add(S, K_ZERO, j - i, 0, 0);
                i = j;
                continue;
            }
            /* layout up to the next run of ZERO_MIN zeros */
            size_t e = j;
            while (e < k) {
                if (buf[e]) { ++e; continue; }
                size_t z = e;
                while (z < k && buf[z] == 0) ++z;
                if (z - e >= ZERO_MIN || z == k) break;
                e = z;
            }
            if (put2(record, buf + i, e - i) != VG_OK) return VG_ERR;
            seg_add(S, K_LAYOUT, e - i, 0, e - i);
            i = e;
        }
        a += k;
    }
    return VG_OK;
}

static void varint(unsigned char **p, uint64_t v) { while (v >= 0x80) { *(*p)++ = (unsigned char)(v | 0x80); v >>= 7; } *(*p)++ = (unsigned char)v; }

typedef struct counting2 { vg_writer *w; uint64_t n; } counting2;
static int counting2_write(void *ctx, const void *buf, size_t n) { counting2 *c = ctx; c->n += n; return c->w->write(c->w->ctx, buf, n); }

static int iostore2_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    plan2 Q;
    if (plan2_make(c, sides, &Q, err, errlen) != VG_OK) return VG_ERR;
    segs2 S = { 0 };
    counting2 cc = { content, 0 }, rc = { record, 0 };
    vg_writer cw = { &cc, counting2_write }, rw = { &rc, counting2_write };
    unsigned char *buf = malloc(1u << 20), *src = malloc(BLK_MAX), *dec = malloc(BLK_MAX), *again = malloc(BLK_MAX);
    unsigned char *ix = NULL, *zx = NULL;
    int ret = VG_ERR;
    if (!buf || !src || !dec || !again) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (uint32_t k = 0; k < Q.T.nblocks; ++k) {
        const blk2 *x = &Q.b[k];
        if (fill(c, at, x->at, &S, &rw, buf) != VG_OK) { seterr(err, errlen, WHO ": a reader or writer failed"); goto out; }
        const int kind = kind_of(x);
        if (x->cs > BLK_MAX || x->us > BLK_MAX || rd(c, x->at, src, (size_t)x->cs) != VG_OK) { seterr(err, errlen, WHO ": a block does not read"); goto out; }
        if (kind == K_STORED) {
            if (put2(&cw, src, (size_t)x->cs) != VG_OK) goto wfail;
            seg_add(&S, K_STORED, x->cs, x->cs, 0);
        } else if (kind == K_OODLE) {
            if (ood_decode(src, (size_t)x->cs, dec, (size_t)x->us, err, errlen) != 0) goto out;   /* (list decoded it) */
            unsigned char *orec = NULL;
            size_t orecn = 0;
            char e2[128];
            int made = ood_record(src, (size_t)x->cs, dec, (size_t)x->us, &orec, &orecn, NULL, e2, sizeof e2) == 0;
            /* the check: the block again from the record and its decoded bytes */
            if (made) made = ood_build(orec, orecn, dec, (size_t)x->us, again, BLK_MAX, e2, sizeof e2) == 0 && !memcmp(again, src, (size_t)x->cs);
            if (put2(&cw, dec, (size_t)x->us) != VG_OK) { free(orec); goto wfail; }
            if (made) { if (put2(&rw, orec, orecn) != VG_OK) { free(orec); goto wfail; } seg_add(&S, K_OODLE, x->cs, x->us, orecn); }
            else { if (put2(&rw, src, (size_t)x->cs) != VG_OK) { free(orec); goto wfail; } seg_add(&S, K_OODRAW, x->cs, x->us, x->cs); }
            free(orec);
        } else {
            if (put2(&rw, src, (size_t)x->cs) != VG_OK) goto wfail;
            seg_add(&S, K_RAW, x->cs, 0, x->cs);
        }
        at = x->at + x->cs;
    }
    if (fill(c, at, c->size, &S, &rw, buf) != VG_OK) goto wfail;
    if (S.oom) { seterr(err, errlen, WHO ": out of memory or too many segments"); goto out; }
    {
        const size_t cap = S.n * 40 + 16;
        ix = malloc(cap);
        if (!ix) { seterr(err, errlen, WHO ": out of memory"); goto out; }
        unsigned char *p = ix;
        for (size_t i = 0; i < S.n; ++i) { varint(&p, S.s[i].kind); varint(&p, S.s[i].cn); varint(&p, S.s[i].dn); varint(&p, S.s[i].rn); }
        uLongf zn = compressBound((uLong)(p - ix));
        zx = malloc(zn);
        if (!zx || compress2(zx, &zn, ix, (uLong)(p - ix), 9) != Z_OK) { seterr(err, errlen, WHO ": out of memory"); goto out; }
        unsigned char t[TRAILER2];
        memcpy(t, MAGIC2, 8);
        const uint64_t v[5] = { c->size, cc.n, S.n, rc.n, zn };
        for (int j = 0; j < 5; ++j) for (int b = 0; b < 8; ++b) t[8 + 8 * j + b] = (unsigned char)(v[j] >> (8 * b));
        if (put2(&rw, zx, zn) != VG_OK || put2(&rw, t, TRAILER2) != VG_OK) goto wfail;
    }
    ret = VG_OK;
    goto out;
wfail:
    seterr(err, errlen, WHO ": a reader or writer failed");
out:
    free(buf); free(src); free(dec); free(again); free(ix); free(zx); free(S.s);
    plan2_free(&Q);
    return ret;
}

/* ---- the encoder ---- */

typedef struct enc2 {
    const vg_reader *content, *record;
    seg2 *s;
    size_t n;
    uint64_t *cat, *dat, *rat;
    uint64_t size;
    size_t cached;
    unsigned char *blk, *rec, *dec;
} enc2;

static void enc2_free(enc2 *e)
{
    if (!e) return;
    free(e->s); free(e->cat); free(e->dat); free(e->rat); free(e->blk); free(e->rec); free(e->dec);
    free(e);
}

static int uvar(const unsigned char **p, const unsigned char *end, uint64_t *v)
{
    *v = 0;
    for (int sh = 0; sh < 64; sh += 7) {
        if (*p >= end) return -1;
        const unsigned char b = *(*p)++;
        *v |= (uint64_t)(b & 0x7F) << sh;
        if (!(b & 0x80)) return 0;
    }
    return -1;
}

static enc2 *enc2_read(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK || memcmp(t, MAGIC2, 8) != 0) {
        seterr(err, errlen, WHO ": not an IOSTORE/2 record");
        return NULL;
    }
    uint64_t v[5];
    for (int j = 0; j < 5; ++j) v[j] = le64(t + 8 + 8 * j);
    const uint64_t size = v[0], csize = v[1], ns = v[2], where = v[3], zn = v[4];
    if (csize != content->size || ns > SEGS_MAX || where > record->size - TRAILER2 || zn != record->size - TRAILER2 - where || zn > (64u << 20)) {
        seterr(err, errlen, WHO ": the record's trailer does not fit its content");
        return NULL;
    }
    enc2 *e = calloc(1, sizeof *e);
    unsigned char *z = malloc(zn ? (size_t)zn : 1), *ix = NULL;
    if (e) {
        e->s = malloc((ns ? (size_t)ns : 1) * sizeof *e->s);
        e->cat = malloc(((size_t)ns + 1) * sizeof *e->cat);
        e->dat = malloc(((size_t)ns + 1) * sizeof *e->dat);
        e->rat = malloc(((size_t)ns + 1) * sizeof *e->rat);
    }
    const uLongf ixcap = (uLongf)(ns * 40 + 16);
    ix = malloc(ixcap);
    if (!e || !z || !ix || !e->s || !e->cat || !e->dat || !e->rat) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    e->content = content; e->record = record; e->n = (size_t)ns; e->size = size; e->cached = SIZE_MAX;
    uLongf ixn = ixcap;
    if (rd(record, where, z, (size_t)zn) != VG_OK || uncompress(ix, &ixn, z, (uLong)zn) != Z_OK) { seterr(err, errlen, WHO ": the record's index does not read"); goto fail; }
    const unsigned char *p = ix, *end = ix + ixn;
    uint64_t ca = 0, da = 0, ra = 0;
    for (size_t i = 0; i < e->n; ++i) {
        uint64_t k, cn, dn, rn;
        if (uvar(&p, end, &k) || uvar(&p, end, &cn) || uvar(&p, end, &dn) || uvar(&p, end, &rn)) goto bad;
        const int ok = (k == K_LAYOUT && !dn && rn == cn) || (k == K_ZERO && !dn && !rn) || (k == K_STORED && dn == cn && !rn && cn <= BLK_MAX)
                       || (k == K_OODLE && cn <= BLK_MAX && dn <= BLK_MAX && rn <= BLK_MAX + 4096) || (k == K_OODRAW && rn == cn && cn <= BLK_MAX && dn <= BLK_MAX)
                       || (k == K_RAW && !dn && rn == cn);
        if (!ok || cn > size - ca || dn > csize - da || rn > where - ra) goto bad;
        e->s[i] = (seg2){ (uint32_t)k, cn, dn, rn };
        e->cat[i] = ca; e->dat[i] = da; e->rat[i] = ra;
        ca += cn; da += dn; ra += rn;
    }
    if (p != end || ca != size || da != csize || ra != where) goto bad;
    e->cat[e->n] = ca;
    free(z); free(ix);
    return e;
bad:
    seterr(err, errlen, WHO ": the record's segments do not fit");
fail:
    free(z); free(ix);
    enc2_free(e);
    return NULL;
}

static uint64_t iostore2_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    enc2 *e = enc2_read(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->size;
    enc2_free(e);
    return n;
}

static void *iostore2_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return enc2_read(content, record, err, errlen);
}

static int iostore2_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc2 *e = encoder;
    unsigned char *b = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, WHO ": a read past the container's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->n;
        while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; if (e->cat[mid] <= at) lo = mid; else hi = mid; }
        const seg2 *s = &e->s[lo];
        const uint64_t o = at - e->cat[lo];
        const size_t k = (size_t)(s->cn - o) < n ? (size_t)(s->cn - o) : n;
        switch (s->kind) {
        case K_ZERO: memset(b, 0, k); break;
        case K_STORED: if (rd(e->content, e->dat[lo] + o, b, k) != VG_OK) goto bad; break;
        case K_OODLE:
            if (e->cached != lo) {
                if (!e->blk) { e->blk = malloc(BLK_MAX); e->rec = malloc(BLK_MAX + 4096); e->dec = malloc(BLK_MAX); }
                if (!e->blk || !e->rec || !e->dec) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
                e->cached = SIZE_MAX;
                if (rd(e->record, e->rat[lo], e->rec, (size_t)s->rn) != VG_OK || rd(e->content, e->dat[lo], e->dec, (size_t)s->dn) != VG_OK) goto bad;
                uint64_t on = 0, odn = 0;
                if (ood_record_sizes(e->rec, (size_t)s->rn, &on, &odn) != 0 || on != s->cn || odn != s->dn
                    || ood_build(e->rec, (size_t)s->rn, e->dec, (size_t)s->dn, e->blk, BLK_MAX, err, errlen) != 0) {
                    if (err && !*err) seterr(err, errlen, WHO ": an Oodle block is not made again");
                    return VG_ERR;
                }
                e->cached = lo;
            }
            memcpy(b, e->blk + o, k);
            break;
        default: /* LAYOUT, OODRAW, RAW: the record's bytes */
            if (rd(e->record, e->rat[lo] + o, b, k) != VG_OK) goto bad;
        }
        b += k; at += k; n -= k;
    }
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the record or content does not read");
    return VG_ERR;
}

static void iostore2_encoder_close(void *e) { enc2_free(e); }

/* (for tests and reports) an IOSTORE/2 record's segments: per kind (0-5) their count and their record bytes */
int vg_iostore2_record_stats(const vg_reader *record, uint64_t count[6], uint64_t bytes[6], char *err, size_t errlen)
{
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK || memcmp(t, MAGIC2, 8) != 0) { seterr(err, errlen, WHO ": not an IOSTORE/2 record"); return VG_ERR; }
    vg_reader fake = { NULL, le64(t + 16), NULL };   /* (only its size is looked at) */
    enc2 *e = enc2_read(&fake, record, err, errlen);
    if (!e) return VG_ERR;
    for (int k = 0; k < 6; ++k) count[k] = bytes[k] = 0;
    for (size_t j = 0; j < e->n; ++j) { count[e->s[j].kind]++; bytes[e->s[j].kind] += e->s[j].rn; }
    enc2_free(e);
    return VG_OK;
}

const vg_plugin vg_plugin_iostore2 = {
    VG_PLUGIN_ABI, "IOSTORE", 2,
    "Unreal Engine I/O store container (.ucas; side input 1: its .utoc): every chunk whose blocks are stored or Oodle "
    "(decoded and made again by the plugins' own Oodle codec), as its file in the directory index (else _chunks/<type>/<id>)",
    iostore_recognise, NULL, NULL, NULL, NULL, iostore2_encode, iostore2_encoder_close,
    1, iostore2_list_sides, iostore2_decode_sides, iostore2_encoded_size_sides, iostore2_encoder_open_sides,
    .record_kept = iostore2_record_kept
};

/* ---- record_kept (vgplugin.h) of IOSTORE/2 records: an OODLE block's OOD record (its parse), an OODRAW block's bytes and a
 * RAW block's bytes (another method, or one that does not decode) are kept; LAYOUT, ZERO and STORED segments and the
 * index are layout. IOSTORE 1 leaves it NULL: its record (vgseg.h's) keeps the undecoded Oodle blocks as gaps, which
 * cannot be told from the alignment fill without the .utoc. ---- */
static uint64_t iostore2_record_kept(const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, le64(t + 16), NULL };   /* the content's size as the trailer states it: never read */
    enc2 *e = enc2_read(&none, record, err, sizeof err);
    if (!e) return UINT64_MAX;
    uint64_t kept = 0;
    for (size_t i = 0; i < e->n; ++i)
        if (e->s[i].kind == K_OODLE || e->s[i].kind == K_OODRAW || e->s[i].kind == K_RAW) kept += e->s[i].rn;
    enc2_free(e);
    return kept;
}

/* ---- version 3 (arc-oodle-e): exact or refused --------------------------------------------------------------------
 *
 * IOSTORE 3 is IOSTORE 2 under the user's no-fallback rule (12-28): its record holds layout and parameters only
 * (record_kept 0), or the container is refused. It keeps every path IOSTORE 2 makes exactly (stored blocks, the
 * alignment fill as zero runs and layout bytes, the directory index's names) and:
 *   - an Oodle block in one of oodle.h's FORMS (a stored block or quantum, a block of one repeated byte: Weltall's 11
 *     filled blocks) is made again from an OOD/F record, parameters only;
 *   - an Oodle block that decodes but is in no form (a Kraken LZ or entropy chunk: Oodle's own encoder decisions, which
 *     no encoder here makes) REFUSES the container, in list and in decode (Xenogears' Weltall-Linux.ucas: 323 such
 *     blocks); so does a block of a method other than Oodle;
 *   - a chunk DAMAGED AS SHIPPED (a block of it that is stored with sizes that differ, or an Oodle block that does not
 *     decode to its size) is listed as "<its name>.oodle" (".stored" when it has no Oodle block), its blocks' bytes as
 *     they are, back to back in the content;
 *   - a block no chunk names is unreferenced space: layout, like the fill around it.
 * RECORD LAYOUT IOSTORE/3: IOSTORE/2's (segment bytes in container order, the zlib-compressed index of four varints per
 * segment, a 48-byte trailer), magic "VGIOSTO3", the kinds 0 LAYOUT, 1 ZERO, 2 STORED, 3 FORM (an Oodle block: its decoded
 * bytes in the content, its OOD/F record in the record), 4 SHIPPED (a damaged chunk's block: its bytes in the content).
 * IOSTORE 3 closes only IOSTORE/3 records; IOSTORE 1 and 2 refuse them.
 */

static const unsigned char MAGIC3[8] = { 'V', 'G', 'I', 'O', 'S', 'T', 'O', '3' };
enum { K3_LAYOUT = 0, K3_ZERO = 1, K3_STORED = 2, K3_FORM = 3, K3_SHIPPED = 4 };
#define FORM_MAX 512u   /* an OOD/F record of a block of up to BLK_MAX decoded bytes */

/* per chunk: 0 listed as it is, 1 damaged as shipped */
typedef struct plan3 { plan2 Q; unsigned char *shipped, *has_oodle; } plan3;

static void plan3_free(plan3 *P) { plan2_free(&P->Q); free(P->shipped); free(P->has_oodle); memset(P, 0, sizeof *P); }

static int plan3_make(const vg_reader *c, const vg_reader *side, plan3 *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    plan2 *Q = &P->Q;
    if (toc_read(side, &Q->T, err, errlen) != VG_OK) goto fail;
    toc *T = &Q->T;
    Q->byc = calloc(T->nchunks ? T->nchunks : 1, sizeof *Q->byc);
    Q->b = calloc(T->nblocks ? T->nblocks : 1, sizeof *Q->b);
    Q->order = calloc(T->nblocks ? T->nblocks : 1, sizeof *Q->order);
    Q->chunk_ok = calloc(T->nchunks ? T->nchunks : 1, sizeof *Q->chunk_ok);
    P->shipped = calloc(T->nchunks ? T->nchunks : 1, 1);
    P->has_oodle = calloc(T->nchunks ? T->nchunks : 1, 1);
    if (!Q->byc || !Q->b || !Q->order || !Q->chunk_ok || !P->shipped || !P->has_oodle) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    if (dir_names(T, Q->byc, err, errlen) != VG_OK) goto fail;
    const uint32_t mlen = le32(T->t + 40);
    const unsigned char *mnames = T->blocks + 12ull * T->nblocks;
    for (uint32_t b = 0; b < T->nblocks; ++b) {
        const unsigned char *e = T->blocks + 12ull * b;
        blk2 *x = &Q->b[b];
        x->at = le40(e); x->cs = le24(e + 5); x->us = le24(e + 8); x->method = e[11]; x->index = b; x->chunk = UINT32_MAX;
        if (x->at > c->size || x->cs > c->size - x->at) { vg_cut_short(err, errlen, x->at + x->cs, c->size); goto fail; }
        if (x->method > (int)T->nmethods) { seterr(err, errlen, WHO ": block %u names compression method %d of %u", b, x->method, T->nmethods); goto fail; }
        if (x->method) {
            const unsigned char *nm = mnames + (uint64_t)mlen * (unsigned)(x->method - 1);
            x->oodle = mlen >= 5 && !memcmp(nm, "Oodle", 5) && (mlen == 5 || nm[5] == 0);
        }
    }
    for (uint32_t i = 0; i < T->nchunks; ++i) {
        const uint64_t off = be40(T->ol + 10ull * i), len = be40(T->ol + 10ull * i + 5);
        if (off % T->bsize) { seterr(err, errlen, WHO ": chunk %u does not start on a block", i); goto fail; }
        const uint64_t first = off / T->bsize, count = len ? (len - 1) / T->bsize + 1 : 0;
        if (first > T->nblocks || count > T->nblocks - first) { seterr(err, errlen, WHO ": chunk %u runs past the blocks", i); goto fail; }
        uint64_t sum = 0;
        for (uint64_t b = first; b < first + count; ++b) {
            blk2 *x = &Q->b[b];
            if (x->chunk != UINT32_MAX) { seterr(err, errlen, WHO ": block %llu belongs to two chunks", (unsigned long long)b); goto fail; }
            x->chunk = i;
            sum += x->us;
            if (x->method && !x->oodle) {
                const unsigned char *nm = mnames + (uint64_t)mlen * (unsigned)(x->method - 1);
                seterr(err, errlen, WHO ": block %llu (chunk %u) is compressed with \"%.*s\", which IOSTORE 3 does not read, and it keeps no bytes as they are",
                       (unsigned long long)b, i, (int)(mlen < 32 ? mlen : 32), (const char *)nm);
                goto fail;
            }
            if (x->oodle) P->has_oodle[i] = 1;
            if (x->method == 0 && x->cs != x->us) P->shipped[i] = 1;   /* stored, with sizes that differ: damaged */
        }
        if (sum != len) { seterr(err, errlen, WHO ": chunk %u's blocks decode to %llu bytes, not %llu", i, (unsigned long long)sum, (unsigned long long)len); goto fail; }
    }
    /* every Oodle block of a chunk: decoded once; damaged, in a form, or refused */
    {
        unsigned char *src = malloc(BLK_MAX), *dst = malloc(BLK_MAX);
        if (!src || !dst) { free(src); free(dst); seterr(err, errlen, WHO ": out of memory"); goto fail; }
        for (uint32_t b = 0; b < T->nblocks; ++b) {
            blk2 *x = &Q->b[b];
            if (!x->oodle || x->chunk == UINT32_MAX) continue;
            char e2[128];
            x->decodes = x->cs <= BLK_MAX && x->us <= BLK_MAX && rd(c, x->at, src, (size_t)x->cs) == VG_OK
                         && ood_decode(src, (size_t)x->cs, dst, (size_t)x->us, e2, sizeof e2) == 0;
            if (!x->decodes) { P->shipped[x->chunk] = 1; continue; }
            unsigned char *fr = NULL;
            size_t frn = 0;
            if (ood_form(src, (size_t)x->cs, dst, (size_t)x->us, &fr, &frn) != 0) {
                free(src); free(dst);
                seterr(err, errlen, WHO ": block %u (chunk %u, byte %llu, %llu bytes for %llu) is an Oodle Kraken LZ or entropy chunk: no encoder here makes Oodle's compression again exactly, and IOSTORE 3 keeps no parse",
                       b, x->chunk, (unsigned long long)x->at, (unsigned long long)x->cs, (unsigned long long)x->us);
                goto fail;
            }
            free(fr);
        }
        free(src); free(dst);
    }
    for (uint32_t i = 0; i < T->nchunks; ++i) Q->chunk_ok[i] = 1;
    for (uint32_t b = 0; b < T->nblocks; ++b) Q->b[b].listed = Q->b[b].chunk != UINT32_MAX;
    qsort(Q->b, T->nblocks, sizeof *Q->b, blk_cmp);
    for (uint32_t k = 0; k < T->nblocks; ++k) {
        Q->order[Q->b[k].index] = k;
        if (k && Q->b[k].at < Q->b[k - 1].at + Q->b[k - 1].cs) { seterr(err, errlen, WHO ": two blocks overlap"); goto fail; }
    }
    return VG_OK;
fail:
    plan3_free(P);
    return VG_ERR;
}

/* a block's kind in IOSTORE/3 (UINT32_MAX: no chunk names it, so it is fill) */
static uint32_t kind3_of(const plan3 *P, const blk2 *x)
{
    if (x->chunk == UINT32_MAX) return UINT32_MAX;
    if (P->shipped[x->chunk]) return K3_SHIPPED;
    return x->method == 0 ? K3_STORED : K3_FORM;
}

/* a block's bytes in the content */
static uint64_t content3_n(const plan3 *P, const blk2 *x)
{
    const uint32_t k = kind3_of(P, x);
    return k == K3_FORM ? x->us : k == UINT32_MAX ? 0 : x->cs;
}

static int iostore3_list_sides(const vg_reader *c, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    plan3 P;
    if (plan3_make(c, sides, &P, err, errlen) != VG_OK) return VG_ERR;
    plan2 *Q = &P.Q;
    uint64_t *cat = malloc((Q->T.nblocks ? Q->T.nblocks : 1) * sizeof *cat);
    vgarc_entry *e = calloc(Q->T.nchunks ? Q->T.nchunks : 1, sizeof *e);
    char (*nm)[64] = calloc(Q->T.nchunks ? Q->T.nchunks : 1, 64);
    char **sn = calloc(Q->T.nchunks ? Q->T.nchunks : 1, sizeof *sn);
    int rc = VG_ERR;
    if (!cat || !e || !nm || !sn) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (uint32_t k = 0; k < Q->T.nblocks; ++k) { cat[k] = at; at += content3_n(&P, &Q->b[k]); }
    size_t n = 0;
    for (uint32_t i = 0; i < Q->T.nchunks; ++i) {
        const uint64_t off = be40(Q->T.ol + 10ull * i), len = be40(Q->T.ol + 10ull * i + 5);
        const uint64_t first = off / Q->T.bsize, count = len ? (len - 1) / Q->T.bsize + 1 : 0;
        uint64_t a = count ? cat[Q->order[first]] : 0, bytes = 0;
        for (uint64_t b = first; b < first + count; ++b) {
            if (b > first && Q->order[b] != Q->order[b - 1] + 1) { seterr(err, errlen, WHO ": chunk %u's blocks are not consecutive", i); goto out; }
            bytes += content3_n(&P, &Q->b[Q->order[b]]);
        }
        const char *name;
        size_t nl;
        if (Q->byc[i]) { name = Q->byc[i]; nl = strlen(Q->byc[i]); }
        else {
            static const char hx[] = "0123456789abcdef";
            int k = snprintf(nm[i], 64, "_chunks/%s/", type_name(Q->T.ids[12ull * i + 11]));
            for (int j = 0; j < 12; ++j) { nm[i][k++] = hx[Q->T.ids[12ull * i + j] >> 4]; nm[i][k++] = hx[Q->T.ids[12ull * i + j] & 15]; }
            name = nm[i];
            nl = (size_t)k;
        }
        if (P.shipped[i]) {
            /* damaged as shipped: "<name>.oodle" (".stored"), its blocks' bytes as they are */
            const char *suf = P.has_oodle[i] ? ".oodle" : ".stored";
            if (nl + strlen(suf) > VG_MAX_PATH) { seterr(err, errlen, WHO ": chunk %u's name is too long", i); goto out; }
            sn[i] = malloc(nl + strlen(suf) + 1);
            if (!sn[i]) { seterr(err, errlen, WHO ": out of memory"); goto out; }
            memcpy(sn[i], name, nl);
            strcpy(sn[i] + nl, suf);
            name = sn[i];
            nl += strlen(suf);
        }
        e[n].name = (const unsigned char *)name;
        e[n].name_n = nl;
        e[n].at = a;
        e[n].n = bytes;
        ++n;
    }
    rc = vgarc_emit(e, n, 0, VG_IN_CONTENT, WHO, fn, user, err, errlen);
out:
    if (sn) for (uint32_t i = 0; i < Q->T.nchunks; ++i) free(sn[i]);
    free(sn); free(cat); free(e); free(nm);
    plan3_free(&P);
    return rc;
}

static int iostore3_decode_sides(const vg_reader *c, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    plan3 P;
    if (plan3_make(c, sides, &P, err, errlen) != VG_OK) return VG_ERR;
    plan2 *Q = &P.Q;
    segs2 S = { 0 };
    counting2 cc = { content, 0 }, rc = { record, 0 };
    vg_writer cw = { &cc, counting2_write }, rw = { &rc, counting2_write };
    unsigned char *buf = malloc(1u << 20), *src = malloc(BLK_MAX), *dec = malloc(BLK_MAX), *again = malloc(BLK_MAX);
    unsigned char *ix = NULL, *zx = NULL;
    int ret = VG_ERR;
    if (!buf || !src || !dec || !again) { seterr(err, errlen, WHO ": out of memory"); goto out; }
    uint64_t at = 0;
    for (uint32_t k = 0; k < Q->T.nblocks; ++k) {
        const blk2 *x = &Q->b[k];
        const uint32_t kind = kind3_of(&P, x);
        if (kind == UINT32_MAX) continue;   /* (no chunk names it: fill) */
        if (fill(c, at, x->at, &S, &rw, buf) != VG_OK) goto wfail;
        if (x->cs > BLK_MAX || x->us > BLK_MAX || rd(c, x->at, src, (size_t)x->cs) != VG_OK) { seterr(err, errlen, WHO ": a block does not read"); goto out; }
        if (kind == K3_STORED || kind == K3_SHIPPED) {
            if (put2(&cw, src, (size_t)x->cs) != VG_OK) goto wfail;
            seg_add(&S, kind, x->cs, x->cs, 0);
        } else {
            unsigned char *fr = NULL;
            size_t frn = 0;
            char e2[128];
            if (ood_decode(src, (size_t)x->cs, dec, (size_t)x->us, err, errlen) != 0) goto out;   /* (plan3_make decoded it) */
            if (ood_form(src, (size_t)x->cs, dec, (size_t)x->us, &fr, &frn) != 0 || frn > FORM_MAX
                || ood_form_build(fr, frn, dec, (size_t)x->us, again, BLK_MAX, e2, sizeof e2) != 0 || memcmp(again, src, (size_t)x->cs)) {
                free(fr);
                seterr(err, errlen, WHO ": internal error: an Oodle block's form is not made again");
                goto out;
            }
            if (put2(&cw, dec, (size_t)x->us) != VG_OK || put2(&rw, fr, frn) != VG_OK) { free(fr); goto wfail; }
            seg_add(&S, K3_FORM, x->cs, x->us, frn);
            free(fr);
        }
        at = x->at + x->cs;
    }
    if (fill(c, at, c->size, &S, &rw, buf) != VG_OK) goto wfail;
    if (S.oom) { seterr(err, errlen, WHO ": out of memory or too many segments"); goto out; }
    {
        const size_t cap = S.n * 40 + 16;
        ix = malloc(cap);
        if (!ix) { seterr(err, errlen, WHO ": out of memory"); goto out; }
        unsigned char *p = ix;
        for (size_t i = 0; i < S.n; ++i) { varint(&p, S.s[i].kind); varint(&p, S.s[i].cn); varint(&p, S.s[i].dn); varint(&p, S.s[i].rn); }
        uLongf zn = compressBound((uLong)(p - ix));
        zx = malloc(zn);
        if (!zx || compress2(zx, &zn, ix, (uLong)(p - ix), 9) != Z_OK) { seterr(err, errlen, WHO ": out of memory"); goto out; }
        unsigned char t[TRAILER2];
        memcpy(t, MAGIC3, 8);
        const uint64_t v[5] = { c->size, cc.n, S.n, rc.n, zn };
        for (int j = 0; j < 5; ++j) for (int b = 0; b < 8; ++b) t[8 + 8 * j + b] = (unsigned char)(v[j] >> (8 * b));
        if (put2(&rw, zx, zn) != VG_OK || put2(&rw, t, TRAILER2) != VG_OK) goto wfail;
    }
    ret = VG_OK;
    goto out;
wfail:
    seterr(err, errlen, WHO ": a reader or writer failed");
out:
    free(buf); free(src); free(dec); free(again); free(ix); free(zx); free(S.s);
    plan3_free(&P);
    return ret;
}

/* the IOSTORE/3 record's segments (as enc2_read does for IOSTORE/2) */
static enc2 *enc3_read(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK || memcmp(t, MAGIC3, 8) != 0) {
        seterr(err, errlen, WHO ": not an IOSTORE/3 record");
        return NULL;
    }
    uint64_t v[5];
    for (int j = 0; j < 5; ++j) v[j] = le64(t + 8 + 8 * j);
    const uint64_t size = v[0], csize = v[1], ns = v[2], where = v[3], zn = v[4];
    if (csize != content->size || ns > SEGS_MAX || where > record->size - TRAILER2 || zn != record->size - TRAILER2 - where || zn > (64u << 20)) {
        seterr(err, errlen, WHO ": the record's trailer does not fit its content");
        return NULL;
    }
    enc2 *e = calloc(1, sizeof *e);
    unsigned char *z = malloc(zn ? (size_t)zn : 1), *ix = NULL;
    if (e) {
        e->s = malloc((ns ? (size_t)ns : 1) * sizeof *e->s);
        e->cat = malloc(((size_t)ns + 1) * sizeof *e->cat);
        e->dat = malloc(((size_t)ns + 1) * sizeof *e->dat);
        e->rat = malloc(((size_t)ns + 1) * sizeof *e->rat);
    }
    const uLongf ixcap = (uLongf)(ns * 40 + 16);
    ix = malloc(ixcap);
    if (!e || !z || !ix || !e->s || !e->cat || !e->dat || !e->rat) { seterr(err, errlen, WHO ": out of memory"); goto fail; }
    e->content = content; e->record = record; e->n = (size_t)ns; e->size = size; e->cached = SIZE_MAX;
    uLongf ixn = ixcap;
    if (rd(record, where, z, (size_t)zn) != VG_OK || uncompress(ix, &ixn, z, (uLong)zn) != Z_OK) { seterr(err, errlen, WHO ": the record's index does not read"); goto fail; }
    const unsigned char *p = ix, *end = ix + ixn;
    uint64_t ca = 0, da = 0, ra = 0;
    for (size_t i = 0; i < e->n; ++i) {
        uint64_t k, cn, dn, rn;
        if (uvar(&p, end, &k) || uvar(&p, end, &cn) || uvar(&p, end, &dn) || uvar(&p, end, &rn)) goto bad;
        const int ok = (k == K3_LAYOUT && !dn && rn == cn) || (k == K3_ZERO && !dn && !rn)
                       || ((k == K3_STORED || k == K3_SHIPPED) && dn == cn && !rn && cn <= BLK_MAX)
                       || (k == K3_FORM && cn <= BLK_MAX && dn <= BLK_MAX && rn <= FORM_MAX);
        if (!ok || cn > size - ca || dn > csize - da || rn > where - ra) goto bad;
        e->s[i] = (seg2){ (uint32_t)k, cn, dn, rn };
        e->cat[i] = ca; e->dat[i] = da; e->rat[i] = ra;
        ca += cn; da += dn; ra += rn;
    }
    if (p != end || ca != size || da != csize || ra != where) goto bad;
    e->cat[e->n] = ca;
    /* every FORM record states its block's sizes */
    for (size_t i = 0; i < e->n; ++i) {
        if (e->s[i].kind != K3_FORM) continue;
        unsigned char fr[FORM_MAX];
        uint64_t on = 0, odn = 0;
        if (rd(record, e->rat[i], fr, (size_t)e->s[i].rn) != VG_OK || ood_form_sizes(fr, (size_t)e->s[i].rn, &on, &odn) != 0
            || on != e->s[i].cn || odn != e->s[i].dn) goto bad;
    }
    free(z); free(ix);
    return e;
bad:
    seterr(err, errlen, WHO ": the record's segments do not fit");
fail:
    free(z); free(ix);
    enc2_free(e);
    return NULL;
}

static uint64_t iostore3_encoded_size_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    enc2 *e = enc3_read(content, record, err, errlen);
    if (!e) return UINT64_MAX;
    const uint64_t n = e->size;
    enc2_free(e);
    return n;
}

static void *iostore3_encoder_open_sides(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen)
{
    (void)sides;
    return enc3_read(content, record, err, errlen);
}

static int iostore3_encode(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen)
{
    enc2 *e = encoder;
    unsigned char *b = buf;
    if (at > e->size || n > e->size - at) { seterr(err, errlen, WHO ": a read past the container's end"); return VG_ERR; }
    while (n) {
        size_t lo = 0, hi = e->n;
        while (hi - lo > 1) { const size_t mid = (lo + hi) / 2; if (e->cat[mid] <= at) lo = mid; else hi = mid; }
        const seg2 *s = &e->s[lo];
        const uint64_t o = at - e->cat[lo];
        const size_t k = (size_t)(s->cn - o) < n ? (size_t)(s->cn - o) : n;
        switch (s->kind) {
        case K3_ZERO: memset(b, 0, k); break;
        case K3_STORED: case K3_SHIPPED: if (rd(e->content, e->dat[lo] + o, b, k) != VG_OK) goto bad; break;
        case K3_FORM:
            if (e->cached != lo) {
                if (!e->blk) { e->blk = malloc(BLK_MAX); e->rec = malloc(FORM_MAX); e->dec = malloc(BLK_MAX); }
                if (!e->blk || !e->rec || !e->dec) { seterr(err, errlen, WHO ": out of memory"); return VG_ERR; }
                e->cached = SIZE_MAX;
                if (rd(e->record, e->rat[lo], e->rec, (size_t)s->rn) != VG_OK || rd(e->content, e->dat[lo], e->dec, (size_t)s->dn) != VG_OK) goto bad;
                if (ood_form_build(e->rec, (size_t)s->rn, e->dec, (size_t)s->dn, e->blk, BLK_MAX, err, errlen) != 0) {
                    if (err && !*err) seterr(err, errlen, WHO ": an Oodle block is not made again");
                    return VG_ERR;
                }
                e->cached = lo;
            }
            memcpy(b, e->blk + o, k);
            break;
        default: /* LAYOUT: the record's bytes */
            if (rd(e->record, e->rat[lo] + o, b, k) != VG_OK) goto bad;
        }
        b += k; at += k; n -= k;
    }
    return VG_OK;
bad:
    seterr(err, errlen, WHO ": the record or content does not read");
    return VG_ERR;
}

/* record_kept of IOSTORE/3 records: 0 (every segment is layout, content or an OOD/F record of parameters), or
 * UINT64_MAX when the record does not read as one */
static uint64_t iostore3_record_kept(const vg_reader *record)
{
    char err[160];
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK) return UINT64_MAX;
    vg_reader none = { NULL, le64(t + 16), NULL };   /* the content's size as the trailer states it: never read */
    enc2 *e = enc3_read(&none, record, err, sizeof err);
    if (!e) return UINT64_MAX;
    enc2_free(e);
    return 0;
}

/* (for tests and reports) an IOSTORE/3 record's segments: per kind (0-4) their count and their record bytes */
int vg_iostore3_record_stats(const vg_reader *record, uint64_t count[5], uint64_t bytes[5], char *err, size_t errlen)
{
    unsigned char t[TRAILER2];
    if (record->size < TRAILER2 || rd(record, record->size - TRAILER2, t, TRAILER2) != VG_OK || memcmp(t, MAGIC3, 8) != 0) { seterr(err, errlen, WHO ": not an IOSTORE/3 record"); return VG_ERR; }
    vg_reader fake = { NULL, le64(t + 16), NULL };
    enc2 *e = enc3_read(&fake, record, err, errlen);
    if (!e) return VG_ERR;
    for (int k = 0; k < 5; ++k) count[k] = bytes[k] = 0;
    for (size_t j = 0; j < e->n; ++j) { count[e->s[j].kind]++; bytes[e->s[j].kind] += e->s[j].rn; }
    enc2_free(e);
    return VG_OK;
}

const vg_plugin vg_plugin_iostore3 = {
    VG_PLUGIN_ABI, "IOSTORE", 3,
    "Unreal Engine I/O store container (.ucas; side input 1: its .utoc), exact or refused: every chunk whose blocks are stored or "
    "Oodle in a form their bytes make (else refused); a chunk damaged as shipped as <name>.oodle, its blocks as they are",
    iostore_recognise, NULL, NULL, NULL, NULL, iostore3_encode, iostore2_encoder_close,
    1, iostore3_list_sides, iostore3_decode_sides, iostore3_encoded_size_sides, iostore3_encoder_open_sides,
    .record_kept = iostore3_record_kept
};
