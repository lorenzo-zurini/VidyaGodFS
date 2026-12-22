/* iostore.c - the IOSTORE format plugin, version 1 (vgplugin.h): Unreal Engine 4.26+ / 5 I/O store containers, the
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
 * Refused: an encrypted container, more than one partition, a .utoc whose tables run past it, a block outside the .ucas,
 * a chunk whose offset is not on a block or whose blocks' decoded sizes do not add up to its length. Recognise: never
 * (the .ucas has no magic: the converter pairs it with its .utoc, see the report).
 */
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

const vg_plugin vg_plugin_iostore = {
    VG_PLUGIN_ABI, "IOSTORE", 1,
    "Unreal Engine I/O store container (.ucas; side input 1: its .utoc): every chunk whose blocks are stored, as its "
    "file in the directory index (else _chunks/<type>/<id>); compressed (Oodle) blocks kept as they are, unlisted",
    iostore_recognise, NULL, NULL, NULL, NULL, vgs_encode, vgs_encoder_close,
    1, iostore_list_sides, iostore_decode_sides, iostore_encoded_size_sides, iostore_encoder_open_sides
};
