/* bfres.c - the BFRES and BNTX format plugins, version 1 (vgplugin.h): NintendoWare's Switch binary resources, a model
 * file (".bfres", in a Yaz0 ".sbfres": Mario Kart 8 Deluxe, Breath of the Wild) and the texture archive it embeds
 * (".bntx", also a file of its own). Over the shared engine (vgseg.h): every member is a stored range, the rest (the
 * structures, their pointers, the string pool, the relocation table, the padding) the record's gaps. They read no side
 * inputs.
 *
 * THE COMMON HEADER (32 bytes, little-endian, "NX" binary files): the 8-byte magic ("FRES    ", "BNTX\0\0\0\0"), the
 * version (4 bytes), the byte order mark (FF FE), the alignment's log2 and the target's address size (1 byte each), the
 * file name's offset (4), flags (2), the first block's offset (2), the relocation table's offset (4) and the file's size
 * (4). Every pointer in the file is a 64-bit offset from the file's start (the relocation table turns them into
 * addresses when the file is loaded).
 *
 * BFRES (versions 0.2 and 0.5 seen: the same layout up to what is read here). After the common header: the name, then
 * per resource kind (models, skeletal, material, bone visibility, shape and scene animations) the array's and the
 * dictionary's offsets (8 each, 0x28 to 0x87); the memory pool (0x88), the BUFFER INFO (0x90: 4 bytes, the buffer's size
 * (4), its offset (8): every model's vertex and index buffers, back to back), the EXTERNAL FILES' array (0x98: per file
 * its offset (8), size (4) and 4 bytes) and dictionary (0xA0); 8 bytes; the string pool's offset (0xB0) and size (4);
 * the counts (2 bytes each: models, the five animation kinds, external files at 0xC8).
 * A dictionary ("_DIC" or 0, then a count c (4), then c + 1 16-byte nodes: the first the root, each one's name's offset
 * at its byte 8) names its array's entries in order. A string is a 2-byte length then its bytes (and a NUL).
 *
 * BNTX. After the common header: "NX  ", the texture count (4), the textures' pointer array (8), the data block (8:
 * "BRTD", 4 bytes, its size (8), then the image data), the dictionary (8), the string dictionary's size (4). Each
 * texture's "BRTI" block: its mipmap count (2, at 0x16), the image's size (4, at 0x50, every mip level and array layer
 * together), its name (8, at 0x60) and its mipmap offsets' array (8, at 0x70): the image is [the first mip level's
 * offset, + the image's size).
 *
 * MEMBERS. A BFRES: each external file by its dictionary name (an embedded "textures.bntx", a shader archive, a
 * "TexInfo.txt"), and "buffers" (the vertex and index buffers) when it has them. A BNTX: each texture's image by its
 * name. Names are flat (VGARC_FLAT); duplicates get "~2", … Two members over the very same bytes are one piece; members
 * that overlap otherwise are refused (no file seen does).
 * Recognised: the magic, the byte order mark FF FE, a header and stated file size that fit the container.
 *
 * BFRES VERSION 2 (12-14) lists every RESOURCE too: each model, skeletal, material, bone visibility, shape and scene
 * animation as "<kind>/<name>" (Model/, SkeletalAnim/, MaterialAnim/, BoneVisibilityAnim/, ShapeAnim/, SceneAnim/),
 * so a file of animations only (Breath of the Wild's *_Animation.sbfres, its events' cutscenes, its cameras' .bcamanim)
 * is no longer one whole record. Each kind's headers are an array of fixed-size blocks ("FMDL" 120 bytes, "FSKA" 96,
 * "FMAA" 120, "FBVS" 104, "FSHA" 96, "FSCN" 104 in file versions 0.2 to 0.8, the ones with a 16-byte block header:
 * magic, next, size, 4 bytes), the resource's name at +0x10. NintendoWare's converter writes every resource's own
 * structures (its arrays, curves, keys, user data) back to back after all the headers, in resource order, so a
 * resource's member is ONE RANGE: from the lowest place its header points to (a pointer the RELOCATION TABLE names, at
 * +0x20 on (a model, a scene animation) or +0x28 on (the other animations: +0x20 is the model or skeleton they bind
 * to, another resource's), never into the string pool) up to the next place anything begins (another resource's range,
 * a header array, a dictionary, the memory pool, the buffers, an external file, the string pool, the relocation table,
 * the file's end). The relocation table ("_RLT" at the header's 0x18: its sections (24 bytes each: a pointer, a place,
 * a size, the first entry's index and the number of entries) then entries (8 bytes: a place, a number of structures,
 * pointers each, 8-byte words skipped after them)) is what says which words are pointers. Headers, dictionaries,
 * names and the table stay the record's gaps, as the external files' and buffers' do. Version 1's members (external
 * files flat, "buffers") are listed as they were. A file whose resource layout is not this one (a later version, a
 * header without its magic, a range over an external file or the buffers, a table that does not read) is listed as
 * version 1 lists it.
 */
#include "vgsegplug.h"

static const char MAGIC_BFRES[8] = { 'V', 'G', 'B', 'F', 'R', 'S', '1', 0 };
static const char MAGIC_BNTX[8] = { 'V', 'G', 'B', 'N', 'T', 'X', '1', 0 };
static const char MAGIC_BFRES2[8] = { 'V', 'G', 'B', 'F', 'R', 'S', '2', 0 };

#define NX_MAX_ENTRIES 65536u          /* textures or external files, at most */

typedef struct nxfile {
    const vg_reader *c;
    uint64_t size;                     /* the file's own size (its header's; at most the container's) */
} nxfile;

static int nx_u64(const nxfile *f, uint64_t at, uint64_t *v)
{
    unsigned char b[8];
    if (at > f->size || 8 > f->size - at || rd(f->c, at, b, 8) != VG_OK) return VG_ERR;
    *v = le64(b);
    return VG_OK;
}

static int nx_u32(const nxfile *f, uint64_t at, uint32_t *v)
{
    unsigned char b[4];
    if (at > f->size || 4 > f->size - at || rd(f->c, at, b, 4) != VG_OK) return VG_ERR;
    *v = le32(b);
    return VG_OK;
}

static int nx_u16(const nxfile *f, uint64_t at, uint32_t *v)
{
    unsigned char b[2];
    if (at > f->size || 2 > f->size - at || rd(f->c, at, b, 2) != VG_OK) return VG_ERR;
    *v = (uint32_t)b[0] | (uint32_t)b[1] << 8;
    return VG_OK;
}

/* the string at `at` (a 2-byte length, then its bytes) into buf (room VG_MAX_PATH): its length, or -1 */
static long nx_string(const nxfile *f, uint64_t at, char *buf)
{
    uint32_t n;
    if (nx_u16(f, at, &n) != VG_OK || n == 0 || n >= VG_MAX_PATH || at + 2 > f->size || n > f->size - at - 2) return -1;
    if (rd(f->c, at + 2, buf, n) != VG_OK) return -1;
    if (memchr(buf, 0, n)) return -1;
    buf[n] = 0;
    return (long)n;
}

/* the common header: its magic, the byte order mark, the stated size (at most the container's) */
static int nx_head(const vg_reader *c, const char *magic, nxfile *f)
{
    unsigned char h[32];
    if (c->size < 32 || rd(c, 0, h, 32) != VG_OK || memcmp(h, magic, 8) != 0) return 0;
    if (h[12] != 0xFF || h[13] != 0xFE) return 0;
    uint64_t sz = le32(h + 28);
    if (sz < 32 || sz > c->size) return 0;
    f->c = c;
    f->size = sz;
    return 1;
}

/* the i-th name of a dictionary at `dic` (count entries at least) */
static long nx_dict_name(const nxfile *f, uint64_t dic, uint32_t i, char *buf)
{
    uint64_t at;
    if (nx_u64(f, dic + 8 + 16 * (uint64_t)(i + 1) + 8, &at) != VG_OK) return -1;
    return nx_string(f, at, buf);
}

/* ---- BFRES ---------------------------------------------------------------------------------------------------- */

/* a member of version 2 (whose paths have folders: '/'): prefix + the name, its '/' and '\\' made %2F and %5C as version
 * 1's flat names make them (an external file is named as it was). tmp: room for 3 * VG_MAX_PATH + 64 bytes */
static void nx_add_escaped(vgs_parse *P, const char *prefix, const char *name, size_t n, char *tmp)
{
    size_t k = strlen(prefix);
    memcpy(tmp, prefix, k);
    for (size_t i = 0; i < n && k + 3 < 3 * VG_MAX_PATH; ++i) {
        if (name[i] == '/') { memcpy(tmp + k, "%2F", 3); k += 3; }
        else if (name[i] == '\\') { memcpy(tmp + k, "%5C", 3); k += 3; }
        else tmp[k++] = name[i];
    }
    vgs_add_file(P, tmp, k);
}

static int bfres_resources(const nxfile *f, vgs_parse *P, const uint64_t (*taken)[2], size_t ntaken);

static int bfres_parse_v(const vg_reader *c, vgs_parse *P, int version, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    nxfile f;
    if (!nx_head(c, "FRES    ", &f) || f.size < 0xD0) { seterr(err, errlen, "bfres: not a BFRES this plugin reads"); return VG_ERR; }
    uint64_t binfo, ext, extdic;
    uint32_t next;
    if (nx_u64(&f, 0x90, &binfo) != VG_OK || nx_u64(&f, 0x98, &ext) != VG_OK || nx_u64(&f, 0xA0, &extdic) != VG_OK ||
        nx_u16(&f, 0xC8, &next) != VG_OK) {
        seterr(err, errlen, "bfres: the header does not read"); return VG_ERR;
    }
    char *name = malloc(VG_MAX_PATH), *tmp = version > 1 ? malloc(3 * VG_MAX_PATH + 64) : NULL;
    uint64_t (*taken)[2] = version > 1 ? malloc(((size_t)(next <= NX_MAX_ENTRIES ? next : 0) + 1) * sizeof *taken) : NULL;
    size_t ntaken = 0;
    if (!name || (version > 1 && (!tmp || !taken))) {
        free(name); free(tmp); free(taken);
        seterr(err, errlen, "bfres: out of memory"); return VG_ERR;
    }
    int rc = VG_ERR;
    if (next) {
        uint32_t dn;
        if (!ext || !extdic || nx_u32(&f, extdic + 4, &dn) != VG_OK || dn < next || next > NX_MAX_ENTRIES) {
            seterr(err, errlen, "bfres: the external files' table does not read"); goto done;
        }
        for (uint32_t i = 0; i < next; ++i) {
            uint64_t at;
            uint32_t n;
            if (nx_u64(&f, ext + 16 * (uint64_t)i, &at) != VG_OK || nx_u32(&f, ext + 16 * (uint64_t)i + 8, &n) != VG_OK) {
                seterr(err, errlen, "bfres: external file %u does not read", i); goto done;
            }
            if (at > f.size || n > f.size - at) { seterr(err, errlen, "bfres: external file %u runs past the end", i); goto done; }
            long nl = nx_dict_name(&f, extdic, i, name);
            if (nl < 0) { seterr(err, errlen, "bfres: external file %u's name does not read", i); goto done; }
            if (version > 1) nx_add_escaped(P, "", name, (size_t)nl, tmp);
            else vgs_add_file(P, name, (size_t)nl);
            if (n) vgs_add_piece(P, at, n, n, VGS_STORED);
            if (taken && n) { taken[ntaken][0] = at; taken[ntaken][1] = n; ++ntaken; }
        }
    }
    if (binfo) {
        uint32_t bn;
        uint64_t bat;
        if (nx_u32(&f, binfo + 4, &bn) != VG_OK || nx_u64(&f, binfo + 8, &bat) != VG_OK || bat > f.size || bn > f.size - bat) {
            seterr(err, errlen, "bfres: the buffer info does not read"); goto done;
        }
        vgs_add_file(P, "buffers", 7);
        if (bn) vgs_add_piece(P, bat, bn, bn, VGS_STORED);
        if (taken && bn) { taken[ntaken][0] = bat; taken[ntaken][1] = bn; ++ntaken; }
    }
    if (version > 1 && !P->oom) bfres_resources(&f, P, (const uint64_t (*)[2])taken, ntaken);
    if (P->oom) { seterr(err, errlen, "bfres: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(name); free(tmp); free(taken);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int bfres_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    return bfres_parse_v(c, P, 1, err, errlen);
}

static int bfres2_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    return bfres_parse_v(c, P, 2, err, errlen);
}

/* ---- BFRES 2: the resources ------------------------------------------------------------------------------------ */

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* every place the relocation table names a pointer at, sorted, no two the same (*n of them, malloc'd); NULL when the
 * table does not read (or names a place past the file) */
static uint64_t *nx_pointers(const nxfile *f, size_t *n)
{
    uint32_t rl, ns;
    unsigned char m[4];
    *n = 0;
    if (nx_u32(f, 0x18, &rl) != VG_OK || rl < 0x20 || (uint64_t)rl + 16 > f->size || rd(f->c, rl, m, 4) != VG_OK ||
        memcmp(m, "_RLT", 4) != 0 || nx_u32(f, (uint64_t)rl + 8, &ns) != VG_OK || ns == 0 || ns > 64)
        return NULL;
    uint64_t tot = 0, eb = (uint64_t)rl + 16 + 24 * (uint64_t)ns;
    for (uint32_t i = 0; i < ns; ++i) {
        uint32_t ei, ec;
        if (nx_u32(f, (uint64_t)rl + 16 + 24 * (uint64_t)i + 16, &ei) != VG_OK ||
            nx_u32(f, (uint64_t)rl + 16 + 24 * (uint64_t)i + 20, &ec) != VG_OK)
            return NULL;
        if ((uint64_t)ei + ec > tot) tot = (uint64_t)ei + ec;
    }
    if (tot == 0 || eb > f->size || tot > (f->size - eb) / 8) return NULL;
    unsigned char *e = malloc((size_t)tot * 8);
    const uint64_t cap = f->size / 8;
    size_t k = 0, room = 1024;
    uint64_t *out = malloc(room * sizeof *out);
    if (!e || !out || rd(f->c, eb, e, (size_t)tot * 8) != VG_OK) goto fail;
    for (uint64_t i = 0; i < tot; ++i) {
        const unsigned char *q = e + 8 * i;
        uint64_t at = le32(q);
        const uint32_t sc = (uint32_t)q[4] | (uint32_t)q[5] << 8, oc = q[6], pc = q[7];
        if (oc == 0) continue;
        for (uint32_t s = 0; s < sc; ++s) {
            for (uint32_t o = 0; o < oc; ++o, at += 8) {
                if (at > f->size || 8 > f->size - at || k >= cap) goto fail;
                if (k == room) {
                    uint64_t *g = realloc(out, 2 * room * sizeof *out);
                    if (!g) goto fail;
                    out = g; room *= 2;
                }
                out[k++] = at;
            }
            at += 8 * (uint64_t)pc;
        }
    }
    free(e);
    qsort(out, k, sizeof *out, cmp_u64);
    size_t u = 0;
    for (size_t i = 0; i < k; ++i)
        if (!u || out[u - 1] != out[i]) out[u++] = out[i];
    *n = u;
    return out;
fail:
    free(e); free(out);
    return NULL;
}

typedef struct nxkind { const char *folder; uint32_t array_at, count_at; char magic[4]; uint32_t size, own; } nxkind;
static const nxkind NX_KINDS[] = {
    { "Model/", 0x28, 0xBC, { 'F', 'M', 'D', 'L' }, 120, 0x20 },
    { "SkeletalAnim/", 0x38, 0xBE, { 'F', 'S', 'K', 'A' }, 96, 0x28 },
    { "MaterialAnim/", 0x48, 0xC0, { 'F', 'M', 'A', 'A' }, 120, 0x28 },
    { "BoneVisibilityAnim/", 0x58, 0xC2, { 'F', 'B', 'V', 'S' }, 104, 0x28 },
    { "ShapeAnim/", 0x68, 0xC4, { 'F', 'S', 'H', 'A' }, 96, 0x28 },
    { "SceneAnim/", 0x78, 0xC6, { 'F', 'S', 'C', 'N' }, 104, 0x20 },
};
#define NX_NKINDS (sizeof NX_KINDS / sizeof NX_KINDS[0])

typedef struct nxres { uint32_t kind; uint64_t hdr, start; } nxres;

/* the resources as members (BFRES 2); taken: the external files' and the buffers' ranges. Adds nothing when the
 * layout is not the one this reads (version 1's listing stands); VG_OK, or VG_ERR when out of memory (P->oom) */
static int bfres_resources(const nxfile *f, vgs_parse *P, const uint64_t (*taken)[2], size_t ntaken)
{
    unsigned char h[16];
    if (rd(f->c, 0, h, 16) != VG_OK || h[11] != 0 || h[10] >= 9) return VG_OK;   /* 0.9 on: other header sizes */
    uint32_t cnt[NX_NKINDS];
    size_t total = 0;
    for (size_t k = 0; k < NX_NKINDS; ++k) {
        if (nx_u16(f, NX_KINDS[k].count_at, &cnt[k]) != VG_OK) return VG_OK;
        total += cnt[k];
    }
    if (!total) return VG_OK;
    uint64_t sp;
    uint32_t sn;
    if (nx_u64(f, 0xB0, &sp) != VG_OK || nx_u32(f, 0xB8, &sn) != VG_OK || sp > f->size || sn > f->size - sp) return VG_OK;
    size_t np = 0;
    uint64_t *ptr = nx_pointers(f, &np);
    nxres *res = malloc(total * sizeof *res);
    uint64_t *bounds = malloc((total + ntaken + 32) * sizeof *bounds);
    char *name = malloc(VG_MAX_PATH), *tmp = malloc(3 * VG_MAX_PATH + 64);
    int rc = VG_OK;
    if (!res || !bounds || !name || !tmp) { P->oom = 1; rc = VG_ERR; goto done; }
    if (!ptr) goto done;
    size_t nr = 0;
    for (size_t k = 0; k < NX_NKINDS; ++k) {
        if (!cnt[k]) continue;
        uint64_t arr;
        if (nx_u64(f, NX_KINDS[k].array_at, &arr) != VG_OK || arr < 0xD0 || arr > f->size ||
            (uint64_t)cnt[k] * NX_KINDS[k].size > f->size - arr)
            goto done;
        for (uint32_t i = 0; i < cnt[k]; ++i) {
            const uint64_t hd = arr + (uint64_t)NX_KINDS[k].size * i;
            unsigned char mg[4];
            if (rd(f->c, hd, mg, 4) != VG_OK || memcmp(mg, NX_KINDS[k].magic, 4) != 0) goto done;
            /* the lowest place its own pointers name (lower bound of hd + own among the table's places) */
            size_t lo = 0, hi = np;
            while (lo < hi) { size_t mid = lo + (hi - lo) / 2; if (ptr[mid] < hd + NX_KINDS[k].own) lo = mid + 1; else hi = mid; }
            uint64_t st = UINT64_MAX;
            for (size_t j = lo; j < np && ptr[j] < hd + NX_KINDS[k].size; ++j) {
                uint64_t t;
                if (nx_u64(f, ptr[j], &t) != VG_OK) goto done;
                if (t == 0 || (t >= sp && t < sp + sn) || t < 0xD0 || t >= f->size) continue;
                if (t < st) st = t;
            }
            res[nr].kind = (uint32_t)k; res[nr].hdr = hd; res[nr].start = st;
            ++nr;
        }
    }
    /* where anything begins */
    size_t nbd = 0;
    bounds[nbd++] = f->size;
    bounds[nbd++] = sp;
    {
        uint32_t rl;
        if (nx_u32(f, 0x18, &rl) == VG_OK) bounds[nbd++] = rl;
    }
    for (uint32_t o = 0x28; o < 0xA8; o += 8) {
        uint64_t v;
        if (nx_u64(f, o, &v) == VG_OK && v) bounds[nbd++] = v;
    }
    for (size_t i = 0; i < ntaken; ++i) bounds[nbd++] = taken[i][0];
    for (size_t i = 0; i < nr; ++i)
        if (res[i].start != UINT64_MAX) bounds[nbd++] = res[i].start;
    qsort(bounds, nbd, sizeof *bounds, cmp_u64);
    /* each range: up to the next place (an external file's, the buffers' included: never over one, unless the very
     * same range); every name read. Then the members */
    for (int pass = 0; pass < 2; ++pass)
        for (size_t i = 0; i < nr; ++i) {
            uint64_t na, st = res[i].start, en = 0;
            long nl;
            if (nx_u64(f, res[i].hdr + 0x10, &na) != VG_OK || (nl = nx_string(f, na, name)) < 0) goto done;
            if (st != UINT64_MAX) {
                size_t lo = 0, hi = nbd;
                while (lo < hi) { size_t mid = lo + (hi - lo) / 2; if (bounds[mid] <= st) lo = mid + 1; else hi = mid; }
                if (lo == nbd) goto done;
                en = bounds[lo];
                for (size_t t = 0; t < ntaken; ++t) {
                    const uint64_t a = taken[t][0], e = a + taken[t][1];
                    if (st < e && a < en && !(a == st && e == en)) goto done;
                }
            }
            if (!pass) continue;
            nx_add_escaped(P, NX_KINDS[res[i].kind].folder, name, (size_t)nl, tmp);
            if (st != UINT64_MAX) vgs_add_piece(P, st, en - st, en - st, VGS_STORED);
        }
    if (P->oom) rc = VG_ERR;
done:
    free(ptr); free(res); free(bounds); free(name); free(tmp);
    return rc;
}

static int bfres_recognise(const vg_reader *c)
{
    nxfile f;
    return nx_head(c, "FRES    ", &f) && f.size >= 0xD0;
}

VGS_PLUGIN_CALLS(bfres, bfres_parse, MAGIC_BFRES, "bfres", VGARC_FLAT)

const vg_plugin vg_plugin_bfres = {
    VG_PLUGIN_ABI, "BFRES", 1,
    "NintendoWare Switch model resource (.bfres; Mario Kart 8 Deluxe, Breath of the Wild): its external files (the "
    "embedded BNTX, shader archive) and its vertex and index buffers stored",
    bfres_recognise, bfres_list, bfres_decode, bfres_encoded_size, bfres_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bfres_record_kept
};

VGS_PLUGIN_CALLS(bfres2, bfres2_parse, MAGIC_BFRES2, "bfres", 0)

const vg_plugin vg_plugin_bfres2 = {
    VG_PLUGIN_ABI, "BFRES", 2,
    "NintendoWare Switch model resource (.bfres; Mario Kart 8 Deluxe, Breath of the Wild): every model and animation "
    "(skeletal, material, bone visibility, shape, scene: the cameras' .bcamanim) a member, its own structures one range; "
    "its external files (the embedded BNTX, shader archive) and its vertex and index buffers stored",
    bfres_recognise, bfres2_list, bfres2_decode, bfres2_encoded_size, bfres2_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bfres2_record_kept
};

/* ---- BNTX ----------------------------------------------------------------------------------------------------- */

static int bntx_parse(const vg_reader *c, vgs_parse *P, char *err, size_t errlen)
{
    memset(P, 0, sizeof *P);
    static const char mag[8] = { 'B', 'N', 'T', 'X', 0, 0, 0, 0 };
    nxfile f;
    unsigned char nx[4];
    if (!nx_head(c, mag, &f) || f.size < 0x40 || rd(c, 0x20, nx, 4) != VG_OK || memcmp(nx, "NX  ", 4) != 0) {
        seterr(err, errlen, "bntx: not a BNTX this plugin reads"); return VG_ERR;
    }
    uint32_t count;
    uint64_t arr;
    if (nx_u32(&f, 0x24, &count) != VG_OK || nx_u64(&f, 0x28, &arr) != VG_OK || count > NX_MAX_ENTRIES) {
        seterr(err, errlen, "bntx: the texture table does not read"); return VG_ERR;
    }
    char *name = malloc(VG_MAX_PATH);
    if (!name) { seterr(err, errlen, "bntx: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    for (uint32_t i = 0; i < count; ++i) {
        uint64_t ti, nat, ptrs, mip0;
        uint32_t mips, isz;
        unsigned char m[4];
        if (nx_u64(&f, arr + 8 * (uint64_t)i, &ti) != VG_OK || ti > f.size || 0xA0 > f.size - ti || rd(c, ti, m, 4) != VG_OK ||
            memcmp(m, "BRTI", 4) != 0) {
            seterr(err, errlen, "bntx: texture %u's BRTI does not read", i); goto done;
        }
        if (nx_u16(&f, ti + 0x16, &mips) != VG_OK || nx_u32(&f, ti + 0x50, &isz) != VG_OK || nx_u64(&f, ti + 0x60, &nat) != VG_OK ||
            nx_u64(&f, ti + 0x70, &ptrs) != VG_OK) {
            seterr(err, errlen, "bntx: texture %u's BRTI does not read", i); goto done;
        }
        long nl = nx_string(&f, nat, name);
        if (nl < 0) { seterr(err, errlen, "bntx: texture %u's name does not read", i); goto done; }
        vgs_add_file(P, name, (size_t)nl);
        if (!isz) continue;
        if (!mips || nx_u64(&f, ptrs, &mip0) != VG_OK || mip0 > f.size || isz > f.size - mip0) {
            seterr(err, errlen, "bntx: texture %u's image runs past the end", i); goto done;
        }
        vgs_add_piece(P, mip0, isz, isz, VGS_STORED);
    }
    if (P->oom) { seterr(err, errlen, "bntx: out of memory"); goto done; }
    rc = VG_OK;
done:
    free(name);
    if (rc != VG_OK) vgs_parse_free(P);
    return rc;
}

static int bntx_recognise(const vg_reader *c)
{
    static const char mag[8] = { 'B', 'N', 'T', 'X', 0, 0, 0, 0 };
    nxfile f;
    unsigned char nx[4];
    return nx_head(c, mag, &f) && f.size >= 0x40 && rd(c, 0x20, nx, 4) == VG_OK && memcmp(nx, "NX  ", 4) == 0;
}

VGS_PLUGIN_CALLS(bntx, bntx_parse, MAGIC_BNTX, "bntx", VGARC_FLAT)

const vg_plugin vg_plugin_bntx = {
    VG_PLUGIN_ABI, "BNTX", 1,
    "NintendoWare Switch texture archive (.bntx, and a BFRES's textures.bntx): each texture's image (every mip level) "
    "stored",
    bntx_recognise, bntx_list, bntx_decode, bntx_encoded_size, bntx_encoder_open, vgs_encode, vgs_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = bntx_record_kept
};
