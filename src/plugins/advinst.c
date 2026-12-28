/* advinst.c - the ADVINST format plugin, version 1 (vgplugin.h): Caphyon Advanced Installer's EXE packages (its
 * self-extracting bootstrapper, "ADVINSTSFX": Rovio's Angry Birds, Angry Birds Seasons, Rio, Space, Star Wars I and II
 * and Bad Piggies installers). A coded format over segrec.h; it reads no side inputs.
 *
 * THE FORMAT (read from the files: no Advanced Installer code or documentation was used). The bootstrapper program (a
 * PE) is followed by its FILES, back to back, then a FILE TABLE, then a 64-byte FOOTER that ends with "ADVINSTSFX"; an
 * Authenticode signature may follow (the PE's security directory, 8-byte aligned: up to 8 zero bytes after the footer).
 *   FOOTER (little-endian u32s): 0; the footer's own offset; the number of files; 100; the footer's offset again; the
 *   table's offset; the first file's offset; then 32 ASCII hexadecimal digits (the package's GUID); a u32 (0x71A or
 *   0x21A, 0x221A: the bootstrapper's options); "ADVINSTSFX".
 *   TABLE: per file, six u32s: its kind (5 a language DLL, 2 the decoder DLL, 8 the payload archive, 3 the MSI, 0 the
 *   INI), a second number, its STORAGE (0 as it is; 2 its first 512 bytes, or all of it when shorter, XORed with 0xFF),
 *   its size, its offset, its name's length in UTF-16 units; then the name (UTF-16LE, '\' separating folders). The files
 *   lie back to back from the first file's offset, in table order, and the table follows the last one.
 * The payload ("<guid>\FILES.7z") and the MSI ("<guid>\<product>.msi", itself a 7z archive holding the MSI) are 7z
 * archives under the XOR: SEVENZIP reads them as members.
 *
 * MEMBERS: "stub.exe" (the bootstrapper: the bytes before the first file) and every file by its name ('\' made '/'),
 * each a range of the CONTENT: the stub and the files with their XOR undone, back to back in file order.
 * RECORD LAYOUT ADVINST/1 (segrec.h, trailer magic "VGADVI01", no head): SR_STORED (the stub); per file SR_STORED (stored
 * as it is) or K_XOR (SR_CODED: its first min(size, 512) bytes; content the bytes un-XORed, no record bytes, arg 0)
 * followed by SR_STORED (the rest, when there is a rest); SR_RAW (the table, the footer, padding and signature).
 *
 * Refused: a footer that does not read as above, files that are not back to back or do not end at the table, a table
 * that does not end at the footer or names more or fewer files than the footer, a storage other than 0 and 2, an empty
 * name. Bounds: at most 65536 files, names of at most 1024 units, a table of at most 16 MiB.
 */
#include "segrec.h"
#include "vgplugin.h"

#include <stdlib.h>
#include <string.h>

#define WHO "advinst"
#define K_XOR SR_CODED
#define XOR_N 512u
#define MAX_FILES 65536u
#define MAX_NAME 1024u
#define MAX_TABLE (16u << 20)

static uint32_t le16(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const unsigned char *p) { return le16(p) | le16(p + 2) << 16; }

typedef struct afile { uint64_t at, size; uint32_t store; unsigned char *name; size_t nn; } afile;
typedef struct adv { uint64_t first, table, tail; afile *f; uint32_t n; } adv;

static void adv_free(adv *a)
{
    for (uint32_t i = 0; a->f && i < a->n; ++i) free(a->f[i].name);
    free(a->f);
    memset(a, 0, sizeof *a);
}

/* where the package ends: the PE's security directory when it ends the file, else the file's end */
static uint64_t pkg_end(const vg_reader *c)
{
    unsigned char h[64], ph[24], dd[8];
    if (sr_rd(c, 0, h, 64) || h[0] != 'M' || h[1] != 'Z') return c->size;
    uint64_t pe = le32(h + 60);
    if (pe < 64 || pe > c->size - 26 || sr_rd(c, pe, ph, 24) || memcmp(ph, "PE\0\0", 4) != 0) return c->size;
    unsigned char om[2];
    if (sr_rd(c, pe + 24, om, 2)) return c->size;
    const uint32_t magic = le16(om), opt = le16(ph + 20);
    const uint64_t dir = pe + 24 + (magic == 0x20b ? 112 : 96) + 4 * 8;   /* data directory 4: the certificate table */
    if ((magic != 0x10b && magic != 0x20b) || dir + 8 > pe + 24 + opt || sr_rd(c, dir, dd, 8)) return c->size;
    const uint64_t at = le32(dd), n = le32(dd + 4);
    return at && n && at <= c->size && n == c->size - at ? at : c->size;
}

/* UTF-16LE (n units) to UTF-8 into o (room 3n + 1): its length */
static size_t utf8_of(const unsigned char *u, size_t n, unsigned char *o)
{
    size_t k = 0;
    for (size_t i = 0; i < n; ++i) {
        uint32_t c = le16(u + 2 * i);
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n) {
            const uint32_t d = le16(u + 2 * i + 2);
            if (d >= 0xDC00 && d < 0xE000) {
                c = 0x10000 + ((c - 0xD800) << 10) + (d - 0xDC00); ++i;
                o[k++] = (unsigned char)(0xF0 | c >> 18); o[k++] = (unsigned char)(0x80 | (c >> 12 & 63));
                o[k++] = (unsigned char)(0x80 | (c >> 6 & 63)); o[k++] = (unsigned char)(0x80 | (c & 63));
                continue;
            }
        }
        if (c >= 0xD800 && c < 0xE000) c = 0xFFFD;
        if (c < 0x80) o[k++] = (unsigned char)c;
        else if (c < 0x800) { o[k++] = (unsigned char)(0xC0 | c >> 6); o[k++] = (unsigned char)(0x80 | (c & 63)); }
        else { o[k++] = (unsigned char)(0xE0 | c >> 12); o[k++] = (unsigned char)(0x80 | (c >> 6 & 63)); o[k++] = (unsigned char)(0x80 | (c & 63)); }
    }
    return k;
}

static int parse(const vg_reader *c, adv *a)
{
    memset(a, 0, sizeof *a);
    const uint64_t end = pkg_end(c);
    unsigned char t[80];
    uint64_t sig = 0;
    int found = 0;
    /* "ADVINSTSFX", then up to 8 zero bytes (the signature's alignment) to the end */
    for (uint64_t pad = 0; pad <= 8 && !found; ++pad) {
        if (end < 74 + pad) break;
        const uint64_t s = end - pad - 10;
        unsigned char z[18];
        if (sr_rd(c, s, z, 10 + (size_t)pad) || memcmp(z, "ADVINSTSFX", 10) != 0) continue;
        int zero = 1;
        for (uint64_t k = 0; k < pad; ++k) if (z[10 + k]) zero = 0;
        if (zero) { sig = s; found = 1; }
    }
    if (!found) return VG_ERR;
    const uint64_t fo = sig - 64;
    if (sr_rd(c, fo, t, 74)) return VG_ERR;
    const uint32_t n = le32(t + 8);
    a->table = le32(t + 20); a->first = le32(t + 24); a->tail = a->table;
    if (le32(t) != 0 || le32(t + 4) != fo || le32(t + 16) != fo || n == 0 || n > MAX_FILES || a->table > fo || fo - a->table > MAX_TABLE ||
        a->first > a->table || a->first < 64)
        return VG_ERR;
    for (int k = 28; k < 60; ++k) { const unsigned char x = t[k]; if (!((x >= '0' && x <= '9') || (x >= 'A' && x <= 'F') || (x >= 'a' && x <= 'f'))) return VG_ERR; }
    const size_t tn = (size_t)(fo - a->table);
    unsigned char *tb = malloc(tn ? tn : 1);
    a->f = calloc(n, sizeof *a->f);
    if (!tb || !a->f || sr_rd(c, a->table, tb, tn)) { free(tb); adv_free(a); return VG_ERR; }
    size_t q = 0;
    uint64_t at = a->first;
    for (uint32_t i = 0; i < n; ++i) {
        if (tn - q < 24) goto bad;
        afile *F = &a->f[i];
        F->store = le32(tb + q + 8); F->size = le32(tb + q + 12); F->at = le32(tb + q + 16);
        const uint32_t nl = le32(tb + q + 20);
        q += 24;
        if ((F->store != 0 && F->store != 2) || F->at != at || F->size > a->table - at || nl == 0 || nl > MAX_NAME || (size_t)nl * 2 > tn - q) goto bad;
        if (!(F->name = malloc(3u * nl + 1))) goto bad;
        F->nn = utf8_of(tb + q, nl, F->name);
        q += 2u * nl;
        at += F->size;
        a->n = i + 1;
    }
    if (q != tn || at != a->table) goto bad;
    free(tb);
    a->n = n;
    return VG_OK;
bad:
    free(tb);
    adv_free(a);
    return VG_ERR;
}

static int gen(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
               unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i; (void)rec; (void)err; (void)errlen;
    for (uint64_t k = 0; k < s->n; ++k) out[k] = (unsigned char)(content[k] ^ 0xFF);
    return VG_OK;
}

static int check_seg(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind != K_XOR || s->arg != 0 || s->r_n != 0 || s->c_n != s->n || s->n == 0 || s->n > XOR_N) {
        sr_seterr(err, errlen, WHO ": a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return VG_OK;
}

static const sr_plugin SP = { WHO, { 'V', 'G', 'A', 'D', 'V', 'I', '0', '1' }, 1, gen, NULL, NULL, check_seg };

static int adv_recognise(const vg_reader *c)
{
    adv a;
    if (parse(c, &a) != VG_OK) return 0;
    adv_free(&a);
    return 1;
}

static int adv_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    adv a;
    if (parse(c, &a) != VG_OK) { sr_seterr(err, errlen, WHO ": not an Advanced Installer package (no ADVINSTSFX footer and file table that read)"); return VG_ERR; }
    sr_list *l = sr_list_new();
    int rc = VG_ERR;
    if (!l) { sr_seterr(err, errlen, WHO ": out of memory"); goto done; }
    if (sr_list_add(l, (const unsigned char *)"stub.exe", 8, 0, a.first, err, errlen) != VG_OK) goto done;
    for (uint32_t i = 0; i < a.n; ++i)
        if (sr_list_add(l, a.f[i].name, a.f[i].nn, a.f[i].at, a.f[i].size, err, errlen) != VG_OK) goto done;
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    adv_free(&a);
    return rc;
}

static int adv_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    adv a;
    if (parse(c, &a) != VG_OK) { sr_seterr(err, errlen, WHO ": not an Advanced Installer package (no ADVINSTSFX footer and file table that read)"); return VG_ERR; }
    int rc = VG_ERR;
    sr_build *b = sr_build_new(&SP, content, record, NULL, 0, err, errlen);
    if (!b || sr_stored(b, c, 0, a.first, err, errlen) != VG_OK) goto done;
    for (uint32_t i = 0; i < a.n; ++i) {
        const afile *F = &a.f[i];
        uint64_t x = 0;
        if (F->store == 2 && F->size) {
            unsigned char o[XOR_N], d[XOR_N];
            x = F->size < XOR_N ? F->size : XOR_N;
            if (sr_rd(c, F->at, o, (size_t)x)) { sr_seterr(err, errlen, WHO ": a file does not read"); goto done; }
            for (uint64_t k = 0; k < x; ++k) d[k] = (unsigned char)(o[k] ^ 0xFF);
            const int r = sr_check(b, sr_build_count(b), K_XOR, 0, o, x, d, x, NULL, 0, err, errlen);
            if (r < 0) goto done;
            if (!r) { sr_seterr(err, errlen, WHO ": a file's XOR does not make it again"); goto done; }
            if (sr_put(b, K_XOR, 0, x, d, x, NULL, 0, err, errlen) != VG_OK) goto done;
        }
        if (F->size > x && sr_stored(b, c, F->at + x, F->size - x, err, errlen) != VG_OK) goto done;
    }
    if (sr_raw(b, c, a.table, c->size - a.table, err, errlen) != VG_OK) goto done;
    rc = sr_finish(b, c->size, err, errlen);
done:
    sr_build_free(b);
    adv_free(&a);
    return rc;
}

static uint64_t adv_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP, ct, r, e, el); }
static void *adv_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP, ct, r, e, el); }
static int adv_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void adv_encoder_close(void *enc) { sr_enc_close(enc); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t advinst_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_advinst = {
    VG_PLUGIN_ABI,
    "ADVINST",
    1,
    "Advanced Installer EXE package (ADVINSTSFX): the bootstrapper and its files (language DLLs, the payload and MSI 7z "
    "archives, the INI), their 512-byte XOR undone",
    adv_recognise,
    adv_list,
    adv_decode,
    adv_encoded_size,
    adv_encoder_open,
    adv_encode,
    adv_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = advinst_record_kept
};

/* ---- record_kept (vgplugin.h): K_XOR (no record bytes) is exact; the stub, files and table are layout ---- */
static uint64_t advinst_record_kept(const vg_reader *record) { return sr_record_kept(&SP, record, 1u, NULL); }
