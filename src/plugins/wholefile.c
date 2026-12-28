/* wholefile.c - "a header around whole files" plugins (arc-rulings, 12-22), each version 1 and listed-only: the inner
 * files are ranges of the container (VG_IN_CONTAINER), so there is no decode, no encoder and no record; none reads side
 * inputs. The coordinator's ruling 1 (ROUND2.md, 12-22): a header around one whole file is decoded by listing the inner
 * file (as ACBAO, DUNXBT and FUZE do), so that the file has a CID of its own.
 *
 * The shared part is the "known file" readers below: each says where a file of a kind that describes its own length
 * ends (a RIFF file by its size word, an Ogg stream by its pages, an MPEG audio stream by its frames), so that a plugin
 * checks the inner file is whole, ends where the container says, and lists it. Names go through arcnames.h's rules.
 *
 * NWNBMU: Neverwinter Nights' and Neverwinter Nights 2's music (.bmu): "BMU V1.0", then an MP3 file to the end (an ID3v2
 *   tag, MPEG frames, an ID3v1 tag; some begin with zeros or junk before the first frame, as MP3 files may). Member
 *   "data.mp3" from byte 8 to the end. Recognised: the magic and at least one byte after it.
 *
 * BOF4BGM: a Breath of Fire IV music member (a BOF4DAT member of kind 4, the DAT/BGMnnn.DAT files): N entries of 16
 *   bytes (little-endian: a word 0x30 or 0x31, the track's id, the offset of its MP3 file from the member's start, its
 *   size), N = the first offset / 16; then the MP3 files (MPEG frames and an ID3v1 tag each) back to back from the table's
 *   end to exactly the member's end. Members "<entry, 2 digits>_<id, 8 hex digits>.mp3". Recognised: 1 to 256 entries,
 *   each file where the one before ends, starting with an MPEG audio frame header, the last ending at the end.
 *
 * RSDOGG: Radical's sound files with an Ogg Vorbis stream (Scarface: The World Is Yours's art/sound/rsd/<x>/<16 hex
 *   digits>.rsd, the sound1.rcf, sound2.rcf and cement.rcf members): "RSD6OOGV" (RSD, the version 6, the codec), the
 *   header to byte 2,048 (the channels, the rate, the source path), then one Ogg stream from 2,048 to the end. Member
 *   "data.ogg". Recognised: "RSD" and "OOGV", an Ogg page at 2,048 and the stream's pages walking to its last one (the
 *   end-of-stream flag) exactly at the end.
 *
 * UESOUND: an Unreal Engine 1 or 2 package's Sound or Music export (the UPKG plugin's "<group>/<name>.Sound" and
 *   ".Music" members of .uax and .umx packages): the export's properties (ending with the "None" name), the format's
 *   name (a compact index), in later package versions a few more fields and a 32-bit position (where the data ends in the
 *   package), then the data as a lazy array: a compact index N and N bytes to exactly the export's end, a whole sound or
 *   module file. The file is found as the first compact index within the export's first 64 bytes whose N takes the
 *   export exactly to its end and whose bytes start with a known file: "RIFF" (.wav), "OggS" (.ogg), "IMPM" (Impulse
 *   Tracker, .it), "Extended Module: " (.xm), "SCRM" at 44 (.s3m), "M.K." or "M!K!" at 1,080 (.mod), an ID3 tag or an MPEG
 *   audio frame (.mp3). Member "data.<extension>". (An Unreal compact index: the first byte's bit 7 the sign, bit 6
 *   "more", 6 value bits; each next byte bit 7 "more" and 7 value bits.)
 *
 * SHIMSDB: a Windows application-compatibility database (.sdb: Windows Installer's msimain.sdb, which instmsia.exe and
 *   instmsiw.exe carry): a 12-byte header (the major and minor version, "sdbf"), then tags to exactly the end. A tag is a
 *   16-bit id whose top 4 bits are its type: 1 no data, 2 a byte, 3 a word, 4 a dword, 5 a qword, 6 a string reference
 *   (4 bytes), 7 a LIST, 8 a STRING, 9 a BINARY (each of these three a 32-bit size, then that many bytes; a LIST's bytes
 *   are tags). Every BINARY tag whose bytes are a whole file of a kind that has its own reader is listed: a compound
 *   file (D0 CF 11 E0 A1 B1 1A E1: msimain.sdb's ten MSI transforms, 0x9003 in a 0x700C list; the CFB plugin opens
 *   them, and the "shim DLL" the plain audit saw at 13,014 is a stream of one of them) or a program (an MZ header whose
 *   PE header lies inside it). Member: the name its list's TAG_NAME (0x6001) gives through the top-level string table
 *   (0x7801: the reference is an offset from that tag, to a 0x8801 STRING of UTF-16LE), "adobelivemotion.mst", else
 *   "<offset of its bytes, 8 digits>.cfb" or ".dll". Recognised: "sdbf", the tags walking to exactly the end (LISTs at
 *   most 64 deep), at least one such file.
 *
 * ARXTEA: Arx Fatalis's animations (.tea, "Theo Animation File" ..., the data.pak members under GRAPH/obj3d/anims):
 *   key frames, some carrying a sound: a 256-byte name (NUL-terminated), its size (32-bit), then a whole RIFF WAVE
 *   file of that size. Every such sound is listed: a "RIFF....WAVE" whose RIFF length equals the 32-bit word before it,
 *   searched from the file's start and from the end of each sound found (so a sound's own bytes are never searched).
 *   Members "<sound, 2 digits>_<its name>.wav" (the name's bytes to its NUL, at most 64, '/' and '\' kept out). Recognised:
 *   the magic "Theo Animation File" and at least one sound.
 *
 * MP2AGSC: Metroid Prime 2's audio groups (.AGSC, the RETROPAK members of AudioGrp.pak and the level paks): big-endian,
 *   a version (1), the group's name (NUL-terminated), its 16-bit id, the sizes of MusyX's four parts (the pool, the
 *   project, the sample directory, the sample data), then the four parts back to back, then up to 31 bytes of padding
 *   (the pak's 32-byte alignment). Members "<name>.pool", ".proj", ".sdir", ".samp" (a part of no bytes is not listed):
 *   the four files MusyX's tools write for a group; the sample data is the group's sounds (DSP ADPCM, indexed by the
 *   sample directory). Recognised: version 1, a name of 1 to 64 printable bytes, the parts inside the file and at most 31
 *   bytes after them.
 *
 * I76GPW: Interstate '76's sounds (.gpw, the I76.ZFS and nitro.zfs members): "GAS0", 24 bytes (the sound's settings:
 *   32-bit words, -1 for none), then a RIFF WAVE file from byte 28 to the end, its pad byte included when its size is odd
 *   (10 of 123). Member "data.wav". Recognised: the magic and a RIFF WAVE file at 28 ending at the end.
 */
#include "arcnames.h"
#include "vgplugin.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void seterr(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || !errlen) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static uint32_t le32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }
static uint32_t be32(const unsigned char *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static uint16_t le16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }

static int rd(const vg_reader *c, uint64_t at, void *buf, size_t n)
{
    return at <= c->size && n <= c->size - at && c->read(c->ctx, at, buf, n) == VG_OK;
}

/* ---- known files ------------------------------------------------------------------------------------------------------ */

/* a RIFF file at `at`: its length (8 + its size word, and its pad byte when the size is odd and `pad` allows), or 0 */
static uint64_t riff_len(const vg_reader *c, uint64_t at, const char *form, int pad)
{
    unsigned char h[12];
    if (!rd(c, at, h, 12) || memcmp(h, "RIFF", 4) || (form && memcmp(h + 8, form, 4))) return 0;
    uint64_t n = 8 + (uint64_t)le32(h + 4);
    if (n < 12 || n > c->size - at) return 0;
    if (pad && (n & 1) && c->size - at > n) n++;
    return n;
}

/* an MPEG audio frame header at p: 1 (layers I-III, any version, a real bitrate and rate) */
static int mpeg_head(const unsigned char *p)
{
    return p[0] == 0xFF && (p[1] & 0xE0) == 0xE0 && ((p[1] >> 3) & 3) != 1 && ((p[1] >> 1) & 3) != 0 && (p[2] >> 4) != 15 &&
           (p[2] >> 4) != 0 && ((p[2] >> 2) & 3) != 3;
}

/* an Ogg stream at `at`: its length, its pages walked to the first page with the end-of-stream flag, or 0 */
static uint64_t ogg_len(const vg_reader *c, uint64_t at)
{
    unsigned char h[27 + 255];
    uint64_t p = at;
    for (;;) {
        if (!rd(c, p, h, 27) || memcmp(h, "OggS", 4) || h[4] != 0) return 0;
        unsigned ns = h[26];
        if (!rd(c, p + 27, h + 27, ns)) return 0;
        uint64_t len = 27 + (uint64_t)ns;
        for (unsigned k = 0; k < ns; ++k) len += h[27 + k];
        if (len > c->size - p) return 0;
        p += len;
        if (h[5] & 4) return p - at;
    }
}

/* ---- a listing being built ------------------------------------------------------------------------------------------- */

#define MAXE 4096

typedef struct ents {
    vgarc_entry e[MAXE];
    char names[MAXE][48];
    size_t n;
} ents;

static int add(ents *l, const char *name, uint64_t at, uint64_t n)
{
    if (l->n >= MAXE) return -1;
    snprintf(l->names[l->n], sizeof l->names[l->n], "%s", name);
    vgarc_entry *e = &l->e[l->n];
    memset(e, 0, sizeof *e);
    e->name = (const unsigned char *)l->names[l->n];
    e->name_n = strlen(l->names[l->n]);
    e->at = n ? at : 0;
    e->n = n;
    e->kind = VG_FILE;
    l->n++;
    return 0;
}

typedef int (*walk_fn)(const vg_reader *c, ents *l);   /* 1: this format's (l filled), 0: not */

static int recognise_with(walk_fn w, const vg_reader *c)
{
    ents *l = calloc(1, sizeof *l);
    int ok = l && w(c, l);
    free(l);
    return ok;
}

static int list_with(walk_fn w, const char *who, const char *what, const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    ents *l = calloc(1, sizeof *l);
    int rc = VG_ERR;
    if (!l) seterr(err, errlen, "%s: out of memory", who);
    else if (!w(c, l)) seterr(err, errlen, "%s: not %s", who, what);
    else rc = vgarc_emit(l->e, l->n, 0, VG_IN_CONTAINER, who, fn, user, err, errlen);
    free(l);
    return rc;
}

#define LISTED(sym, NAME, who, what, walk, summary)                                                                     \
    static int sym##_recognise(const vg_reader *c) { return recognise_with(walk, c); }                                  \
    static int sym##_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)                     \
    { return list_with(walk, who, what, c, fn, user, err, errlen); }                                                     \
    const vg_plugin vg_plugin_##sym = { VG_PLUGIN_ABI, NAME, 1, summary, sym##_recognise, sym##_list,                     \
                                        NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, NULL, NULL, NULL };

/* ---- NWNBMU ----------------------------------------------------------------------------------------------------------- */

static int bmu_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < 9 || !rd(c, 0, h, 8) || memcmp(h, "BMU V1.0", 8)) return 0;
    return add(l, "data.mp3", 8, c->size - 8) == 0;
}

LISTED(nwnbmu, "NWNBMU", "nwnbmu", "a Neverwinter Nights .bmu (\"BMU V1.0\", then an MP3 file)", bmu_walk,
       "Neverwinter Nights music (.bmu, \"BMU V1.0\"): its MP3 file")

/* ---- BOF4BGM ---------------------------------------------------------------------------------------------------------- */

static int bgm_walk(const vg_reader *c, ents *l)
{
    unsigned char t[16 * 256], m[4];
    if (c->size < 16 + 4 || !rd(c, 0, t, 16)) return 0;
    uint64_t first = le32(t + 8), n = first / 16;
    if (first % 16 || n < 1 || n > 256 || first > c->size || !rd(c, 0, t, (size_t)first)) return 0;
    uint64_t pos = first;
    for (uint64_t i = 0; i < n; ++i) {
        const unsigned char *e = t + 16 * i;
        uint64_t at = le32(e + 8), sz = le32(e + 12);
        if ((le32(e) & ~1u) != 0x30 || at != pos || sz < 4 || sz > c->size - at || !rd(c, at, m, 4) || !mpeg_head(m)) return 0;
        char nm[32];
        snprintf(nm, sizeof nm, "%02u_%08x.mp3", (unsigned)i, (unsigned)le32(e + 4));
        if (add(l, nm, at, sz)) return 0;
        pos = at + sz;
    }
    return pos == c->size;
}

LISTED(bof4bgm, "BOF4BGM", "bof4bgm", "a Breath of Fire IV music member (16-byte entries, then MP3 files back to back to the end)", bgm_walk,
       "Breath of Fire IV music (a BOF4DAT member of kind 4: a table of tracks, then their MP3 files)")

/* ---- I76GPW ----------------------------------------------------------------------------------------------------------- */

static int gpw_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4];
    if (c->size < 28 + 12 || !rd(c, 0, h, 4) || memcmp(h, "GAS0", 4)) return 0;
    uint64_t n = riff_len(c, 28, "WAVE", 1);
    return n && 28 + n == c->size && add(l, "data.wav", 28, n) == 0;
}

LISTED(i76gpw, "I76GPW", "i76gpw", "an Interstate '76 .gpw (\"GAS0\", 24 bytes, then a RIFF WAVE file to the end)", gpw_walk,
       "Interstate '76 sound (.gpw, \"GAS0\"): its RIFF WAVE file")

/* ---- RSDOGG ----------------------------------------------------------------------------------------------------------- */

#define RSD_HEAD 2048u

static int rsd_walk(const vg_reader *c, ents *l)
{
    unsigned char h[8];
    if (c->size < RSD_HEAD + 27 || !rd(c, 0, h, 8) || memcmp(h, "RSD", 3) || h[3] < '1' || h[3] > '9' || memcmp(h + 4, "OOGV", 4)) return 0;
    uint64_t n = ogg_len(c, RSD_HEAD);
    return n && RSD_HEAD + n == c->size && add(l, "data.ogg", RSD_HEAD, n) == 0;
}

LISTED(rsdogg, "RSDOGG", "rsdogg", "a Radical .rsd with an Ogg stream (\"RSD6OOGV\", 2,048 bytes, an Ogg stream to the end)", rsd_walk,
       "Radical sound file with an Ogg Vorbis stream (Scarface's .rsd, \"RSD6OOGV\"): its Ogg file")

/* ---- UESOUND ---------------------------------------------------------------------------------------------------------- */

#define UES_SCAN 64u

/* an Unreal compact index at h[0..n): its value (negative ones refused) and its length, 1; else 0 */
static int compact(const unsigned char *h, size_t n, uint64_t *v, size_t *len)
{
    if (n < 1 || (h[0] & 0x80)) return 0;
    uint64_t x = h[0] & 0x3F;
    size_t k = 1;
    if (h[0] & 0x40) {
        unsigned sh = 6;
        for (;;) {
            if (k >= n || k >= 5) return 0;
            x |= (uint64_t)(h[k] & 0x7F) << sh;
            sh += 7;
            if (!(h[k++] & 0x80)) break;
        }
    }
    *v = x;
    *len = k;
    return 1;
}

/* a known whole sound or module file's extension by its first bytes (at least 1,084 read, or n), or NULL */
static const char *ue_kind(const vg_reader *c, uint64_t at, uint64_t n)
{
    unsigned char h[1084];
    size_t k = n < sizeof h ? (size_t)n : sizeof h;
    if (k < 4 || !rd(c, at, h, k)) return NULL;
    if (!memcmp(h, "RIFF", 4)) return "wav";
    if (!memcmp(h, "OggS", 4)) return "ogg";
    if (!memcmp(h, "IMPM", 4)) return "it";
    if (k >= 17 && !memcmp(h, "Extended Module: ", 17)) return "xm";
    if (k >= 48 && !memcmp(h + 44, "SCRM", 4)) return "s3m";
    if (k >= 1084 && (!memcmp(h + 1080, "M.K.", 4) || !memcmp(h + 1080, "M!K!", 4))) return "mod";
    if (!memcmp(h, "ID3", 3) || mpeg_head(h)) return "mp3";
    return NULL;
}

static int ues_walk(const vg_reader *c, ents *l)
{
    unsigned char h[UES_SCAN + 5];
    size_t got = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (got < 6 || !rd(c, 0, h, got)) return 0;
    for (size_t p = 1; p < UES_SCAN && p < got; ++p) {
        uint64_t n;
        size_t len;
        if (!compact(h + p, got - p, &n, &len) || n < 16 || p + len + n != c->size) continue;
        const char *ext = ue_kind(c, p + len, n);
        if (!ext) continue;
        char nm[16];
        snprintf(nm, sizeof nm, "data.%s", ext);
        return add(l, nm, p + len, n) == 0;
    }
    return 0;
}

LISTED(uesound, "UESOUND", "uesound", "an Unreal Sound or Music export (a compact-index length and a whole sound or module file to the end)", ues_walk,
       "Unreal Engine 1/2 Sound or Music export (.uax, .umx members): its WAV, Ogg, MP3 or tracker module file")

/* ---- SHIMSDB ---------------------------------------------------------------------------------------------------------- */

#define SDB_DEPTH 64
#define SDB_STRTAB 0x7801u
#define SDB_NAME 0x6001u

typedef struct sdbw {
    ents *l;
    uint64_t strtab;            /* the string table tag's offset (0: none met) */
    uint32_t ref[MAXE];         /* per listed file, its list's TAG_NAME reference (UINT32_MAX: none) */
} sdbw;

/* the tags in [p, end); 1 when they walk to exactly end */
static int sdb_tags(const vg_reader *c, uint64_t p, uint64_t end, int depth, sdbw *w)
{
    unsigned char h[64];
    uint32_t name = UINT32_MAX;
    size_t first = w->l->n;                 /* (files of this list get its TAG_NAME, wherever it lies in the list) */
    while (p < end) {
        const uint64_t at = p;
        if (end - p < 2 || !rd(c, p, h, 2)) return 0;
        const unsigned tag = le16(h), type = tag >> 12;
        p += 2;
        static const unsigned fixed[7] = { 0, 0, 1, 2, 4, 8, 4 };
        if (type >= 1 && type <= 6) {
            if (end - p < fixed[type] || (tag == SDB_NAME && !rd(c, p, h, 4))) return 0;
            if (tag == SDB_NAME) name = le32(h);
            p += fixed[type];
            continue;
        }
        if (type < 7 || type > 9 || end - p < 4 || !rd(c, p, h, 4)) return 0;
        uint64_t n = le32(h);
        p += 4;
        if (n > end - p) return 0;
        if (type == 7) {
            if (tag == SDB_STRTAB && depth == 0) w->strtab = at;
            if (depth >= SDB_DEPTH || !sdb_tags(c, p, p + n, depth + 1, w)) return 0;
        } else if (type == 9 && n >= 64) {
            if (!rd(c, p, h, 64)) return 0;
            static const unsigned char cfb[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
            const char *ext = NULL;
            uint64_t e = le32(h + 60);
            unsigned char pe[4];
            if (!memcmp(h, cfb, 8)) ext = "cfb";
            else if (h[0] == 'M' && h[1] == 'Z' && e + 4 <= n && rd(c, p + e, pe, 4) && !memcmp(pe, "PE\0\0", 4)) ext = "dll";
            if (ext) {
                char nm[24];
                snprintf(nm, sizeof nm, "%08llu.%s", (unsigned long long)p, ext);
                if (add(w->l, nm, p, n)) return 0;
                w->ref[w->l->n - 1] = UINT32_MAX;
            }
        }
        p += n;
    }
    for (size_t i = first; i < w->l->n; ++i) if (w->ref[i] == UINT32_MAX) w->ref[i] = name;
    return p == end;
}

/* a string table item (a STRING tag, 0x8801) at the reference: its UTF-16LE text as UTF-8 into out (cap bytes), 1 */
static int sdb_string(const vg_reader *c, uint64_t strtab, uint32_t ref, char *out, size_t cap)
{
    unsigned char h[6], u[256];
    uint64_t at = strtab + ref;
    if (ref == UINT32_MAX || !rd(c, at, h, 6) || le16(h) != 0x8801) return 0;
    uint64_t n = le32(h + 2);
    if (n < 2 || n > sizeof u || n % 2 || !rd(c, at + 6, u, (size_t)n)) return 0;
    size_t o = 0;
    for (size_t i = 0; i + 1 < n; i += 2) {
        unsigned ch = le16(u + i);
        if (!ch) break;
        if (ch < 0x20 || ch == '/' || ch == '\\' || ch >= 0xD800) ch = '_';
        if (ch < 0x80) { if (o + 1 >= cap) return 0; out[o++] = (char)ch; }
        else if (ch < 0x800) { if (o + 2 >= cap) return 0; out[o++] = (char)(0xC0 | ch >> 6); out[o++] = (char)(0x80 | (ch & 0x3F)); }
        else { if (o + 3 >= cap) return 0; out[o++] = (char)(0xE0 | ch >> 12); out[o++] = (char)(0x80 | (ch >> 6 & 0x3F)); out[o++] = (char)(0x80 | (ch & 0x3F)); }
    }
    out[o] = 0;
    return o > 0;
}

static int sdb_walk(const vg_reader *c, ents *l)
{
    unsigned char h[12];
    if (c->size < 12 + 6 || !rd(c, 0, h, 12) || memcmp(h + 8, "sdbf", 4)) return 0;
    sdbw *w = calloc(1, sizeof *w);
    if (!w) return 0;
    w->l = l;
    int ok = sdb_tags(c, 12, c->size, 0, w) && l->n > 0;
    for (size_t i = 0; ok && i < l->n; ++i) {
        char nm[48];
        if (w->strtab && sdb_string(c, w->strtab, w->ref[i], nm, sizeof nm)) snprintf(l->names[i], sizeof l->names[i], "%s", nm);
        l->e[i].name_n = strlen(l->names[i]);
    }
    free(w);
    return ok;
}

LISTED(shimsdb, "SHIMSDB", "shimsdb", "an application-compatibility database holding files (\"sdbf\" tags to the end, BINARY tags with whole CFB or PE files)", sdb_walk,
       "Windows application-compatibility database (.sdb: msimain.sdb): the MSI transforms and programs in its binary tags, by name")

/* ---- ARXTEA ----------------------------------------------------------------------------------------------------------- */

#define TEA_CHUNK 65536u

static int tea_walk(const vg_reader *c, ents *l)
{
    static const char magic[] = "Theo Animation File";
    unsigned char h[sizeof magic - 1];
    if (c->size < 300 || !rd(c, 0, h, sizeof h) || memcmp(h, magic, sizeof h)) return 0;
    unsigned char *buf = malloc(TEA_CHUNK);
    if (!buf) return 0;
    uint64_t from = 260, k = 0;
    int ok = 1;
    while (ok && from + 12 <= c->size) {
        size_t n = c->size - from < TEA_CHUNK ? (size_t)(c->size - from) : TEA_CHUNK;
        if (!rd(c, from, buf, n)) { ok = 0; break; }
        uint64_t found = 0, len = 0;
        for (size_t i = 0; i + 4 <= n; ++i) {
            const unsigned char *f = memchr(buf + i, 'R', n - 3 - i);
            if (!f) break;
            i = (size_t)(f - buf);
            if (memcmp(f, "RIFF", 4)) continue;
            uint64_t at = from + i, rl = riff_len(c, at, "WAVE", 0);
            unsigned char w[4];
            if (rl && at >= 260 && rd(c, at - 4, w, 4) && le32(w) == rl) { found = at; len = rl; break; }
        }
        if (!found) { if (n < TEA_CHUNK) break; from += n - 3; continue; }
        unsigned char nm[256];
        if (!rd(c, found - 260, nm, 256)) { ok = 0; break; }
        char name[96];
        int o = snprintf(name, sizeof name, "%02llu_", (unsigned long long)k++);
        for (size_t j = 0; j < 64 && nm[j] && o < (int)sizeof name - 5; ++j)
            name[o++] = (nm[j] < 0x20 || nm[j] == '/' || nm[j] == '\\' || nm[j] >= 0x7F) ? '_' : (char)nm[j];
        memcpy(name + o, ".wav", 5);
        if (add(l, name, found, len)) { ok = 0; break; }
        from = found + len;
    }
    free(buf);
    return ok && l->n > 0;
}

LISTED(arxtea, "ARXTEA", "arxtea", "an Arx Fatalis .tea holding sounds (\"Theo Animation File\", a name, a size and a RIFF WAVE file in key frames)", tea_walk,
       "Arx Fatalis animation (.tea): the RIFF WAVE sounds its key frames carry")

/* ---- MP2AGSC ---------------------------------------------------------------------------------------------------------- */

static int agsc_walk(const vg_reader *c, ents *l)
{
    unsigned char h[4 + 65 + 2 + 16];
    size_t got = c->size < sizeof h ? (size_t)c->size : sizeof h;
    if (got < 4 + 2 + 2 + 16 || !rd(c, 0, h, got) || be32(h) != 1) return 0;
    size_t nl = 0;
    while (4 + nl < got && h[4 + nl]) {
        if (h[4 + nl] < 0x20 || h[4 + nl] >= 0x7F || h[4 + nl] == '/' || h[4 + nl] == '\\') return 0;
        nl++;
    }
    if (nl < 1 || nl > 64 || 4 + nl + 1 + 2 + 16 > got) return 0;
    const unsigned char *sz = h + 4 + nl + 1 + 2;
    uint64_t pos = 4 + nl + 1 + 2 + 16;
    static const char *ext[4] = { "pool", "proj", "sdir", "samp" };
    for (int k = 0; k < 4; ++k) {
        uint64_t n = be32(sz + 4 * k);
        if (n > c->size - pos) return 0;
        if (n) {
            char nm[80];
            snprintf(nm, sizeof nm, "%.*s.%s", (int)nl, (const char *)h + 4, ext[k]);
            if (add(l, nm, pos, n)) return 0;
        }
        pos += n;
    }
    return c->size - pos < 32 && l->n > 0;
}

LISTED(mp2agsc, "MP2AGSC", "mp2agsc", "a Metroid Prime 2 audio group (version 1, a name, an id, four MusyX parts by size)", agsc_walk,
       "Metroid Prime 2 audio group (.AGSC): its MusyX pool, project, sample directory and sample data")
