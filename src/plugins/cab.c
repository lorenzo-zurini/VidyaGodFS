/* cab.c - the CAB format plugin, version 1: Microsoft Cabinet (MSCF) files (vgplugin.h).
 *
 * A cabinet is a header (with an optional reserve area and the names of the previous and next cabinets of a set), a
 * table of CFFOLDER entries, a table of CFFILE entries, and for each folder a run of CFDATA blocks: each block an 8-byte
 * header (checksum, compressed size, uncompressed size), a per-block reserve, and its payload. A folder's data is stored,
 * MSZIP (deflate) or LZX coded; its files are ranges of the folder's uncompressed data.
 *
 * The CONTENT this plugin decodes a cabinet into is every byte of the cabinet that is not inside a folder's run of CFDATA
 * blocks (the header, the folder and file tables, and any bytes between or after them, in the cabinet's order), then each
 * folder's uncompressed data in folder order. So list's VG_IN_CONTENT extents are plain ranges of it: a file at
 * uoffFolderStart in folder i sits at the content length of the non-data bytes, plus folders 0..i-1, plus its offset.
 *
 * The RECORD holds what the content does not: for every CFDATA block its compressed size, its uncompressed size when it
 * is not the usual 32 KiB, its checksum when the stored one is neither the one computed nor zero, and its reserve bytes
 * when they are not zero; and per folder what its encoder decided. Stored folders need nothing more. An MSZIP block (its
 * 'CK', then a deflate stream, then perhaps bytes after it) is a UNIT of deflate.h, the same coder the ZIP plugin uses: the
 * zlib family's setting when zlib makes the stream again (zfamily.h; the folder's bytes before the block as its preset
 * dictionary, or none), its deflate tokens as bits otherwise (a literal costs one bit), then the bytes after the stream. An LZX
 * folder is first given to the MAKECAB 1.00 compressor (lzxmakecab.h): when it gives back every CFDATA payload bit for
 * bit, the record says only that (with the window and the second partition); otherwise it is recorded as LZX token
 * decisions (block types, trees as sent, tokens with their position footers, padding bits). The record is laid out as
 * a magic, the folders' token data, an INDEX (every block's sizes and where its tokens are), and a footer pointing at
 * the index (so decode can write the record as a stream and the encoder can still find any block's data at once).
 *
 * Random access: every CFDATA block is encoded on its own. A stored block needs only its own content bytes, an MSZIP
 * token unit its content bytes and tokens (MSZIP's window carries over between blocks, but a token record does not need
 * it: a match is recorded as its distance), an MSZIP family unit its content bytes and the 32 KiB of the folder before
 * them (its dictionary). An LZX token block needs its trees, which are deltas over the previous block's: the encoder replays
 * the trees section from the folder's start up to the block it needs (cheap: a few hundred bytes a block, and kept
 * from one call to the next). A REPRODUCED LZX folder cannot be resumed in the middle: the MAKECAB compressor's state
 * (its match trees, its statistics, and the statistics it carries from one folder to the next) is not exposed by its
 * interface. So the encoder runs the compressor forward over the cabinet's reproduced folders in order, keeps the frames
 * it makes (at most CAB_KEEP bytes of them; the oldest go first), and starts over from the first reproduced folder only
 * when a frame it dropped is asked for again.
 *
 * VERSION 3 decodes as version 2, except that an LZX folder MAKECAB 1.00 does not make again and whose tokens (with its
 * trees) would cost more than its CFDATA payloads keeps the payloads themselves (method 4: back to back in the record,
 * their content still decoded): a fallback never costs more than the folder's compressed bytes. Version 2's records
 * read the same in both; version 2 never makes method 4.
 *
 * VERSION 4 decodes as version 3, and tries the cabinet's first LZX folder that MAKECAB 1.00 does not make again with the
 * same compressor in its ITSS variant (lzxmakecab.h: one choice among repeated offsets; cabinet.dll's, as PhysX's
 * installers were made): when it makes the folder again the cabinet's later folders are tried with it too, as method 5
 * (fields as method 2's). One cabinet's reproduced folders are all one compressor's.
 *
 * VERSION 5 decodes as version 4, and a Quantum folder (method 2: Internet Explorer 4's cabinets) too: its frames decoded
 * by qtm.h into the content, its payloads kept in the record as method 4 (no Quantum compressor is known, and a frame's
 * parse, which qtm.h makes the frame again from, costs about as much as the frame itself). Versions 1-4 still refuse
 * Quantum, in listing too.
 *
 * VERSION 6 decodes as version 5, and takes a cabinet of a set whose folders continue from or into another cabinet
 * (NAM's Internet Explorer 4 set, IE4_1..5.CAB): what this cabinet holds alone is decoded, the rest kept. A folder
 * continued FROM the previous cabinet (a file of it is iFolder 0xFFFD or 0xFFFF: the spec's first folder) cannot be
 * decoded without the cabinets before it (its coder's state, the window, starts there): its CFDATA payloads are kept in
 * the record as they are (method 6, KEPT: no content). A folder continued INTO the next cabinet decodes as any other up
 * to its last whole block; a last block of no uncompressed bytes (the first part of a frame the next cabinet ends) is
 * kept as its payload, as a KEPT folder of its own one block. Files continued from or into another cabinet (0xFFFD..
 * 0xFFFF) and files of a KEPT folder are not listed (their bytes are not all here); every other file is. Nothing else
 * changes: a cabinet that continues nothing decodes to version 5's content and record. In the record a KEPT folder
 * writes every block's sizes (cbUncomp may be 0), its usize is their sum, and it takes no content.
 *
 * VERSION 7 decodes as version 6 (the same content and record: layout CAB/6, magic VGCABRC2), and lists a file whose
 * name begins with one backslash ("\Disk1\data1.cab": the cabinets InstallShield's PackageForTheWeb stub32i appended to
 * Contract J.A.C.K's public tools and to Adobe Acrobat Reader 4.05 and 5.1) under the name without it ("Disk1/data1.cab").
 * It also drops every "." part of a name (".\install.exe": the Visual Studio 2008 self-extractor's cabinets, in the
 * Visual C++ 2008 redistributables and Unreal Engine 3's UDKNET35.exe) instead of refusing it. The name's bytes stay in
 * the content as they are, so nothing else changes. Versions 1-6 refuse such names (an empty part, a "." part), in
 * listing; two leading backslashes are still an empty part, and a name of nothing but "." parts is refused. Two files
 * of one path (a name that loses a backslash or a "." part to meet another's: the Visual C++ 2010 redistributable has
 * both "./././UiInfo.xml" and "././././UiInfo.xml") are listed, the later in the cabinet's order as "<path>~2" (~3, ...:
 * the first that no file has), as arcnames.h names duplicates; a file and a folder of one path are still refused.
 *
 * VERSION 8 lists and decodes one cabinet as version 7 does (the same members and content; the same record, layout CAB/6,
 * unless a folder is made by a compressor started anew: below), and also a whole cabinet SET JOINED in one container:
 * its cabinets back to back in their order (NAM's Internet Explorer 4 IE4_1.CAB .. IE4_5.CAB, as the host joins them). The set is found from byte 0: a cabinet that names
 * a next one (flag 2) is followed, at its cbCabinet, by the next when that one begins there with MSCF, format 1.x, the
 * same setID and the next iCabinet; a cabinet not followed so runs to the container's end (bytes after its cbCabinet are
 * its own, as for one cabinet). Two cabinets or more are read as ONE: a folder continued from one cabinet into the next
 * (the next has files continued from it, 0xFFFD or 0xFFFF, and the one before files continued into it, 0xFFFE or
 * 0xFFFF: both or neither) is one folder, its CFDATA blocks the parts' in order, and a frame split over the two (the
 * first cabinet's last block of no uncompressed bytes, then the next cabinet's first block) is one block whose payload
 * is both payloads; so the coder's state runs on over the cabinets, and the folder is made again (or recorded) as one,
 * as version 7 does a folder. Each file is listed once, from the cabinet where it begins (its offset is in its whole
 * folder); a file continued from the cabinet before must be that cabinet's file continued into it (name, size, offset,
 * in order). REFUSED as a set: a first cabinet that names one before it or a last that names one after it (a set not
 * whole), cabinets whose CFDATA reserves differ, a folder continued into a folder of another compression, a frame
 * split over three cabinets or left split at the set's end, files continued that do not match, and anything version 7
 * refuses in one of its cabinets.
 * CONTENT (a set): every byte of the container outside the CFDATA blocks, in the container's order (every cabinet's
 * header, tables and gaps), then each folder of the set (continued folders once) in order.
 * Version 8 also tries an LZX folder that the compressor carried on from the folder before does not make again (or that
 * follows a folder no compressor made) with a compressor STARTED ANEW for it, of the cabinet's variant, then of the other
 * (MAKECAB 1.00's or ITSS's, lzxmakecab.h): when one makes every frame the folder is method 7 (M_LZX_FRESH: fields as
 * method 2's, then the variant, 0 MAKECAB or 1 ITSS), and the folders after it are tried with that compressor carried
 * on. Rise of Legends' and Thrones & Patriots' cabinets: every folder is made by a new ITSS compressor, few by one
 * carried on, so version 7 kept them as tokens or payloads (Rise of Legends' Disk1: record 10.1 MB, 5 KB under version
 * 8). The encoder starts its chain at the last such folder at or before the one it is asked for.
 * A cabinet whose record needs neither a set's parts nor method 7 gets version 7's record (layout CAB/6) byte for byte.
 * RECORD LAYOUT CAB/8 (a set, or a folder of method 7; index magic VGCABIX3, record magic VGCABRC3 for a set and
 * VGCABRC2 for one cabinet): version 7's record; for a set, its blocks the set's (a split frame one block; its cbData
 * both payloads, up to 2 x 65535; its size, checksum and reserve fields the first CFDATA's), and after each folder's
 * coff, nblocks and usize its PARTS: their number P (at least 1), then for parts 1..P-1 where the
 * part's first CFDATA is, the block it begins with, and whether that block is a split frame (its first CFDATA ends the
 * part before); a split frame then gives its first CFDATA's payload size, its second CFDATA's checksum mode (and the
 * checksum when stored) and reserve (unless the folder's reserves are all zero). A folder of a set may hold more than
 * 65535 blocks; method 7 as above (one cabinet's carried folders, methods 2 and 5, are of the variant of the folder made
 * anew before them, or all of one variant). Versions 1-7 refuse a CAB/8 record; version 8 reads CAB/6 records too.
 *
 * VERSION 9 (arc-cutshort, 28 December): version 8's exact paths, no fallback, and a cabinet CUT SHORT named.
 * Lists as version 8 and decodes as version 8 where version 8's record keeps nothing, with the same record byte for byte
 * (layout CAB/6 or CAB/8): stored folders; MSZIP blocks the zlib family makes again (family units); LZX folders the
 * MAKECAB 1.00 or ITSS compressor makes again, carried on or started anew (methods 2, 5 and 7); a whole set joined.
 * Refused instead of kept (USER 12-28, no fallbacks): an MSZIP block no setting of the zlib family makes (version 8 kept
 * its tokens, a model's corrections or 7-Zip's emulation), an LZX folder neither compressor makes (its tokens or its
 * payloads), a Quantum folder (its payloads), a folder continued from or into a cabinet the container does not hold (its
 * payloads). The encoder closes only records that keep nothing.
 * CUT SHORT: the cabinets are walked from byte 0 as version 8 joins a set (one cabinet when it names no next one, or its
 * next is not right after it); when the LAST cabinet so found states a cbCabinet (header offset 8) that runs past the
 * container's end, the container is cut short: N is that cabinet's start plus its cbCabinet (for one cabinet,
 * cbCabinet itself), M the container's size. The head must pass version 8's checks: "MSCF", format 1.x, cbCabinet at
 * least 36, coffFiles at least 36 and within cbCabinet (and, for a set, the first cabinet version 8's recognise as
 * well). Such a container is recognised, and refused by list and decode with exactly "cut short: the format says N bytes,
 * the file has M" (cutshort.h).
 *
 * Refused in version 1: Quantum folders, folders continued from or into another cabinet of a set (iFolder 0xFFFD..0xFFFF
 * or a CFDATA block of no uncompressed bytes), LZX folders whose CFDATA blocks are not one LZX frame each (every
 * cabinet MAKECAB or CABARC made has one frame per block), and anything that does not encode back bit for bit.
 *
 * Bounds (a cabinet comes from a peer): every count and offset is checked against the cabinet's size before use; at
 * most CAB_MAX_BLOCKS CFDATA blocks; names at most CAB_MAX_NAME bytes; the content at most 1024 times the cabinet plus
 * 64 MiB (a decompression bomb is refused before anything is decoded); the MAKECAB compressor's work at most 64 steps a
 * byte plus a million a folder (LzxMakecabLimit). Every loop consumes input bits or produces output bytes.
 */
#include "vgplugin.h"
#include "cutshort.h"
#include "deflate.h"
#include "lzxmakecab.h"
#include "qtm.h"
#include "qtmenc.h"
#include "zfamily.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CAB_FRAME 32768u                 /* a CFDATA block's uncompressed size, and an LZX frame */
#define CAB_MAX_BLOCKS (1u << 22)        /* CFDATA blocks in a cabinet: 128 GiB of data */
#define CAB_MAX_NAME 1024u               /* a file's name in bytes (Windows allows 256) */
#define CAB_MAX_SET_NAME 257u            /* a previous or next cabinet's (or disk's) name, with its NUL */
#define CAB_KEEP (64u << 20)             /* reproduced LZX frames an encoder keeps */
#define CAB_TEE (32u << 20)              /* content + record decode keeps for its whole-cabinet check */
#define CAB_MAX_INDEX (1u << 28)         /* a record's index, and an LZX folder's trees section */
#define CAB_SECOND_PARTITION 0x10000u    /* what MAKECAB 1.00 passes its LZX compressor */
#define CAB_WORK 64u                     /* the LZX family's work bound in versions 1-11: match finder steps a byte (plus a
                                            million a folder) */
#define CAB_WORK12 8192u                 /* (version 12) the same bound: Windows update cabinets holding a cabinet (WSUSSCAN.cab)
                                            take ~90 steps a byte over a folder; text of zero-padded numbers, one a line
                                            (sorted tables), 1,300 to 4,000 */
#define CAB_MAX_CFDATA (8u + 255u + 65535u)
#define CAB_MAX_CFDATA2 (8u + 255u + 2u * 65535u)   /* (version 8) a frame split over two cabinets: both payloads */
#define CAB_MAX_SET 4096u                /* (version 8) cabinets joined in one container */

enum { M_STORED = 0, M_MSZIP = 1, M_LZX_SAME = 2, M_LZX_TOKENS = 3, M_RAW = 4, M_LZX_ITSS = 5, M_KEPT = 6, M_LZX_FRESH = 7, M_QTM = 8 };   /* M_LZX_FRESH:
       version 8, LZX made again by a compressor started anew for the folder (its variant recorded) */   /* M_RAW: version 3, the payloads
                                                                                      kept; M_LZX_ITSS: version 4, LZX made again
                                                                                      by the ITSS compressor; M_KEPT:
                                                                                      version 6, payloads kept with no content */
enum { CS_COMPUTED = 0, CS_ZERO = 1, CS_STORED = 2, CS_WITH_RESERVE = 3 };
enum { FF_STD_SIZES = 1, FF_ZERO_RESERVE = 2, FF_DATA_IS_UNCOMP = 4, FF_ALL_COMPUTED = 8, FF_ALL_ZERO = 16 };

/* (the record's layout: 2 since MSZIP blocks are deflate.h's units; the plugin is still version 1, which had not shipped) */
static const char REC_MAGIC[8] = { 'V', 'G', 'C', 'A', 'B', 'R', 'C', '2' };
static const char IDX_MAGIC[8] = { 'V', 'G', 'C', 'A', 'B', 'I', 'X', '2' };
/* (version 8) a joined set's record: layout CAB/8 */
static const char REC_MAGIC3[8] = { 'V', 'G', 'C', 'A', 'B', 'R', 'C', '3' };
static const char IDX_MAGIC3[8] = { 'V', 'G', 'C', 'A', 'B', 'I', 'X', '3' };
/* (version 14) layout CAB/14: CAB/8's, and Quantum folders made again (method 8) */
static const char IDX_MAGIC4[8] = { 'V', 'G', 'C', 'A', 'B', 'I', 'X', '4' };

/* ------------------------------------------------------------------------------------------------------------------ */
/* small helpers                                                                                                        */

static int fail(char *err, size_t errlen, const char *fmt, ...)
{
    if (err && errlen) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, errlen, fmt, ap);
        va_end(ap);
    }
    return VG_ERR;
}

static uint32_t le16(const uint8_t *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8; }
static uint32_t le32(const uint8_t *p) { return le16(p) | le16(p + 2) << 16; }
static void st16(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void st32(uint8_t *p, uint32_t v) { st16(p, v); st16(p + 2, v >> 16); }
static uint64_t min64(uint64_t a, uint64_t b) { return a < b ? a : b; }

/* n bytes at `at` of a reader, all inside it */
static int rread(const vg_reader *r, uint64_t at, void *b, size_t n)
{
    if (n == 0) return VG_OK;
    if (at > r->size || n > r->size - at) return VG_ERR;
    return r->read(r->ctx, at, b, n) == VG_OK ? VG_OK : VG_ERR;
}

/* A growing byte buffer. Running out of memory sets oom and turns every later put into nothing: the caller checks once. */
typedef struct buf { uint8_t *p; size_t n, cap; int oom; } buf;

static int buf_room(buf *b, size_t add)
{
    if (b->oom) return 0;
    if (add > SIZE_MAX / 2 - b->n) { b->oom = 1; return 0; }
    if (b->n + add <= b->cap) return 1;
    size_t c = b->cap ? b->cap : 256;
    while (c < b->n + add) c *= 2;
    uint8_t *q = realloc(b->p, c);
    if (!q) { b->oom = 1; return 0; }
    b->p = q; b->cap = c;
    return 1;
}
static void buf_put(buf *b, const void *d, size_t n) { if (n && buf_room(b, n)) { memcpy(b->p + b->n, d, n); b->n += n; } }
static void buf_u8(buf *b, unsigned v) { uint8_t c = (uint8_t)v; buf_put(b, &c, 1); }
static void buf_v(buf *b, uint64_t v)   /* LEB128 */
{
    uint8_t t[10]; size_t n = 0;
    do { t[n] = (uint8_t)(v & 0x7f); v >>= 7; if (v) t[n] |= 0x80; n++; } while (v);
    buf_put(b, t, n);
}
static void buf_free(buf *b) { free(b->p); memset(b, 0, sizeof *b); }

/* A cursor over bytes. Reading past the end sets bad and gives zeros: the caller checks bad. */
typedef struct cur { const uint8_t *p; size_t n, i; int bad; } cur;

static unsigned cur_u8(cur *c)
{
    if (c->i >= c->n) { c->bad = 1; return 0; }
    return c->p[c->i++];
}
static uint64_t cur_v(cur *c)
{
    uint64_t v = 0;
    for (int s = 0; s < 64; s += 7) {
        unsigned b = cur_u8(c);
        if (c->bad) return 0;
        if (s == 63 && (b & 0x7e)) { c->bad = 1; return 0; }
        v |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) return v;
    }
    c->bad = 1;
    return 0;
}
static const uint8_t *cur_take(cur *c, uint64_t n)
{
    if (c->bad || n > c->n - c->i) { c->bad = 1; return NULL; }
    const uint8_t *p = c->p + c->i;
    c->i += (size_t)n;
    return p;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the cabinet's headers                                                                                                */

typedef struct cblock { uint64_t at; uint32_t csum, cbData, cbUncomp; uint64_t at2; uint32_t cb1, csum2; } cblock;   /* at: where
       its CFDATA starts; (version 8) a frame split over two cabinets of a joined set: at2 where its second CFDATA starts (0:
       not split), cb1 the first CFDATA's payload bytes (cbData is both payloads'), csum2 the second's checksum */
typedef struct cfolder {
    uint64_t coff, end;        /* its run of CFDATA blocks in the cabinet */
    uint64_t first;            /* its first block in cab.b */
    uint64_t usize, ustart;    /* its uncompressed bytes, and where they start in the content */
    uint32_t nblocks, type, method, wbits;
    int kept;                  /* (version 6) its payloads kept, no content: continued from another cabinet, or a split last block */
} cfolder;
typedef struct cfile { uint32_t cb, uoff, ifolder, attribs; size_t name, namelen; uint32_t vf, orig; } cfile;   /* orig: its
                                                                   iFolder as the cabinet has it */   /* vf: its folder in
                                                                   cab.f, UINT32_MAX when it is not listed (version 6) */
typedef struct cab {
    uint64_t size, hdr_end, ftab_end, files_at, files_end, headlen, usize, nb;
    uint32_t nfolders, nfiles, flags, resH, resF, resD;
    cfolder *f; cblock *b; uint32_t *order;   /* order: the folders with blocks, by where their runs start */
    uint32_t nruns;
    cfile *files; uint8_t *names; size_t namesn;
    uint8_t *hc;               /* (version 6, while parsing) the folders continued from the previous cabinet */
    uint32_t set;              /* (version 8) the cabinets of a joined set, 0 for one cabinet */
    uint64_t *ph; uint32_t nph;   /* (version 8, a set) the physical runs of CFDATA blocks: start, end, in the container's order */
} cab;

static void cab_free(cab *c)
{
    free(c->f); free(c->b); free(c->order); free(c->files); free(c->names); free(c->hc); free(c->ph);
    memset(c, 0, sizeof *c);
}

/* a NUL-terminated string at `at` of at most max bytes with its NUL; its length without the NUL */
static int read_cstr(const vg_reader *r, uint64_t at, size_t max, uint8_t *out, size_t *len)
{
    if (at >= r->size) return VG_ERR;
    size_t n = (size_t)min64(max, r->size - at);
    if (rread(r, at, out, n)) return VG_ERR;
    const uint8_t *z = memchr(out, 0, n);
    if (!z) return VG_ERR;
    *len = (size_t)(z - out);
    return VG_OK;
}

static int run_cmp_at(const cab *c, uint32_t a, uint32_t b) { return c->f[a].coff < c->f[b].coff ? -1 : c->f[a].coff > c->f[b].coff; }
/* folder indices by where their runs start: a merge sort (qsort has no context argument, and a plugin keeps no global
 * state) */
static void sort_runs(const cab *c, uint32_t *v, uint32_t *tmp, uint32_t n)
{
    if (n < 2) return;
    uint32_t h = n / 2;
    sort_runs(c, v, tmp, h);
    sort_runs(c, v + h, tmp, n - h);
    uint32_t i = 0, j = h, k = 0;
    while (i < h && j < n) tmp[k++] = run_cmp_at(c, v[j], v[i]) < 0 ? v[j++] : v[i++];
    while (i < h) tmp[k++] = v[i++];
    while (j < n) tmp[k++] = v[j++];
    memcpy(v, tmp, n * sizeof *v);
}

/* (version 6) the folders as decode treats them: a folder continued from the previous cabinet KEPT whole, a split last
 * block (cbUncomp 0) a KEPT folder of its own after the rest of its folder; files mapped to them (vf) */
static int cab_virtual(cab *c, const uint8_t *head_cont, char *err, size_t errlen)
{
    cfolder *v = calloc((size_t)c->nfolders * 2 + 1, sizeof *v);
    uint32_t *map = calloc(c->nfolders + 1u, sizeof *map), n = 0;
    if (!v || !map) { free(v); free(map); return fail(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < c->nfolders; i++) {
        const cfolder *F = &c->f[i];
        const int split = F->nblocks && c->b[F->first + F->nblocks - 1].cbUncomp == 0;
        map[i] = UINT32_MAX;
        if (head_cont[i]) { v[n] = *F; v[n].kept = 1; v[n].usize = 0; n++; continue; }
        if (!split) { map[i] = n; v[n++] = *F; continue; }
        if (F->nblocks > 1) { map[i] = n; v[n] = *F; v[n].nblocks--; v[n].end = c->b[F->first + F->nblocks - 1].at; n++; }
        v[n] = *F; v[n].kept = 1; v[n].usize = 0; v[n].first = F->first + F->nblocks - 1; v[n].nblocks = 1;
        v[n].coff = c->b[v[n].first].at; n++;
    }
    for (uint32_t i = 0; i < c->nfiles; i++) {
        cfile *Fi = &c->files[i];
        if (Fi->vf == UINT32_MAX) continue;
        Fi->vf = map[Fi->ifolder];
    }
    free(c->f); free(map);
    c->f = v; c->nfolders = n;
    return VG_OK;
}

static int cab_parse_q(const vg_reader *r, cab *c, int quantum, char *err, size_t errlen)
{
    const int cont = quantum >= 2;   /* (version 6) folders continued from or into another cabinet */
    const int member = quantum == 3; /* (version 8) a cabinet of a joined set: its continued folders left as they are */
    uint8_t h[40], t[CAB_MAX_NAME + 1];
    memset(c, 0, sizeof *c);
    c->size = r->size;
    if (r->size < 36 || rread(r, 0, h, 36)) return fail(err, errlen, "too small for a cabinet header");
    if (memcmp(h, "MSCF", 4) != 0) return fail(err, errlen, "not a cabinet (no MSCF signature)");
    if (h[25] != 1) return fail(err, errlen, "cabinet format version %u.%u (only 1.x is known)", h[25], h[24]);
    c->files_at = le32(h + 16);
    c->nfolders = le16(h + 26); c->nfiles = le16(h + 28); c->flags = le16(h + 30);
    uint64_t off = 36;
    if (c->flags & 4) {
        if (rread(r, 36, h + 36, 4)) return fail(err, errlen, "the header's reserve sizes are past the end");
        c->resH = le16(h + 36); c->resF = h[38]; c->resD = h[39];
        off = 40 + (uint64_t)c->resH;
    }
    int names = ((c->flags & 1) ? 2 : 0) + ((c->flags & 2) ? 2 : 0);
    for (int s = 0; s < names; s++) {
        size_t l;
        if (read_cstr(r, off, CAB_MAX_SET_NAME, t, &l)) return fail(err, errlen, "a cabinet set name is unterminated or past the end");
        off += l + 1;
    }
    if (off > c->size) return fail(err, errlen, "the header is past the end");
    c->hdr_end = off;
    const uint64_t fsz = 8 + (uint64_t)c->resF;
    c->ftab_end = off + (uint64_t)c->nfolders * fsz;
    if (c->ftab_end > c->size) return fail(err, errlen, "the folder table is past the end");
    c->f = calloc(c->nfolders ? c->nfolders : 1, sizeof *c->f);
    if (!c->f) return fail(err, errlen, "out of memory");
    uint64_t total = 0;
    for (uint32_t i = 0; i < c->nfolders; i++) {
        cfolder *F = &c->f[i];
        if (rread(r, off + i * fsz, h, 8)) return fail(err, errlen, "the folder table does not read");
        F->coff = le32(h); F->nblocks = le16(h + 4); F->type = le16(h + 6);
        F->method = F->type & 15;
        if (F->method == 2 && !quantum) return fail(err, errlen, "folder %u is Quantum coded: refused (not in CAB version 1)", i);
        if (F->method == 2) {
            F->wbits = (F->type >> 8) & 31;
            if (F->wbits < 10 || F->wbits > 21) return fail(err, errlen, "folder %u: Quantum window of %u bits (10..21 exist)", i, F->wbits);
        }
        if (F->method > 3) return fail(err, errlen, "folder %u has unknown compression type 0x%04x", i, F->type);
        if (F->method == 3) {
            F->wbits = (F->type >> 8) & 31;
            if (F->wbits < 15 || F->wbits > 21) return fail(err, errlen, "folder %u: LZX window of %u bits (15..21 exist)", i, F->wbits);
        }
        total += F->nblocks;
    }
    if (total > CAB_MAX_BLOCKS) return fail(err, errlen, "%llu CFDATA blocks (at most %u)", (unsigned long long)total, CAB_MAX_BLOCKS);
    c->nb = total;
    c->b = calloc(total ? (size_t)total : 1, sizeof *c->b);
    if (!c->b) return fail(err, errlen, "out of memory");
    uint64_t k = 0;
    for (uint32_t i = 0; i < c->nfolders; i++) {
        cfolder *F = &c->f[i];
        uint64_t at = F->coff;
        F->first = k;
        for (uint32_t j = 0; j < F->nblocks; j++, k++) {
            cblock *B = &c->b[k];
            if (at > c->size || c->size - at < 8 + (uint64_t)c->resD) return fail(err, errlen, "folder %u block %u is past the end", i, j);
            if (rread(r, at, h, 8)) return fail(err, errlen, "folder %u block %u does not read", i, j);
            B->at = at; B->csum = le32(h); B->cbData = le16(h + 4); B->cbUncomp = le16(h + 6);
            if (B->cbUncomp == 0 && cont && (c->flags & 2) && i + 1 == c->nfolders && j + 1 == F->nblocks) { /* (version 6) split */ }
            else if (B->cbUncomp == 0)
                return fail(err, errlen, "folder %u block %u holds no uncompressed bytes: a folder continued into another cabinet (refused in version 1)", i, j);
            if (B->cbUncomp > CAB_FRAME) return fail(err, errlen, "folder %u block %u: %u uncompressed bytes (at most 32768)", i, j, B->cbUncomp);
            at += 8 + (uint64_t)c->resD;
            if (c->size - at < B->cbData) return fail(err, errlen, "folder %u block %u's data is past the end", i, j);
            at += B->cbData;
            F->usize += B->cbUncomp;
        }
        F->end = at;
    }
    /* the files */
    c->files = calloc(c->nfiles ? c->nfiles : 1, sizeof *c->files);
    if (!c->files) return fail(err, errlen, "out of memory");
    buf nm = { 0 };
    uint64_t at = c->files_at;
    for (uint32_t i = 0; i < c->nfiles; i++) {
        cfile *Fi = &c->files[i];
        size_t l;
        if (at > c->size || c->size - at < 16 || rread(r, at, h, 16)) { buf_free(&nm); return fail(err, errlen, "file %u's entry is past the end", i); }
        Fi->cb = le32(h); Fi->uoff = le32(h + 4); Fi->ifolder = le16(h + 8); Fi->attribs = le16(h + 14); Fi->orig = Fi->ifolder;
        if (read_cstr(r, at + 16, CAB_MAX_NAME + 1, t, &l)) { buf_free(&nm); return fail(err, errlen, "file %u's name is unterminated, longer than %u bytes or past the end", i, CAB_MAX_NAME); }
        Fi->vf = Fi->ifolder;
        if (Fi->ifolder >= 0xFFFD && cont) {
            /* (version 6) continued: 0xFFFD and 0xFFFF from the previous cabinet, in the first folder; 0xFFFE into the next,
             * in the last. Not listed. */
            if (!c->nfolders) { buf_free(&nm); return fail(err, errlen, "file %u is continued, in a cabinet of no folders", i); }
            if (Fi->ifolder != 0xFFFE) {
                if (!(c->flags & 1)) { buf_free(&nm); return fail(err, errlen, "file %u is continued from a previous cabinet the header does not name", i); }
                if (!c->hc && !(c->hc = calloc(c->nfolders, 1))) { buf_free(&nm); return fail(err, errlen, "out of memory"); }
                c->hc[0] = 1;
            } else if (!(c->flags & 2)) { buf_free(&nm); return fail(err, errlen, "file %u is continued into a next cabinet the header does not name", i); }
            Fi->ifolder = Fi->ifolder == 0xFFFE ? c->nfolders - 1 : 0;
            Fi->vf = UINT32_MAX;
        } else {
            if (Fi->ifolder >= 0xFFFD) { buf_free(&nm); return fail(err, errlen, "file %u is continued from or into another cabinet of the set: refused in version 1", i); }
            if (Fi->ifolder >= c->nfolders) { buf_free(&nm); return fail(err, errlen, "file %u is in folder %u of %u", i, Fi->ifolder, c->nfolders); }
            if ((uint64_t)Fi->uoff + Fi->cb > c->f[Fi->ifolder].usize && !(cont && (c->flags & 1) && Fi->ifolder == 0))
                { buf_free(&nm); return fail(err, errlen, "file %u reaches past its folder's data", i); }
        }
        Fi->name = nm.n; Fi->namelen = l;
        buf_put(&nm, t, l);
        at += 16 + l + 1;
    }
    if (nm.oom) { buf_free(&nm); return fail(err, errlen, "out of memory"); }
    c->names = nm.p; c->namesn = nm.n;
    c->files_end = at;
    if (cont && !member) {
        /* (version 6) a file of folder 0 past its data in a continued folder 0: so it was continued all the same */
        int any = c->hc != NULL;
        for (uint32_t i = 0; i < c->nfolders && !any; i++) if (c->f[i].nblocks && c->b[c->f[i].first + c->f[i].nblocks - 1].cbUncomp == 0) any = 1;
        if (any) {
            if (!c->hc && !(c->hc = calloc(c->nfolders ? c->nfolders : 1, 1))) return fail(err, errlen, "out of memory");
            for (uint32_t i = 0; i < c->nfiles; i++)
                if (c->files[i].vf != UINT32_MAX && c->hc[c->files[i].ifolder]) c->files[i].vf = UINT32_MAX;   /* (a KEPT folder's) */
            const int vr = cab_virtual(c, c->hc, err, errlen);
            if (vr) return vr;
        }
        free(c->hc); c->hc = NULL;
    }
    /* the runs: disjoint, after the folder table */
    c->order = calloc(c->nfolders ? c->nfolders : 1, sizeof *c->order);
    uint32_t *tmp = calloc(c->nfolders ? c->nfolders : 1, sizeof *tmp);
    if (!c->order || !tmp) { free(tmp); return fail(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < c->nfolders; i++) if (c->f[i].nblocks) c->order[c->nruns++] = i;
    sort_runs(c, c->order, tmp, c->nruns);
    free(tmp);
    uint64_t data = 0;
    for (uint32_t q = 0; q < c->nruns; q++) {
        const cfolder *F = &c->f[c->order[q]];
        if (F->coff < c->ftab_end) return fail(err, errlen, "folder %u's data overlaps the header or the folder table", c->order[q]);
        if (q + 1 < c->nruns && F->end > c->f[c->order[q + 1]].coff) return fail(err, errlen, "the data of folders %u and %u overlap", c->order[q], c->order[q + 1]);
        data += F->end - F->coff;
    }
    for (uint32_t q = 0; q < c->nruns; q++) {
        const cfolder *F = &c->f[c->order[q]];
        if (c->nfiles && F->coff < c->files_end && c->files_at < F->end) return fail(err, errlen, "folder %u's data overlaps the file table", c->order[q]);
    }
    c->headlen = c->size - data;
    uint64_t u = c->headlen;
    for (uint32_t i = 0; i < c->nfolders; i++) { c->f[i].ustart = u; u += c->f[i].usize; }
    c->usize = u - c->headlen;
    if (c->usize > 1024 * c->size + (64u << 20))
        return fail(err, errlen, "%llu bytes of data from a cabinet of %llu: refused as a decompression bomb", (unsigned long long)c->usize, (unsigned long long)c->size);
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* (version 8) a joined set: its cabinets back to back in one container, read as one                                   */

/* a reader over the bytes of another from `base` on, `size` of them */
typedef struct subr { const vg_reader *r; uint64_t base; } subr;
static int subr_read(void *ctx, uint64_t at, void *b, size_t n) { const subr *s = ctx; return s->r->read(s->r->ctx, s->base + at, b, n); }

/* Where the cabinets of a joined set start (st[0..n], st[n] the container's size): from byte 0, each cabinet is followed
 * at its cbCabinet by the next only when it names a next cabinet (flag 2) and that one starts there with MSCF, format
 * 1.x, the same setID and the next iCabinet; otherwise the cabinet runs to the container's end (bytes after its
 * cbCabinet are its own, as they are for one cabinet). n: how many, 1 for a single cabinet. */
static int cab_set_walk(const vg_reader *r, uint64_t *st, uint32_t *n)
{
    uint8_t h[36];
    uint64_t at = 0;
    uint32_t k = 0;
    if (r->size < 36 || rread(r, 0, h, 36) || memcmp(h, "MSCF", 4) || h[25] != 1) return VG_ERR;
    for (;;) {
        st[k++] = at;
        const uint64_t cb = le32(h + 8);
        const uint32_t flags = le16(h + 30), setid = le16(h + 32), icab = le16(h + 34);
        uint8_t g[36];
        if (k >= CAB_MAX_SET || !(flags & 2) || cb < 36 || cb >= r->size - at || r->size - at - cb < 36 || rread(r, at + cb, g, 36)
            || memcmp(g, "MSCF", 4) || g[25] != 1 || le16(g + 32) != setid || le16(g + 34) != icab + 1)
            break;
        at += cb;
        memcpy(h, g, 36);
    }
    st[k] = r->size;
    *n = k;
    return VG_OK;
}

/* the cabinets st[0..n) parsed and joined into c: one folder for every run of folders continued from one cabinet into the
 * next, a frame split over two cabinets one block, every file once (where it begins) */
static int cab_parse_set(const vg_reader *r, cab *c, const uint64_t *st, uint32_t n, char *err, size_t errlen)
{
    cab *S = calloc(n, sizeof *S);
    subr *sr = calloc(n, sizeof *sr);
    vg_reader *rr = calloc(n, sizeof *rr);
    uint32_t **map = calloc(n, sizeof *map);
    int rc = VG_ERR;
    memset(c, 0, sizeof *c);
    c->size = r->size; c->set = n;
    if (!S || !sr || !rr || !map) { fail(err, errlen, "out of memory"); goto out; }
    uint64_t nf = 0, nb = 0, nfiles = 0, nnames = 0, nph = 0;
    for (uint32_t k = 0; k < n; k++) {
        sr[k].r = r; sr[k].base = st[k];
        rr[k].ctx = &sr[k]; rr[k].size = st[k + 1] - st[k]; rr[k].read = subr_read;
        char why[256];
        if (cab_parse_q(&rr[k], &S[k], 3, why, sizeof why)) { fail(err, errlen, "cabinet %u of the set: %s", k, why); goto out; }
        if (S[k].resD != S[0].resD) { fail(err, errlen, "cabinet %u of the set has another CFDATA reserve", k); goto out; }
        nf += S[k].nfolders; nb += S[k].nb; nfiles += S[k].nfiles; nnames += S[k].namesn; nph += S[k].nruns;
        if (!(map[k] = calloc(S[k].nfolders + 1u, sizeof **map))) { fail(err, errlen, "out of memory"); goto out; }
    }
    if (S[0].flags & 1) { fail(err, errlen, "the set's first cabinet names a cabinet before it: the set is not whole"); goto out; }
    if (S[n - 1].flags & 2) { fail(err, errlen, "the set's last cabinet names a cabinet after it: the set is not whole"); goto out; }
    if (nb > CAB_MAX_BLOCKS || nfiles > VG_MAX_MEMBERS) { fail(err, errlen, "too many blocks or files in the set"); goto out; }
    c->resD = S[0].resD;
    c->f = calloc(nf ? (size_t)nf : 1, sizeof *c->f); c->b = calloc(nb ? (size_t)nb : 1, sizeof *c->b);
    c->files = calloc(nfiles ? (size_t)nfiles : 1, sizeof *c->files); c->names = malloc(nnames ? (size_t)nnames : 1);
    c->ph = malloc((nph ? (size_t)nph : 1) * 2 * sizeof *c->ph);
    if (!c->f || !c->b || !c->files || !c->names || !c->ph) { fail(err, errlen, "out of memory"); goto out; }
    /* the folders and their blocks */
    uint32_t L = 0;
    uint64_t g = 0;
    for (uint32_t k = 0; k < n; k++) {
        const cab *K = &S[k];
        int cont = 0;   /* this cabinet's first folder continues the last folder before it */
        if (k > 0) {
            const cab *P = &S[k - 1];
            int split = P->nfolders && P->f[P->nfolders - 1].nblocks && P->b[P->f[P->nfolders - 1].first + P->f[P->nfolders - 1].nblocks - 1].cbUncomp == 0;
            int from = 0, into = 0;
            for (uint32_t i = 0; i < K->nfiles; i++) if (K->files[i].orig == 0xFFFD || K->files[i].orig == 0xFFFF) from = 1;
            for (uint32_t i = 0; i < P->nfiles; i++) if (P->files[i].orig == 0xFFFE || P->files[i].orig == 0xFFFF) into = 1;
            if (from != into || (split && !from)) { fail(err, errlen, "cabinets %u and %u of the set do not agree on a folder continued from one into the other", k - 1, k); goto out; }
            cont = from;
            if (cont && (!K->nfolders || !P->nfolders || K->f[0].type != P->f[P->nfolders - 1].type)) {
                fail(err, errlen, "cabinet %u's first folder does not continue the folder before it", k); goto out;
            }
        }
        for (uint32_t i = 0; i < K->nfolders; i++) {
            const cfolder *F = &K->f[i];
            if (i == 0 && cont) {
                cfolder *G = &c->f[L - 1];
                for (uint32_t j = 0; j < F->nblocks; j++) {
                    const cblock *B = &K->b[F->first + j];
                    if (j == 0 && G->nblocks && c->b[g - 1].cbUncomp == 0) {
                        cblock *A = &c->b[g - 1];   /* the frame the cabinet before began */
                        if (B->cbUncomp == 0) { fail(err, errlen, "cabinet %u: a frame split over three cabinets", k); goto out; }
                        A->at2 = st[k] + B->at; A->cb1 = A->cbData; A->csum2 = B->csum;
                        A->cbData += B->cbData; A->cbUncomp = B->cbUncomp;
                        G->usize += B->cbUncomp;
                        continue;
                    }
                    c->b[g] = *B; c->b[g].at += st[k];
                    G->usize += B->cbUncomp; G->nblocks++; g++;
                }
                map[k][i] = L - 1;
                continue;
            }
            cfolder *G = &c->f[L];
            *G = *F;
            G->first = g; G->coff = st[k] + F->coff; G->end = st[k] + F->end;
            for (uint32_t j = 0; j < F->nblocks; j++) { c->b[g] = K->b[F->first + j]; c->b[g].at += st[k]; g++; }
            map[k][i] = L++;
        }
    }
    c->nfolders = L; c->nb = g;
    if (L > 65535) { fail(err, errlen, "%u folders in the set (at most 65535)", L); goto out; }
    for (uint64_t q = 0; q < g; q++) if (c->b[q].cbUncomp == 0) { fail(err, errlen, "the set ends inside a frame"); goto out; }
    /* the files: each where it begins (a file continued from a cabinet before is that cabinet's file again) */
    uint32_t nfi = 0;
    size_t nn = 0;
    for (uint32_t k = 0; k < n; k++) {
        const cab *K = &S[k];
        uint32_t q = 0;   /* the cabinet before's files continued into this one, matched in order */
        for (uint32_t i = 0; i < K->nfiles; i++) {
            const cfile *Fi = &K->files[i];
            cfile *D = &c->files[nfi++];
            *D = *Fi;
            D->name = nn + Fi->name;
            D->ifolder = map[k][Fi->ifolder];
            D->vf = D->ifolder;
            if (Fi->orig == 0xFFFD || Fi->orig == 0xFFFF) {
                const cab *P = &S[k - 1];
                while (q < P->nfiles && P->files[q].orig != 0xFFFE && P->files[q].orig != 0xFFFF) q++;
                const cfile *A = q < P->nfiles ? &P->files[q++] : NULL;
                if (!A || A->cb != Fi->cb || A->uoff != Fi->uoff || A->namelen != Fi->namelen || memcmp(P->names + A->name, K->names + Fi->name, Fi->namelen)) {
                    fail(err, errlen, "cabinet %u's file %u is continued from a file the cabinet before does not continue", k, i); goto out;
                }
                D->vf = UINT32_MAX;
            }
        }
        if (k > 0) {
            const cab *P = &S[k - 1];
            while (q < P->nfiles && P->files[q].orig != 0xFFFE && P->files[q].orig != 0xFFFF) q++;
            if (q < P->nfiles) { fail(err, errlen, "cabinet %u continues a file cabinet %u does not", k - 1, k); goto out; }
        }
        memcpy(c->names + nn, K->names, K->namesn);
        nn += K->namesn;
    }
    c->nfiles = nfi; c->namesn = nn;
    /* the physical runs, in the container's order (each cabinet's are, and the cabinets follow each other) */
    uint32_t p = 0;
    uint64_t data = 0;
    for (uint32_t k = 0; k < n; k++)
        for (uint32_t q = 0; q < S[k].nruns; q++) {
            const cfolder *F = &S[k].f[S[k].order[q]];
            c->ph[2 * p] = st[k] + F->coff; c->ph[2 * p + 1] = st[k] + F->end; p++;
            data += F->end - F->coff;
        }
    c->nph = p;
    c->headlen = c->size - data;
    uint64_t u = c->headlen;
    for (uint32_t i = 0; i < c->nfolders; i++) { c->f[i].ustart = u; u += c->f[i].usize; }
    c->usize = u - c->headlen;
    for (uint32_t i = 0; i < c->nfiles; i++) {
        const cfile *Fi = &c->files[i];
        if (Fi->vf != UINT32_MAX && (uint64_t)Fi->uoff + Fi->cb > c->f[Fi->vf].usize) { fail(err, errlen, "file %u of the set reaches past its folder's data", i); goto out; }
    }
    if (c->usize > 1024 * c->size + (64u << 20))
        { fail(err, errlen, "%llu bytes of data from a set of %llu: refused as a decompression bomb", (unsigned long long)c->usize, (unsigned long long)c->size); goto out; }
    rc = VG_OK;
out:
    for (uint32_t k = 0; S && k < n; k++) cab_free(&S[k]);
    for (uint32_t k = 0; map && k < n; k++) free(map[k]);
    free(S); free(sr); free(rr); free(map);
    return rc;
}

/* (version 8) a set when the container joins two cabinets or more, else one cabinet as version 7 reads it */
static int cab_parse_any(const vg_reader *r, cab *c, int quantum, char *err, size_t errlen)
{
    if (quantum < 4) return cab_parse_q(r, c, quantum, err, errlen);
    uint64_t *st = malloc((CAB_MAX_SET + 1) * sizeof *st);
    uint32_t n = 0;
    if (!st) { memset(c, 0, sizeof *c); return fail(err, errlen, "out of memory"); }
    int rc = cab_set_walk(r, st, &n) == VG_OK && n > 1 ? cab_parse_set(r, c, st, n, err, errlen) : cab_parse_q(r, c, 2, err, errlen);
    free(st);
    return rc;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* names                                                                                                                */

/* Windows-1252's 0x80..0x9F (its five undefined bytes are taken as the C1 controls of the same number, as the WHATWG
 * encoding standard does); 0xA0..0xFF are U+00A0..U+00FF. */
static const uint16_t cp1252_80[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178 };

static size_t utf8_put(char *o, uint32_t u)
{
    if (u < 0x80) { o[0] = (char)u; return 1; }
    if (u < 0x800) { o[0] = (char)(0xC0 | u >> 6); o[1] = (char)(0x80 | (u & 63)); return 2; }
    o[0] = (char)(0xE0 | u >> 12); o[1] = (char)(0x80 | ((u >> 6) & 63)); o[2] = (char)(0x80 | (u & 63));
    return 3;
}

/* strict UTF-8: no overlong forms, no surrogates, nothing past U+10FFFF */
static int utf8_ok(const uint8_t *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        uint8_t a = s[i];
        if (a < 0x80) { i++; continue; }
        size_t k; uint32_t u, lo;
        if ((a & 0xE0) == 0xC0) { k = 1; u = a & 31; lo = 0x80; }
        else if ((a & 0xF0) == 0xE0) { k = 2; u = a & 15; lo = 0x800; }
        else if ((a & 0xF8) == 0xF0) { k = 3; u = a & 7; lo = 0x10000; }
        else return 0;
        if (n - i <= k) return 0;
        for (size_t j = 1; j <= k; j++) { if ((s[i + j] & 0xC0) != 0x80) return 0; u = u << 6 | (s[i + j] & 63); }
        if (u < lo || u > 0x10FFFF || (u >= 0xD800 && u <= 0xDFFF)) return 0;
        i += k + 1;
    }
    return 1;
}

/* A file's name as a member path: UTF-8 when the _A_NAME_IS_UTF attribute (0x80) says so, else Windows-1252 made UTF-8;
 * '\' becomes '/'; with lead (version 7) one backslash the name begins with is dropped first. Refused: an empty part, "." or "..", a tab, CR or LF. out has room for VG_MAX_PATH + 1. */
static const char *cab_path(const uint8_t *raw, size_t n, int utf, int lead, char *out, size_t *on)
{
    size_t o = 0;
    if (lead && n > 1 && raw[0] == '\\') { raw++; n--; }   /* (version 7) one leading backslash dropped */
    if (utf) {
        if (!utf8_ok(raw, n)) return "is flagged UTF-8 but is not";
        memcpy(out, raw, n); o = n;
    } else
        for (size_t i = 0; i < n; i++) {
            uint8_t b = raw[i];
            o += utf8_put(out + o, b < 0x80 ? b : b < 0xA0 ? cp1252_80[b - 0x80] : b);
        }
    if (o > VG_MAX_PATH) return "is too long";
    out[o] = 0;
    if (lead) {   /* (version 7) "." parts dropped: ".\\install.exe" is install.exe */
        size_t w = 0, a = 0;
        int any = 0;
        for (size_t i = 0; i <= o; i++) {
            if (i < o && out[i] != '\\' && out[i] != '/') continue;
            if (!(i - a == 1 && out[a] == '.')) {   /* (an empty part stays one: refused below) */
                if (any) out[w++] = '/';
                memmove(out + w, out + a, i - a); w += i - a;
                any = 1;
            }
            a = i + 1;
        }
        if (!any) return "has a \".\" part only";
        o = w; out[o] = 0;
    }
    size_t part = 0;
    for (size_t i = 0; i <= o; i++) {
        char ch = i < o ? out[i] : '/';
        if (ch == '\\') ch = out[i] = '/';
        if (ch == '\t' || ch == '\r' || ch == '\n') return "holds a tab, CR or LF";
        if (ch == '/') {
            size_t len = i - part;
            if (len == 0) return "has an empty part";
            if ((len == 1 && out[part] == '.') || (len == 2 && out[part] == '.' && out[part + 1] == '.')) return "has a \".\" or \"..\" part";
            part = i + 1;
        }
    }
    *on = o;
    return NULL;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* list                                                                                                                 */

typedef struct lmem { const char *p; uint32_t n; uint32_t file; } lmem;   /* file: its index, or UINT32_MAX for a folder */

static int lmem_cmp(const void *a, const void *b)
{
    const lmem *x = a, *y = b;
    int d = memcmp(x->p, y->p, x->n < y->n ? x->n : y->n);
    if (d) return d;
    return x->n < y->n ? -1 : x->n > y->n;
}


/* (version 7) two files of one path (".\\a" beside "a"; the Visual C++ 2010 redistributable's "./././UiInfo.xml" and
 * "././././UiInfo.xml"): the later in the cabinet's order is listed as "<path>~2" (or ~3, the first one no file has),
 * as arcnames.h names duplicates */
typedef struct dpath { const buf *P; size_t at; uint32_t file; } dpath;
static int dpath_cmp(const void *a, const void *b)
{
    const dpath *x = a, *y = b;
    int d = strcmp((const char *)x->P->p + x->at, (const char *)y->P->p + y->at);
    return d ? d : (x->file > y->file) - (x->file < y->file);
}
static int dpath_has(const dpath *D, size_t n, const buf *P, const char *s)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int d = strcmp((const char *)P->p + D[mid].at, s);
        if (d == 0) return 1;
        if (d < 0) lo = mid + 1; else hi = mid;
    }
    return 0;
}
static int cab_dedup(const cab *C, buf *P, size_t *pat, char *err, size_t errlen)
{
    size_t n = 0;
    dpath *D = malloc((C->nfiles ? C->nfiles : 1) * sizeof *D);
    char *tmp = malloc(VG_MAX_PATH + 16);
    if (!D || !tmp) { free(D); free(tmp); return fail(err, errlen, "out of memory"); }
    for (uint32_t i = 0; i < C->nfiles; i++) if (C->files[i].vf != UINT32_MAX) { D[n].P = P; D[n].at = pat[i]; D[n].file = i; n++; }
    qsort(D, n, sizeof *D, dpath_cmp);
    int rc = 0;
    for (size_t i = 1; i < n && !rc; i++) {
        if (strcmp((const char *)P->p + D[i - 1].at, (const char *)P->p + D[i].at) != 0) continue;
        size_t j = i;   /* the run's later files, in the cabinet's order (the sort's second key) */
        while (j < n && strcmp((const char *)P->p + D[i - 1].at, (const char *)P->p + D[j].at) == 0) j++;
        uint32_t k = 2;
        for (size_t q = i; q < j; q++) {
            const char *base = (const char *)P->p + D[q].at;
            for (;; k++) {
                int len = snprintf(tmp, VG_MAX_PATH + 16, "%s~%u", base, k);
                if (len < 0 || (size_t)len > VG_MAX_PATH) { rc = fail(err, errlen, "file %u's name is too long", D[q].file); break; }
                if (!dpath_has(D, n, P, tmp)) break;
            }
            if (rc) break;
            pat[D[q].file] = P->n;
            buf_put(P, tmp, strlen(tmp) + 1);
            k++;
        }
        i = j;
    }
    if (!rc && P->oom) rc = fail(err, errlen, "out of memory");
    free(D); free(tmp);
    return rc;
}

static int cab_list_q(const vg_reader *container, int quantum, int lead, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    cab C;
    if (cab_parse_any(container, &C, quantum, err, errlen)) { cab_free(&C); return VG_ERR; }
    int rc = VG_ERR;
    char *paths = NULL; lmem *m = NULL; size_t *pat = NULL;
    char tmp[VG_MAX_PATH + 1];
    buf P = { 0 };
    pat = calloc(C.nfiles ? C.nfiles : 1, sizeof *pat);
    if (!pat) { fail(err, errlen, "out of memory"); goto out; }
    for (uint32_t i = 0; i < C.nfiles; i++) {
        size_t on;
        if (C.files[i].vf == UINT32_MAX) continue;   /* (version 6: continued, or in a KEPT folder) */
        const char *why = cab_path(C.names + C.files[i].name, C.files[i].namelen, (C.files[i].attribs & 0x80) != 0, lead, tmp, &on);
        if (why) { fail(err, errlen, "file %u's name %s", i, why); goto out; }
        pat[i] = P.n;
        buf_put(&P, tmp, on + 1);
    }
    if (P.oom) { fail(err, errlen, "out of memory"); goto out; }
    if (lead && cab_dedup(&C, &P, pat, err, errlen)) goto out;
    paths = (char *)P.p; P.p = NULL;
    size_t cap = (size_t)C.nfiles * 2 + 16, n = 0;
    m = malloc(cap * sizeof *m);
    if (!m) { fail(err, errlen, "out of memory"); goto out; }
    for (uint32_t i = 0; i < C.nfiles; i++) { if (C.files[i].vf == UINT32_MAX) continue; m[n].p = paths + pat[i]; m[n].n = (uint32_t)strlen(paths + pat[i]); m[n].file = i; n++; }
    qsort(m, n, sizeof *m, lmem_cmp);
    /* Folders: the new prefixes of each file against the one before it (a folder's members are contiguous in bytewise
     * order, so a folder once left never comes back). */
    size_t nf = n;
    for (size_t i = 0; i < nf; i++) {
        const lmem *a = &m[i], *prev = i ? &m[i - 1] : NULL;
        for (uint32_t k = 0; k < a->n; k++) {
            if (a->p[k] != '/') continue;
            if (prev && prev->n > k && prev->p[k] == '/' && memcmp(prev->p, a->p, k) == 0) continue;
            if (n >= VG_MAX_MEMBERS) { fail(err, errlen, "more than %u members", VG_MAX_MEMBERS); goto out; }
            if (n == cap) {
                lmem *q = realloc(m, cap * 2 * sizeof *m);
                if (!q) { fail(err, errlen, "out of memory"); goto out; }
                m = q; cap *= 2; a = &m[i]; prev = i ? &m[i - 1] : NULL;
            }
            m[n].p = a->p; m[n].n = k; m[n].file = UINT32_MAX; n++;
        }
    }
    qsort(m, n, sizeof *m, lmem_cmp);
    for (size_t i = 1; i < n; i++)
        if (lmem_cmp(&m[i - 1], &m[i]) == 0) {
            memcpy(tmp, m[i].p, m[i].n); tmp[m[i].n] = 0;
            if (m[i - 1].file != UINT32_MAX && m[i].file != UINT32_MAX) { fail(err, errlen, "two files are named \"%s\"", tmp); goto out; }
            if (m[i - 1].file != UINT32_MAX || m[i].file != UINT32_MAX) { fail(err, errlen, "\"%s\" is both a file and a folder", tmp); goto out; }
        }
    for (size_t i = 0; i < n; i++) {
        if (i && lmem_cmp(&m[i - 1], &m[i]) == 0) continue;   /* (a folder twice: once is enough) */
        vg_member M; vg_extent X;
        memcpy(tmp, m[i].p, m[i].n); tmp[m[i].n] = 0;
        memset(&M, 0, sizeof M);
        M.path = tmp; M.where = VG_IN_CONTENT;
        if (m[i].file == UINT32_MAX) M.kind = VG_DIR;
        else {
            const cfile *Fi = &C.files[m[i].file];
            M.kind = VG_FILE; M.size = Fi->cb;
            X.at = C.f[Fi->vf].ustart + Fi->uoff; X.n = Fi->cb;
            if (Fi->cb) { M.nextents = 1; M.extents = &X; }
        }
        int r = fn(user, &M);
        if (r == VG_STOP) break;
        if (r != VG_OK) { fail(err, errlen, "the member callback refused \"%s\"", tmp); goto out; }
    }
    rc = VG_OK;
out:
    free(paths); free(m); free(pat); buf_free(&P); cab_free(&C);
    return rc;
}

static int cab_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return cab_list_q(c, 0, 0, fn, user, err, errlen); }
static int cab_list5(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return cab_list_q(c, 1, 0, fn, user, err, errlen); }
static int cab_list6(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return cab_list_q(c, 2, 0, fn, user, err, errlen); }
static int cab_list7(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return cab_list_q(c, 2, 1, fn, user, err, errlen); }
static int cab_list8(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return cab_list_q(c, 4, 1, fn, user, err, errlen); }

/* ------------------------------------------------------------------------------------------------------------------ */
/* checksums                                                                                                            */

/* The cabinet checksum (as cabinet.dll and libmspack compute it): 32-bit little-endian words XORed together, a
 * trailing 1..3 bytes taken high byte first. */
static uint32_t cab_csum(const uint8_t *p, size_t n, uint32_t s)
{
    size_t i = 0;
    for (; i + 4 <= n; i += 4) s ^= le32(p + i);
    uint32_t u = 0;
    switch (n & 3) {
    case 3: u |= (uint32_t)p[i++] << 16; /* fall through */
    case 2: u |= (uint32_t)p[i++] << 8;  /* fall through */
    case 1: u |= p[i];                    /* fall through */
    default: break;
    }
    return s ^ u;
}

/* A CFDATA block's checksum: over its payload, then over cbData and cbUncomp (and, in the CS_WITH_RESERVE variant
 * some writers use, its reserve after them). hdr points at the block's 8-byte header, followed by reserve and payload. */
static uint32_t block_csum(const uint8_t *blk, uint32_t resD, uint32_t cbData, int with_reserve)
{
    uint8_t t[4 + 255];
    uint32_t s = cab_csum(blk + 8 + resD, cbData, 0);
    size_t n = 4;
    memcpy(t, blk + 4, 4);
    if (with_reserve) { memcpy(t + 4, blk + 8, resD); n += resD; }
    return cab_csum(t, n, s);
}

/* the header of a CFDATA block whose payload is already at blk + 8 + resD */
static void assemble(uint8_t *blk, uint32_t resD, const uint8_t *res, uint32_t cbData, uint32_t cbUncomp, int mode, uint32_t csum)
{
    st16(blk + 4, cbData); st16(blk + 6, cbUncomp);
    if (res) memcpy(blk + 8, res, resD); else memset(blk + 8, 0, resD);
    uint32_t s = mode == CS_ZERO ? 0 : mode == CS_STORED ? csum : block_csum(blk, resD, cbData, mode == CS_WITH_RESERVE);
    st32(blk, s);
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* bits and Huffman codes                                                                                               */

/* LZX: bits most significant first, in 16-bit little-endian words. The words start where the reader starts (at0): after
 * an uncompressed block of odd size and its pad byte that may be an odd byte of the payload, as it is for libmspack,
 * which reads its words two bytes at a time from wherever the bytes before left it. Past the data, words read as
 * zero: whoever reads checks lbr_ok (no more bits used than the whole words there are). */
typedef struct lbr { const uint8_t *p; size_t n, pos, at0; uint64_t buf; int bits; } lbr;
static void lbr_init(lbr *b, const uint8_t *p, size_t n, size_t at) { b->p = p; b->n = n; b->pos = at; b->at0 = at; b->buf = 0; b->bits = 0; }
static inline void lbr_fill(lbr *b)
{
    while (b->bits <= 48) {
        uint32_t w = 0;
        if (b->pos + 1 < b->n) w = (uint32_t)b->p[b->pos] | (uint32_t)b->p[b->pos + 1] << 8;
        b->pos += 2;
        b->buf |= (uint64_t)w << (48 - b->bits);
        b->bits += 16;
    }
}
static inline uint64_t lbr_used(const lbr *b) { return (uint64_t)b->pos * 8 - (uint64_t)b->bits; }
static inline int lbr_ok(const lbr *b) { return b->at0 <= b->n && lbr_used(b) <= (uint64_t)b->at0 * 8 + (uint64_t)((b->n - b->at0) / 2) * 16; }
/* bits to the next word: 0..15 (with whole = 1: 1..16, a whole word when already on one) */
static inline int lbr_pad(const lbr *b, int whole) { int r = (int)((lbr_used(b) - (uint64_t)b->at0 * 8) % 16); return r ? 16 - r : whole ? 16 : 0; }
static inline uint32_t lbr_get(lbr *b, int n)
{
    if (!n) return 0;
    lbr_fill(b);
    uint32_t v = (uint32_t)(b->buf >> (64 - n));
    b->buf <<= n; b->bits -= n;
    return v;
}

/* the LZX writer: the same bit order */
typedef struct lbw { buf *o; uint64_t acc; int n; } lbw;
static void lbw_put(lbw *w, int nb, uint32_t v)
{
    if (!nb) return;
    w->acc = (w->acc << nb) | ((uint64_t)v & ((1ull << nb) - 1));
    w->n += nb;
    while (w->n >= 16) {
        uint32_t word = (uint32_t)(w->acc >> (w->n - 16)) & 0xFFFF;
        uint8_t t[2] = { (uint8_t)word, (uint8_t)(word >> 8) };
        buf_put(w->o, t, 2);
        w->n -= 16;
    }
    w->acc &= (1ull << w->n) - 1;
}
#define LZX_MAX_SLOTS 50
#define LZX_MAX_MAIN (256 + 8 * LZX_MAX_SLOTS)
#define LZX_NLEN 249
#define HB 10                                   /* bits a Huffman decode looks up at once */

/* A canonical Huffman code for decoding: symbols by code length, and a table of the codes up to HB bits keyed by the
 * next HB bits as the stream gives them (most significant first for LZX, least for deflate). */
typedef struct huff { uint16_t count[17]; uint16_t sym[LZX_MAX_MAIN]; uint16_t tab[1 << HB]; } huff;

static uint32_t rev(uint32_t v, int n) { uint32_t r = 0; for (int i = 0; i < n; i++) { r = r << 1 | (v & 1); v >>= 1; } return r; }

/* 0, or -1 when the lengths are over-subscribed (an incomplete code is accepted: a code no symbol has is refused
 * when it is met) */
static int huff_build(huff *h, const uint8_t *len, int n, int msb)
{
    uint16_t offs[17];
    int left = 1;
    memset(h->count, 0, sizeof h->count);
    for (int i = 0; i < n; i++) { if (len[i] > 16) return -1; h->count[len[i]]++; }
    h->count[0] = 0;
    for (int l = 1; l <= 16; l++) { left <<= 1; left -= h->count[l]; if (left < 0) return -1; }
    offs[1] = 0;
    for (int l = 1; l < 16; l++) offs[l + 1] = (uint16_t)(offs[l] + h->count[l]);
    for (int i = 0; i < n; i++) if (len[i]) h->sym[offs[len[i]]++] = (uint16_t)i;
    memset(h->tab, 0, sizeof h->tab);
    uint32_t code = 0;
    int k = 0;
    for (int l = 1; l <= 16; l++, code <<= 1)
        for (int j = 0; j < h->count[l]; j++, k++, code++) {
            if (l > HB) continue;
            uint16_t e = (uint16_t)(h->sym[k] << 5 | l);
            if (msb) { uint32_t base = code << (HB - l); for (uint32_t f = 0; f < (1u << (HB - l)); f++) h->tab[base + f] = e; }
            else { uint32_t rc = rev(code, l); for (uint32_t f = 0; f < (1u << (HB - l)); f++) h->tab[rc | f << l] = e; }
        }
    return 0;
}

/* the slow path (a code longer than HB bits, or none): the canonical walk, one bit at a time; -1 when no symbol */
static int huff_walk(const huff *h, uint64_t bits, int msb, int *used)
{
    int code = 0, first = 0, index = 0;
    for (int l = 1; l <= 16; l++) {
        if (msb) { code |= (int)(bits >> 63); bits <<= 1; }
        else { code |= (int)(bits & 1); bits >>= 1; }
        int cnt = h->count[l];
        if (code - first < cnt) { *used = l; return h->sym[index + code - first]; }
        index += cnt; first += cnt; first <<= 1; code <<= 1;
    }
    return -1;
}
static int huff_lzx(const huff *h, lbr *b)
{
    lbr_fill(b);
    uint16_t e = h->tab[b->buf >> (64 - HB)];
    int used;
    if (e) { b->buf <<= (e & 31); b->bits -= (e & 31); return e >> 5; }
    int s = huff_walk(h, b->buf, 1, &used);
    if (s >= 0) { b->buf <<= used; b->bits -= used; }
    return s;
}
/* the canonical codes of a set of lengths, for encoding */
static void huff_codes(const uint8_t *len, int n, uint16_t *code)
{
    uint16_t cnt[17] = { 0 }, next[17];
    for (int i = 0; i < n; i++) if (len[i] <= 16) cnt[len[i]]++;
    cnt[0] = 0;
    uint32_t c = 0;
    next[0] = 0;
    for (int l = 1; l <= 16; l++) { c = (c + cnt[l - 1]) << 1; next[l] = (uint16_t)c; }
    for (int i = 0; i < n; i++) if (len[i] && len[i] <= 16) code[i] = next[len[i]]++; else code[i] = 0;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* E8 translation (LZX): a frame's CALL operands made absolute by the encoder, made relative again by the decoder       */

/* The decoder's direction, as libmspack and cabextract do it: every 0xE8 before the frame's last 10 bytes, its 4
 * operand bytes skipped whatever they hold. */
static void e8_inverse(uint8_t *b, uint32_t n, uint64_t at, uint32_t fs)
{
    if (n <= 10) return;
    for (uint32_t i = 0; i < n - 10; i++) {
        if (b[i] != 0xE8) continue;
        const int64_t pos = (int64_t)at + i, F = fs, a = (int32_t)le32(b + i + 1);
        if (a >= -pos && a < F) st32(b + i + 1, (uint32_t)(a >= 0 ? a - pos : a + F));
        i += 4;
    }
}
/* Its exact inverse (what an encoder made from the real bytes): e8_forward(e8_inverse(x)) is x for every x, since both
 * stop at the same 0xE8 bytes (operands are skipped alike) and each value range maps onto the other. */
static void e8_forward(uint8_t *b, uint32_t n, uint64_t at, uint32_t fs)
{
    if (n <= 10) return;
    for (uint32_t i = 0; i < n - 10; i++) {
        if (b[i] != 0xE8) continue;
        const int64_t pos = (int64_t)at + i, F = fs, rel = (int32_t)le32(b + i + 1);
        if (rel + pos >= 0 && rel + pos < F) st32(b + i + 1, (uint32_t)(rel + pos));
        else if (rel - F >= -pos && rel - F < 0) st32(b + i + 1, (uint32_t)(rel - F));
        i += 4;
    }
}
static int e8_applies(int flag, uint32_t size, uint64_t k, uint32_t fsize) { return flag && size && k < 32768 && fsize > 10; }

/* ------------------------------------------------------------------------------------------------------------------ */
/* LZX                                                                                                                  */

static const uint8_t lzx_extra[51] = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14,
    15, 15, 16, 16, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17, 17 };

/* position slots of a window (as lzxmakecab's LZX_EncodeInit counts them) */
static uint32_t lzx_slots(uint32_t wbits)
{
    uint32_t pos = 4, n = 4;
    do { n++; pos += 1u << lzx_extra[n - 1]; } while (pos < (1u << wbits));
    return n;
}

/* The trees section of an LZX token folder holds one entry per LZX block, in order:
 *   u8 type (1 verbatim, 2 aligned offset, 3 uncompressed) | 16 when a pad byte comes first (the one an odd-sized
 *      uncompressed block leaves, read just before the next block's header), [u8 that pad byte], varint the block size
 *   aligned: 8 bytes, the aligned offset tree's lengths
 *   verbatim and aligned: three trees as sent (main 0..255, main 256.., length): each 20 bytes of pretree lengths, then
 *      the pretree symbols (u8; 17 and 18 with u8 their run bits; 19 with u8 its run bit and u8 the symbol after it)
 *   uncompressed: varint the 1..16 padding bits to the word, 12 bytes R0, R1, R2
 * One entry serves three ends: parsing (the block table), replaying (lens: the lengths before it become the lengths
 * after it) and writing (w: its header written again). */
static int lzx_part(cur *c, uint8_t *lens, uint32_t n, lbw *w)
{
    const uint8_t *pl = cur_take(c, 20);
    uint16_t pc[20];
    if (!pl) return -1;
    for (int i = 0; i < 20; i++) if (pl[i] > 15) return -1;
    if (w) { huff_codes(pl, 20, pc); for (int i = 0; i < 20; i++) lbw_put(w, 4, pl[i]); }
    for (uint32_t x = 0; x < n;) {
        unsigned s = cur_u8(c), e = 0, s2 = 0, run = 1;
        if (c->bad || s > 19) return -1;
        if (s == 17) { e = cur_u8(c); if (e > 15) return -1; run = 4 + e; }
        else if (s == 18) { e = cur_u8(c); if (e > 31) return -1; run = 20 + e; }
        else if (s == 19) { e = cur_u8(c); s2 = cur_u8(c); if (e > 1 || s2 > 16) return -1; run = 4 + e; }
        if (c->bad || run > n - x) return -1;
        if (w) {
            if (!pl[s]) return -1;
            lbw_put(w, pl[s], pc[s]);
            if (s == 17) lbw_put(w, 4, e);
            else if (s == 18) lbw_put(w, 5, e);
            else if (s == 19) { if (!pl[s2]) return -1; lbw_put(w, 1, e); lbw_put(w, pl[s2], pc[s2]); }
        }
        if (lens) {
            if (s <= 16) lens[x] = (uint8_t)((lens[x] + 17 - s) % 17);
            else if (s <= 18) memset(lens + x, 0, run);
            else memset(lens + x, (lens[x] + 17 - (int)s2) % 17, run);
        }
        x += run;
    }
    return 0;
}

typedef struct lzxlens { uint8_t main[LZX_MAX_MAIN], len[LZX_NLEN], al[8]; } lzxlens;

static int lzx_entry(cur *c, uint32_t nps, int prev_odd, int *type, uint32_t *size, lzxlens *L, lbw *w)
{
    unsigned fl = cur_u8(c);
    int t = (int)(fl & 15), odd = (int)(fl >> 4);
    if (c->bad || t < 1 || t > 3 || odd > 1 || odd != prev_odd) return -1;
    if (odd) {
        unsigned pb = cur_u8(c);
        if (w) { if (w->n) return -1; buf_u8(w->o, pb); }
    }
    uint64_t sz = cur_v(c);
    if (c->bad || sz == 0 || sz >= (1u << 24)) return -1;
    if (w) { lbw_put(w, 3, (uint32_t)t); lbw_put(w, 24, (uint32_t)sz); }
    if (t == 2) {
        const uint8_t *a = cur_take(c, 8);
        if (!a) return -1;
        for (int i = 0; i < 8; i++) { if (a[i] > 7) return -1; if (w) lbw_put(w, 3, a[i]); }
        if (L) memcpy(L->al, a, 8);
    }
    if (t != 3) {
        if (lzx_part(c, L ? L->main : NULL, 256, w) || lzx_part(c, L ? L->main + 256 : NULL, 8 * nps, w) || lzx_part(c, L ? L->len : NULL, LZX_NLEN, w)) return -1;
    } else {
        uint64_t pv = cur_v(c);
        const uint8_t *R = cur_take(c, 12);
        if (!R) return -1;
        if (w) {
            int pad = w->n ? 16 - w->n : 16;
            if (pv >> pad) return -1;
            lbw_put(w, pad, (uint32_t)pv);
            buf_put(w->o, R, 12);
        }
    }
    *type = t; *size = (uint32_t)sz;
    return 0;
}

/* --- the decoder --- */

typedef struct lzxd {
    uint32_t wbits, wsize, nps, nmain, mask, base[51];
    uint8_t *win;              /* the window ring (2 x the window: the frame being made never meets what it reads) */
    uint64_t pos, total;       /* bytes of the folder made, and its size */
    uint32_t R[3];
    lzxlens L;
    huff hmain, hlen, hal, hpre;
    int btype, odd, started, e8flag;
    uint32_t bsize, e8size;
    uint64_t bremain;
} lzxd;

static int lzxd_init(lzxd *d, uint32_t wbits, uint64_t total)
{
    memset(d, 0, sizeof *d);
    d->wbits = wbits; d->wsize = 1u << wbits; d->nps = lzx_slots(wbits); d->nmain = 256 + 8 * d->nps;
    d->mask = 2 * d->wsize - 1; d->total = total;
    d->R[0] = d->R[1] = d->R[2] = 1;
    d->base[0] = 0;
    for (int i = 0; i < 50; i++) d->base[i + 1] = d->base[i] + (1u << lzx_extra[i]);
    d->win = malloc((size_t)d->mask + 1);
    d->btype = 0; d->bremain = 0;
    return d->win ? 0 : -1;
}

/* a tree as sent: its pretree, then its lengths as deltas over the lengths before */
static const char *lzxd_tree(lzxd *d, lbr *b, uint8_t *lens, uint32_t n, buf *cap)
{
    uint8_t pl[20];
    for (int i = 0; i < 20; i++) pl[i] = (uint8_t)lbr_get(b, 4);
    if (cap) buf_put(cap, pl, 20);
    if (huff_build(&d->hpre, pl, 20, 1)) return "an over-subscribed LZX pretree";
    for (uint32_t x = 0; x < n;) {
        int s = huff_lzx(&d->hpre, b);
        unsigned e, run;
        if (s < 0) return "an LZX pretree code no symbol has";
        if (cap) buf_u8(cap, (unsigned)s);
        if (s <= 16) { lens[x] = (uint8_t)((lens[x] + 17 - s) % 17); x++; }
        else if (s == 17) { e = lbr_get(b, 4); run = 4 + e; if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); x += run; if (cap) buf_u8(cap, e); }
        else if (s == 18) { e = lbr_get(b, 5); run = 20 + e; if (run > n - x) return "an LZX zero run past its tree"; memset(lens + x, 0, run); x += run; if (cap) buf_u8(cap, e); }
        else {
            e = lbr_get(b, 1); run = 4 + e;
            int s2 = huff_lzx(&d->hpre, b);
            if (s2 < 0 || s2 > 16) return "an LZX same-length run without a length";
            if (run > n - x) return "an LZX run past its tree";
            memset(lens + x, (lens[x] + 17 - s2) % 17, run); x += run;
            if (cap) { buf_u8(cap, e); buf_u8(cap, (unsigned)s2); }
        }
        if (!lbr_ok(b)) return "an LZX tree past the frame's end";
    }
    return NULL;
}

/* One frame: the folder's bytes [fstart, fstart + fsize) from its CFDATA payload (a match of the frame before may have
 * made the first few). With seg/trees, its token record and its blocks' entries are written. */
static const char *lzxd_frame(lzxd *d, const uint8_t *pl, size_t pn, uint64_t fstart, uint32_t fsize, buf *seg, buf *trees)
{
    const uint64_t fend = fstart + fsize;
    lbr b;
    size_t bpos = 0;
    int bytemode = d->btype == 3 && d->bremain > 0;
    uint64_t lit = 0;
    lbr_init(&b, pl, pn, 0);
    if (d->pos < fstart || d->pos > fend || fend > d->total) return "an LZX frame out of place";
    if (seg) buf_v(seg, d->pos - fstart);
    if (!d->started) {
        d->e8flag = (int)lbr_get(&b, 1);
        if (d->e8flag) { uint32_t hi = lbr_get(&b, 16); d->e8size = hi << 16 | lbr_get(&b, 16); }
        d->started = 1;
    }
    while (d->pos < fend) {
        if (d->bremain == 0) {
            /* A header follows the block before it bit for bit, but after an uncompressed block it starts on the
             * byte after the block (and after its pad byte, when its size is odd). */
            int pb = -1;
            if (d->odd) {
                if (!bytemode) {   /* (only at a frame's start: nothing read yet) */
                    if (lbr_pad(&b, 0)) return "an LZX pad byte off its word";
                    bpos = (size_t)(lbr_used(&b) / 8);
                }
                if (bpos >= pn) return "an LZX pad byte past the frame's end";
                pb = pl[bpos++];
                lbr_init(&b, pl, pn, bpos); bytemode = 0;
            } else if (bytemode) { lbr_init(&b, pl, pn, bpos); bytemode = 0; }
            int type = (int)lbr_get(&b, 3);
            uint32_t size = lbr_get(&b, 24);
            if (!lbr_ok(&b)) return "an LZX block header past the frame's end";
            if (type < 1 || type > 3) return "an LZX block of an unknown type";
            if (size == 0) return "an LZX block of no bytes";
            if (trees) { buf_u8(trees, (unsigned)(type | (pb >= 0 ? 16 : 0))); if (pb >= 0) buf_u8(trees, (unsigned)pb); buf_v(trees, size); }
            const char *why;
            if (type == 2) {
                for (int i = 0; i < 8; i++) d->L.al[i] = (uint8_t)lbr_get(&b, 3);
                if (trees) buf_put(trees, d->L.al, 8);
                if (huff_build(&d->hal, d->L.al, 8, 1)) return "an over-subscribed LZX aligned offset tree";
            }
            if (type != 3) {
                if ((why = lzxd_tree(d, &b, d->L.main, 256, trees)) || (why = lzxd_tree(d, &b, d->L.main + 256, 8 * d->nps, trees))
                    || (why = lzxd_tree(d, &b, d->L.len, LZX_NLEN, trees))) return why;
                if (huff_build(&d->hmain, d->L.main, (int)d->nmain, 1) || huff_build(&d->hlen, d->L.len, LZX_NLEN, 1)) return "an over-subscribed LZX tree";
            } else {
                uint64_t used = lbr_used(&b);
                int pad = lbr_pad(&b, 1);
                uint32_t pv = lbr_get(&b, pad);
                if (!lbr_ok(&b)) return "an LZX uncompressed block header past the frame's end";
                bpos = (size_t)((used + (uint64_t)pad) / 8);
                if (bpos > pn || pn - bpos < 12) return "an LZX uncompressed block header past the frame's end";
                for (int i = 0; i < 3; i++) d->R[i] = le32(pl + bpos + 4 * i);
                if (trees) { buf_v(trees, pv); buf_put(trees, pl + bpos, 12); }
                bpos += 12;
                bytemode = 1;
            }
            d->btype = type; d->bsize = size; d->bremain = size; d->odd = 0;
        }
        if (d->btype == 3) {
            uint64_t n = min64(d->bremain, fend - d->pos);
            if (n > pn - bpos) return "an LZX uncompressed block past the frame's end";
            for (uint64_t i = 0; i < n; i++) d->win[(d->pos + i) & d->mask] = pl[bpos + i];
            bpos += (size_t)n; d->pos += n; d->bremain -= n;
            if (!d->bremain && (d->bsize & 1)) d->odd = 1;
            continue;
        }
        int s = huff_lzx(&d->hmain, &b);
        if (s < 0) return "an LZX main tree code no symbol has";
        if (s < 256) {
            d->win[d->pos & d->mask] = (uint8_t)s; d->pos++; d->bremain--; lit++;
        } else {
            uint32_t m = (uint32_t)s - 256, lh = m & 7, slot = m >> 3, len = lh + 2, ls = 0, foot = 0, off, eb = 0;
            if (lh == 7) { int t = huff_lzx(&d->hlen, &b); if (t < 0) return "an LZX length tree code no symbol has"; ls = (uint32_t)t; len += ls; }
            if (slot >= 3) {
                eb = lzx_extra[slot];
                if (d->btype == 2 && eb >= 3) {
                    uint32_t hi = eb > 3 ? lbr_get(&b, (int)eb - 3) : 0;
                    int a = huff_lzx(&d->hal, &b);
                    if (a < 0) return "an LZX aligned offset code no symbol has";
                    foot = hi << 3 | (uint32_t)a;
                } else foot = lbr_get(&b, (int)eb);
                off = d->base[slot] + foot - 2;
                d->R[2] = d->R[1]; d->R[1] = d->R[0]; d->R[0] = off;
            } else if (slot == 0) off = d->R[0];
            else if (slot == 1) { off = d->R[1]; d->R[1] = d->R[0]; d->R[0] = off; }
            else { off = d->R[2]; d->R[2] = d->R[0]; d->R[0] = off; }
            if (len > d->bremain || len > d->total - d->pos) return "an LZX match past its block or its folder";
            if (off == 0 || off > d->pos || off > d->wsize) return "an LZX match before the folder's start or past the window";
            if (seg) { buf_v(seg, lit); buf_v(seg, m); if (lh == 7) buf_u8(seg, ls); if (eb) buf_v(seg, foot); lit = 0; }
            for (uint32_t i = 0; i < len; i++) d->win[(d->pos + i) & d->mask] = d->win[(d->pos + i - off) & d->mask];
            d->pos += len; d->bremain -= len;
        }
        if (!lbr_ok(&b)) return "LZX data past the frame's end";
    }
    uint32_t pv = 0;
    size_t usedb;
    if (bytemode) usedb = bpos;
    else {
        uint64_t used = lbr_used(&b);
        int pad = lbr_pad(&b, 0);
        pv = lbr_get(&b, pad);
        if (!lbr_ok(&b)) return "LZX data past the frame's end";
        usedb = (size_t)((used + (uint64_t)pad) / 8);
    }
    if (usedb > pn) return "LZX data past the frame's end";
    if (seg) { buf_v(seg, lit); buf_v(seg, pv); buf_v(seg, pn - usedb); buf_put(seg, pl + usedb, pn - usedb); }
    return NULL;
}

/* the frame [fstart, fstart+n) as the window holds it (the translated bytes) */
static void lzxd_copy(const lzxd *d, uint64_t fstart, uint32_t n, uint8_t *o)
{
    for (uint32_t i = 0; i < n; i++) o[i] = d->win[(fstart + i) & d->mask];
}

/* --- the token encoder: one frame from its segment, the trees section, and the frame's translated bytes --- */

typedef struct lzxe {
    uint32_t nps, nmain;
    int e8flag; uint32_t e8size;
    size_t nb, cap, parsed;           /* the block table, from the trees section parsed so far */
    uint64_t *bstart; uint32_t *bsize, *boff; uint8_t *btype;
    size_t lenat;                     /* L holds the lengths after blocks [0, lenat) */
    lzxlens L;
    uint16_t cmain[LZX_MAX_MAIN], clen[LZX_NLEN], cal[8];
} lzxe;

static void lzxe_init(lzxe *e, uint32_t wbits, int e8flag, uint32_t e8size)
{
    memset(e, 0, sizeof *e);
    e->nps = lzx_slots(wbits); e->nmain = 256 + 8 * e->nps; e->e8flag = e8flag; e->e8size = e8size;
}
static void lzxe_free(lzxe *e) { free(e->bstart); free(e->bsize); free(e->boff); free(e->btype); memset(e, 0, sizeof *e); }
static int lzxe_prev_odd(const lzxe *e, size_t j) { return j > 0 && e->btype[j - 1] == 3 && (e->bsize[j - 1] & 1); }

static int lzxe_parse(lzxe *e, const uint8_t *trees, size_t n)
{
    while (e->parsed < n) {
        cur c = { trees, n, e->parsed, 0 };
        int t; uint32_t sz;
        if (lzx_entry(&c, e->nps, lzxe_prev_odd(e, e->nb), &t, &sz, NULL, NULL)) return -1;
        if (e->nb == e->cap) {
            size_t nc = e->cap ? e->cap * 2 : 64;
            uint64_t *a = realloc(e->bstart, nc * sizeof *a);
            if (a) e->bstart = a;
            uint32_t *b1 = realloc(e->bsize, nc * sizeof *b1);
            if (b1) e->bsize = b1;
            uint32_t *b2 = realloc(e->boff, nc * sizeof *b2);
            if (b2) e->boff = b2;
            uint8_t *b3 = realloc(e->btype, nc);
            if (b3) e->btype = b3;
            if (!a || !b1 || !b2 || !b3) return -1;
            e->cap = nc;
        }
        e->bstart[e->nb] = e->nb ? e->bstart[e->nb - 1] + e->bsize[e->nb - 1] : 0;
        e->bsize[e->nb] = sz; e->boff[e->nb] = (uint32_t)e->parsed; e->btype[e->nb] = (uint8_t)t;
        e->nb++;
        e->parsed = c.i;
    }
    return 0;
}

/* L made the lengths after blocks [0, target) */
static int lzxe_lens_to(lzxe *e, const uint8_t *trees, size_t n, size_t target)
{
    if (target > e->nb) return -1;
    if (target < e->lenat) { memset(&e->L, 0, sizeof e->L); e->lenat = 0; }
    while (e->lenat < target) {
        cur c = { trees, n, e->boff[e->lenat], 0 };
        int t; uint32_t sz;
        if (lzx_entry(&c, e->nps, lzxe_prev_odd(e, e->lenat), &t, &sz, &e->L, NULL)) return -1;
        e->lenat++;
    }
    return 0;
}

static void lzxe_codes(lzxe *e)
{
    huff_codes(e->L.main, (int)e->nmain, e->cmain); huff_codes(e->L.len, LZX_NLEN, e->clen); huff_codes(e->L.al, 8, e->cal);
}

static int lzxe_frame(lzxe *e, const uint8_t *trees, size_t ntrees, uint64_t fstart, uint32_t fsize, uint64_t total,
                      const uint8_t *seg, size_t segn, const uint8_t *tf, buf *out)
{
    if (lzxe_parse(e, trees, ntrees)) return -1;
    cur c = { seg, segn, 0, 0 };
    const uint64_t d = cur_v(&c), fend = fstart + fsize;
    if (c.bad || d > fsize || fend > total) return -1;
    uint64_t pos = fstart + d;
    /* where the frame starts: inside block j, or at the boundary before block `next` */
    size_t lo = 0, hi = e->nb, j = SIZE_MAX, next = 0;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (e->bstart[mid] <= pos) lo = mid + 1; else hi = mid; }
    int inblock = 0;
    if (lo > 0) {
        size_t k = lo - 1;
        if (e->bstart[k] == pos) next = k;
        else if (pos < e->bstart[k] + e->bsize[k]) { inblock = 1; j = k; }
        else next = k + 1;
    } else if (pos != 0) return -1;
    if (!inblock && next > 0 && e->bstart[next - 1] + e->bsize[next - 1] != pos) return -1;
    if (lzxe_lens_to(e, trees, ntrees, inblock ? j + 1 : next)) return -1;
    int type = inblock ? e->btype[j] : 0, bytemode = inblock && type == 3;
    uint64_t bremain = inblock ? e->bstart[j] + e->bsize[j] - pos : 0;
    if (inblock && type != 3) lzxe_codes(e);
    lbw w = { out, 0, 0 };
    if (pos == 0) { lbw_put(&w, 1, (uint32_t)e->e8flag); if (e->e8flag) { lbw_put(&w, 16, e->e8size >> 16); lbw_put(&w, 16, e->e8size & 0xFFFF); } }
    uint64_t L = cur_v(&c);
    while (pos < fend) {
        if (bremain == 0) {
            size_t nx = inblock ? j + 1 : next;
            if (nx >= e->nb || e->lenat != nx) return -1;
            cur ec = { trees, ntrees, e->boff[nx], 0 };
            uint32_t sz;
            if (lzx_entry(&ec, e->nps, lzxe_prev_odd(e, nx), &type, &sz, &e->L, &w)) return -1;
            e->lenat = nx + 1;
            j = nx; inblock = 1; bremain = sz; bytemode = type == 3;
            if (type != 3) lzxe_codes(e);
            continue;
        }
        if (type == 3) {
            uint64_t n = min64(bremain, fend - pos);
            if (w.n) return -1;
            buf_put(out, tf + (pos - fstart), (size_t)n);
            pos += n; bremain -= n;
            continue;
        }
        if (L) {
            uint8_t ch = tf[pos - fstart];
            if (!e->L.main[ch]) return -1;
            lbw_put(&w, e->L.main[ch], e->cmain[ch]);
            pos++; bremain--; L--;
            continue;
        }
        const uint64_t m = cur_v(&c);
        if (c.bad || m >= 8u * e->nps) return -1;
        uint32_t lh = (uint32_t)m & 7, slot = (uint32_t)m >> 3, len = lh + 2;
        if (!e->L.main[256 + m]) return -1;
        lbw_put(&w, e->L.main[256 + m], e->cmain[256 + m]);
        if (lh == 7) {
            unsigned ls = cur_u8(&c);
            if (c.bad || ls >= LZX_NLEN || !e->L.len[ls]) return -1;
            lbw_put(&w, e->L.len[ls], e->clen[ls]);
            len += ls;
        }
        if (slot >= 3 && lzx_extra[slot]) {
            const uint32_t eb = lzx_extra[slot];
            const uint64_t foot = cur_v(&c);
            if (c.bad || (foot >> eb)) return -1;
            if (type == 2 && eb >= 3) {
                if (eb > 3) lbw_put(&w, (int)eb - 3, (uint32_t)(foot >> 3));
                if (!e->L.al[foot & 7]) return -1;
                lbw_put(&w, e->L.al[foot & 7], e->cal[foot & 7]);
            } else lbw_put(&w, (int)eb, (uint32_t)foot);
        }
        if (len > bremain || len > total - pos) return -1;
        pos += len; bremain -= len;
        L = cur_v(&c);
    }
    const uint64_t pv = cur_v(&c);
    if (c.bad || L) return -1;
    if (bytemode || !w.n) { if (pv) return -1; }
    else { int pad = 16 - w.n; if (pv >> pad) return -1; lbw_put(&w, pad, (uint32_t)pv); }
    const uint64_t tn = cur_v(&c);
    const uint8_t *tail = cur_take(&c, tn);
    if (c.bad || c.i != c.n) return -1;
    buf_put(out, tail, (size_t)tn);
    return out->oom ? -1 : 0;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the MAKECAB 1.00 compressor as a chain over a cabinet's reproduced folders                                           */

typedef struct chain { LzxMakecab *m; uint32_t wbits, second; int live; } chain;

static void chain_free(chain *ch) { LzxMakecabFree(ch->m); memset(ch, 0, sizeof *ch); }

/* the next folder of the chain: MAKECAB's compressor reset (the same window), or made anew for another window (its
 * statistics carried), with its work bounded; `variant` (LZXMK_VARIANT_*) is a new compressor's, one chain's only */
static int chain_start(chain *ch, uint32_t wbits, uint32_t second, uint64_t usize, int variant, uint32_t work)
{
    int r;
    if (!ch->m) { ch->m = LzxMakecabNew(wbits, second); r = ch->m ? LzxMakecabVariant(ch->m, variant) : LZXMK_ERROR; }
    else if (ch->wbits == wbits && ch->second == second) r = LzxMakecabNextFolder(ch->m);
    else r = LzxMakecabNextFolderWindow(ch->m, wbits, second);
    ch->wbits = wbits; ch->second = second;
    if (r != LZXMK_OK) { ch->live = 0; return -1; }
    LzxMakecabLimit(ch->m, LzxMakecabSteps(ch->m) + (uint64_t)work * usize + (1u << 20));
    ch->live = 1;
    return 0;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the record's index                                                                                                   */

typedef struct eblk { uint64_t at, uoff, seg_at, at2; uint32_t seg_n, cbData, cbUncomp, csum, res, tail, cb1, csum2, res2; uint8_t mode, mode2; } eblk;   /* res: offset in the index, UINT32_MAX: zeros; tail: an MSZIP payload's bytes after its stream */
typedef struct efold {
    uint8_t method, wbits, e8flag, flags, variant;   /* variant: (version 8) a M_LZX_FRESH folder's compressor */
    uint8_t level;                                   /* (version 14) a M_QTM folder's Quantum level */
    uint32_t e8size, second;
    uint64_t coff, end, first, nblocks, usize, ustart, pay_at, trees_at, trees_n;
} efold;
typedef struct piece { uint64_t at, n, from; uint64_t blk; } piece;   /* blk: UINT64_MAX for content bytes at `from`; else
                                                                       (version 8) from is 1 for a split frame's second CFDATA */
typedef struct eidx {
    uint64_t size, headlen, csize, nb, recsize;
    uint32_t resD, nfolders;
    int set;                   /* (version 8) a joined set's index: folders in parts, frames split over two cabinets */
    int l8;                    /* (version 8) layout CAB/8: a set's, or folders made by a compressor started anew (method 7);
                                  2 (version 14) layout CAB/14: Quantum folders made again (method 8) too */
    efold *f; eblk *b; piece *pc; size_t npc;
    uint8_t *ix; size_t ixn;
    uint64_t *pk, *pco; uint8_t *psp; size_t pcap;   /* (version 8, while parsing) a folder's parts */
} eidx;

static void eidx_free(eidx *X) { free(X->f); free(X->b); free(X->pc); free(X->ix); free(X->pk); free(X->pco); free(X->psp); memset(X, 0, sizeof *X); }

static int pc_cmp(const void *a, const void *b) { const piece *x = a, *y = b; return x->at < y->at ? -1 : x->at > y->at; }

/* The index as the encoder reads it, checked whole: every block, folder and the layout of the cabinet (runs disjoint,
 * the rest the content's head, the content exactly as long as the head and the folders). ix is taken over. */
static int eidx_parse(eidx *X, uint8_t *ix, size_t ixn, uint64_t recsize, uint64_t content_size, int l8, int set, char *err, size_t errlen)
{
    memset(X, 0, sizeof *X);
    X->ix = ix; X->ixn = ixn; X->recsize = recsize; X->set = set; X->l8 = l8 == 2 ? 2 : (l8 || set);
    int cv = -1;   /* the compressor variant the reproduced folders carry on with (one at a time) */
    cur c = { ix, ixn, 0, 0 };
    X->size = cur_v(&c); X->headlen = cur_v(&c);
    uint64_t resD = cur_v(&c), nf = cur_v(&c);
    if (c.bad || resD > 255 || nf > 65535) return fail(err, errlen, "the CAB record's index does not read");
    X->resD = (uint32_t)resD; X->nfolders = (uint32_t)nf;
    X->f = calloc(nf ? (size_t)nf : 1, sizeof *X->f);
    if (!X->f) return fail(err, errlen, "out of memory");
    uint64_t total = 0;
    size_t bcap = 0;
    uint64_t ustart = X->headlen, payend = recsize - 24;
    for (uint32_t i = 0; i < X->nfolders; i++) {
        efold *F = &X->f[i];
        F->method = (uint8_t)cur_u8(&c); F->flags = (uint8_t)cur_u8(&c);
        F->coff = cur_v(&c); F->nblocks = cur_v(&c); F->usize = cur_v(&c);
        if (c.bad || F->method > (X->l8 == 2 ? 8 : X->l8 ? 7 : 6) || (F->flags & ~31u) || F->nblocks > (set ? CAB_MAX_BLOCKS : 65535u) || total + F->nblocks > CAB_MAX_BLOCKS
            || F->usize > (uint64_t)F->nblocks * CAB_FRAME || (set && F->method == M_KEPT))
            return fail(err, errlen, "the CAB record's folder %u does not read", i);
        if (total + F->nblocks > bcap) {
            size_t nc = bcap ? bcap : 64;
            while (nc < total + F->nblocks) nc *= 2;
            eblk *q = realloc(X->b, nc * sizeof *q);
            if (!q) return fail(err, errlen, "out of memory");
            X->b = q; bcap = nc;
        }
        F->first = total;
        eblk *B = X->b + total;
        memset(B, 0, (size_t)F->nblocks * sizeof *B);
        total += F->nblocks;
        /* (version 8) its parts: part 0 starts at coff with block 0; part p at pco[p] with block pk[p], or with that block's
         * second CFDATA when psp[p] (its first is part p-1's last); every part holds one CFDATA at least */
        uint64_t np = 1;
        if (set) {
            np = cur_v(&c);
            /* (every part after the first takes 3 bytes of the index at least: a count past that is refused before anything
             * is allocated for it) */
            if (c.bad || np < 1 || np > 2 * F->nblocks + 1 || np > c.n - c.i + 1 || (!F->nblocks && np != 1)) return fail(err, errlen, "the CAB record's folder %u's parts do not read", i);
            if (np > X->pcap) {
                uint64_t *a = realloc(X->pk, np * sizeof *a), *b2 = a ? realloc(X->pco, np * sizeof *b2) : NULL;
                if (a) X->pk = a;
                if (b2) X->pco = b2;
                uint8_t *s2 = a && b2 ? realloc(X->psp, (size_t)np) : NULL;
                if (!s2) return fail(err, errlen, "out of memory");
                X->psp = s2; X->pcap = (size_t)np;
            }
            X->pk[0] = 0; X->pco[0] = F->coff; X->psp[0] = 0;
            uint64_t start = 0;
            for (uint64_t p = 1; p < np && !c.bad; p++) {
                X->pco[p] = cur_v(&c); X->pk[p] = cur_v(&c); X->psp[p] = (uint8_t)cur_u8(&c);
                if (c.bad || X->psp[p] > 1 || X->pk[p] < start || X->pk[p] >= F->nblocks || X->psp[p - 1] + (X->pk[p] - start) + X->psp[p] < 1) { c.bad = 1; break; }
                if (X->psp[p]) {
                    eblk *Q = &B[X->pk[p]];
                    uint64_t v = cur_v(&c);
                    if (v > 65535) c.bad = 1;
                    Q->cb1 = (uint32_t)v; Q->at2 = 1;   /* (its place below) */
                    Q->mode2 = (uint8_t)cur_u8(&c);
                    if (Q->mode2 > 3) c.bad = 1;
                    if (Q->mode2 == CS_STORED) { const uint8_t *q = cur_take(&c, 4); Q->csum2 = q ? le32(q) : 0; }
                    if (F->flags & FF_ZERO_RESERVE) Q->res2 = UINT32_MAX;
                    else { Q->res2 = (uint32_t)c.i; cur_take(&c, X->resD); }
                }
                start = X->pk[p] + X->psp[p];
            }
            if (c.bad || (F->nblocks && X->psp[np - 1] + (F->nblocks - start) < 1)) return fail(err, errlen, "the CAB record's folder %u's parts do not read", i);
        }
        uint64_t sum = 0;
        for (uint64_t k = 0; k < F->nblocks; k++) {
            uint64_t v;
            if (!(F->flags & FF_STD_SIZES)) v = cur_v(&c);
            else if (k + 1 < F->nblocks) v = CAB_FRAME;
            else v = F->usize > k * (uint64_t)CAB_FRAME ? F->usize - k * (uint64_t)CAB_FRAME : 0;
            if (v > CAB_FRAME) { c.bad = 1; v = 0; }
            B[k].cbUncomp = (uint32_t)v;
            if ((B[k].cbUncomp == 0 && F->method != M_KEPT) || B[k].cbUncomp > CAB_FRAME) c.bad = 1;
            B[k].uoff = sum; sum += B[k].cbUncomp;
        }
        if (c.bad || sum != F->usize) return fail(err, errlen, "the CAB record's folder %u has inconsistent sizes", i);
        for (uint64_t k = 0; k < F->nblocks; k++) {
            if (F->flags & FF_DATA_IS_UNCOMP) B[k].cbData = B[k].cbUncomp;
            else { uint64_t v = cur_v(&c); if (v > (B[k].at2 ? 2u * 65535u : 65535u)) c.bad = 1; B[k].cbData = (uint32_t)v; }
            if (B[k].at2 && (B[k].cb1 > B[k].cbData || B[k].cbData - B[k].cb1 > 65535)) c.bad = 1;
        }
        for (uint64_t k = 0; k < F->nblocks; k++) {
            if (F->flags & FF_ALL_COMPUTED) B[k].mode = CS_COMPUTED;
            else if (F->flags & FF_ALL_ZERO) B[k].mode = CS_ZERO;
            else { B[k].mode = (uint8_t)cur_u8(&c); if (B[k].mode > 3) c.bad = 1; if (B[k].mode == CS_STORED) { const uint8_t *p = cur_take(&c, 4); B[k].csum = p ? le32(p) : 0; } }
        }
        for (uint64_t k = 0; k < F->nblocks; k++) {
            if (F->flags & FF_ZERO_RESERVE) B[k].res = UINT32_MAX;
            else { B[k].res = (uint32_t)c.i; cur_take(&c, X->resD); }
        }
        if (F->method == M_STORED && !(F->flags & FF_DATA_IS_UNCOMP)) c.bad = 1;
        if (F->method == M_MSZIP || F->method == M_LZX_TOKENS) {
            uint64_t at = F->pay_at = cur_v(&c);
            for (uint64_t k = 0; k < F->nblocks; k++) {
                uint64_t n = cur_v(&c);
                if (n > CAB_MAX_INDEX || at < 8 || at > payend || n > payend - at) c.bad = 1;
                B[k].seg_at = at; B[k].seg_n = (uint32_t)n; at += n;
                if (F->method == M_MSZIP) {
                    /* a unit (deflate.h): its kind byte, then at least its tail; the payload holds 'CK' before the stream */
                    uint64_t t = cur_v(&c);
                    if (B[k].cbData < 3 || t > B[k].cbData - 3 || n < 1 + t) c.bad = 1;
                    B[k].tail = (uint32_t)t;
                }
            }
        }
        if (F->method == M_KEPT && (F->flags & (FF_STD_SIZES | FF_DATA_IS_UNCOMP))) c.bad = 1;
        if (F->method == M_RAW || F->method == M_KEPT) {
            /* the payloads, back to back from pay_at */
            uint64_t at = F->pay_at = cur_v(&c);
            if (F->flags & FF_DATA_IS_UNCOMP) c.bad = 1;
            for (uint64_t k = 0; k < F->nblocks; k++) {
                if (at < 8 || at > payend || B[k].cbData > payend - at) { c.bad = 1; break; }
                B[k].seg_at = at; B[k].seg_n = B[k].cbData; at += B[k].cbData;
            }
        }
        if (F->method == M_LZX_SAME || F->method == M_LZX_ITSS || F->method == M_LZX_TOKENS || F->method == M_LZX_FRESH) {
            F->wbits = (uint8_t)cur_u8(&c);
            if (F->wbits < 15 || F->wbits > 21) c.bad = 1;
            for (uint64_t k = 0; k + 1 < F->nblocks; k++) if (B[k].cbUncomp != CAB_FRAME) c.bad = 1;
        }
        if (F->method == M_LZX_SAME || F->method == M_LZX_ITSS || F->method == M_LZX_FRESH) {
            /* (the reproduced folders carry one compressor on: all of one variant, or (version 8) the variant of the
             * folder made anew before them) */
            uint64_t e8 = cur_v(&c), sp = cur_v(&c);
            if (e8 > UINT32_MAX || sp > (1u << 20)) c.bad = 1;
            F->e8size = (uint32_t)e8; F->second = (uint32_t)sp;
            if (F->method == M_LZX_FRESH) { F->variant = (uint8_t)cur_u8(&c); if (F->variant > 1) c.bad = 1; cv = F->variant; }
            else {
                const int v = F->method == M_LZX_ITSS;
                if (cv >= 0 && cv != v) c.bad = 1;
                cv = v; F->variant = (uint8_t)v;
            }
        }
        if (F->method == M_QTM) {   /* (version 14) the folder's window and level: Quantum made again (qtmenc.h) */
            F->wbits = (uint8_t)cur_u8(&c); F->level = (uint8_t)cur_u8(&c);
            if (F->wbits < 10 || F->wbits > 21 || !qtmenc_level_known(F->level) || (F->flags & FF_DATA_IS_UNCOMP)) c.bad = 1;
            for (uint64_t k = 0; k + 1 < F->nblocks; k++) if (B[k].cbUncomp != CAB_FRAME) c.bad = 1;
        }
        if (F->method == M_LZX_TOKENS) {
            F->e8flag = (uint8_t)cur_u8(&c);
            uint64_t e8 = cur_v(&c);
            F->trees_at = cur_v(&c); F->trees_n = cur_v(&c);
            if (F->e8flag > 1 || e8 > UINT32_MAX || F->trees_n > CAB_MAX_INDEX || F->trees_at < 8 || F->trees_at > payend || F->trees_n > payend - F->trees_at) c.bad = 1;
            F->e8size = (uint32_t)e8;
        }
        if (c.bad) return fail(err, errlen, "the CAB record's folder %u does not read", i);
        if (set) {
            for (uint64_t p = 0; p < np; p++) {
                uint64_t at = X->pco[p], k = X->pk[p];
                const uint64_t to = p + 1 < np ? X->pk[p + 1] : F->nblocks;
                if (X->psp[p]) { B[k].at2 = at; at += 8 + X->resD + (B[k].cbData - B[k].cb1); k++; }
                for (; k < to; k++) { B[k].at = at; at += 8 + X->resD + B[k].cbData; }
                if (p + 1 < np && X->psp[p + 1]) { B[to].at = at; at += 8 + X->resD + B[to].cb1; }
                if (F->nblocks && (X->pco[p] > X->size || at > X->size)) return fail(err, errlen, "the CAB record's folder %u is past the set's end", i);
            }
            F->end = 0;   /* (a set's folder has no one run) */
        } else {
            uint64_t run = 0;
            for (uint64_t k = 0; k < F->nblocks; k++) { B[k].at = F->coff + run; run += 8 + X->resD + B[k].cbData; }
            F->end = F->coff + run;
            if (F->nblocks && (F->coff > X->size || run > X->size - F->coff)) return fail(err, errlen, "the CAB record's folder %u is past the cabinet's end", i);
        }
        if (F->method == M_KEPT) F->usize = 0;   /* (version 6: its blocks' sizes summed, but none of it is content) */
        F->ustart = ustart; ustart += F->usize;
    }
    if (c.i != c.n) return fail(err, errlen, "the CAB record's index has bytes after its end");
    X->nb = total;
    X->csize = ustart;
    if (content_size != UINT64_MAX && X->csize != content_size) return fail(err, errlen, "the CAB content is %llu bytes, its record says %llu", (unsigned long long)content_size, (unsigned long long)X->csize);
    /* the layout: the blocks where the runs are, the content's head everywhere else */
    X->pc = malloc(((size_t)total * (set ? 4 : 1) + X->nfolders + 2) * sizeof *X->pc);
    if (!X->pc) return fail(err, errlen, "out of memory");
    size_t np = 0;
    for (uint32_t i = 0; i < X->nfolders; i++)
        for (uint64_t k = 0; k < X->f[i].nblocks; k++) {
            const eblk *B = &X->b[X->f[i].first + k];
            X->pc[np].at = B->at; X->pc[np].n = 8 + X->resD + (B->at2 ? B->cb1 : B->cbData); X->pc[np].blk = X->f[i].first + k; X->pc[np].from = 0; np++;
            if (B->at2) { X->pc[np].at = B->at2; X->pc[np].n = 8 + X->resD + B->cbData - B->cb1; X->pc[np].blk = X->f[i].first + k; X->pc[np].from = 1; np++; }
        }
    qsort(X->pc, np, sizeof *X->pc, pc_cmp);
    size_t nb0 = np;
    uint64_t at = 0, from = 0;
    for (size_t q = 0; q < nb0; q++) {
        if (X->pc[q].at < at) return fail(err, errlen, "the CAB record's blocks overlap");
        if (X->pc[q].at > at) { X->pc[np].at = at; X->pc[np].n = X->pc[q].at - at; X->pc[np].from = from; X->pc[np].blk = UINT64_MAX; from += X->pc[np].n; np++; }
        at = X->pc[q].at + X->pc[q].n;
    }
    if (at > X->size) return fail(err, errlen, "the CAB record's blocks are past the cabinet's end");
    if (at < X->size) { X->pc[np].at = at; X->pc[np].n = X->size - at; X->pc[np].from = from; X->pc[np].blk = UINT64_MAX; from += X->pc[np].n; np++; }
    if (from != X->headlen) return fail(err, errlen, "the CAB record's head is %llu bytes, its layout %llu", (unsigned long long)X->headlen, (unsigned long long)from);
    qsort(X->pc, np, sizeof *X->pc, pc_cmp);
    X->npc = np;
    return VG_OK;
}

/* the record's footer, then its index read and parsed */
static int eidx_read(eidx *X, const vg_reader *record, uint64_t content_size, int allow_set, char *err, size_t errlen)
{
    uint8_t ft[24], mg[8];
    memset(X, 0, sizeof *X);
    if (record->size < 32 || rread(record, 0, mg, 8) || rread(record, record->size - 24, ft, 24)) return fail(err, errlen, "not a CAB record (version 1)");
    /* layout CAB/6: VGCABRC2 ... VGCABIX2; (version 8) layout CAB/8: VGCABRC3 (a set) or VGCABRC2 (one cabinet) ... VGCABIX3 */
    const int lead2 = memcmp(mg, REC_MAGIC, 8) == 0, lead3 = memcmp(mg, REC_MAGIC3, 8) == 0;
    /* (version 14: allow_set 2) layout CAB/14: VGCABRC2 or VGCABRC3 ... VGCABIX4 */
    const int l14 = allow_set >= 2 && (lead2 || lead3) && memcmp(ft + 16, IDX_MAGIC4, 8) == 0;
    const int l8 = l14 ? 2 : allow_set && (lead2 || lead3) && memcmp(ft + 16, IDX_MAGIC3, 8) == 0, set = l8 && lead3;
    if (!l8 && !(lead2 && memcmp(ft + 16, IDX_MAGIC, 8) == 0)) return fail(err, errlen, "not a CAB record (version 1)");
    uint64_t at = (uint64_t)le32(ft) | (uint64_t)le32(ft + 4) << 32, n = (uint64_t)le32(ft + 8) | (uint64_t)le32(ft + 12) << 32;
    if (n > CAB_MAX_INDEX || at < 8 || at > record->size - 24 || n != record->size - 24 - at) return fail(err, errlen, "the CAB record's index is out of place");
    uint8_t *ix = malloc(n ? (size_t)n : 1);
    if (!ix) return fail(err, errlen, "out of memory");
    if (rread(record, at, ix, (size_t)n)) { free(ix); return fail(err, errlen, "the CAB record's index does not read"); }
    if (eidx_parse(X, ix, (size_t)n, record->size, content_size, l8, set, err, errlen)) { eidx_free(X); return VG_ERR; }
    return VG_OK;
}

/* ------------------------------------------------------------------------------------------------------------------ */
/* the encoder                                                                                                          */

typedef struct enc {
    const vg_reader *content, *record;
    eidx X;
    uint8_t *blk; size_t blkn; uint64_t blk_g;    /* the last block built (its whole CFDATA bytes) */
    buf tmp, seg;
    uint8_t frame[CAB_FRAME];
    /* an LZX token folder's trees and the token encoder over them */
    uint32_t lz_f; int lz_have; lzxe lz; uint8_t *trees;
    /* the reproduced folders: the chain, where it is, and the frames it made */
    chain ch; int64_t ch_f; uint64_t ch_fed, ch_made; int ch_flushed;
    uint8_t **fr; uint32_t *frn; uint64_t kept, lo;
    vgu_cursor *uc;                                /* MSZIP blocks: their units */
    uint8_t *pbuf; uint64_t pb_g; int pb_p;        /* (version 8) one CFDATA of a split frame, built: its frame and which */
    uint32_t work;                                 /* the LZX family's work bound: steps a byte (CAB_WORK; version 12 CAB_WORK12) */
    qtmenc *qe; int64_t qe_f; uint64_t qe_made;    /* (version 14) the Quantum compressor: its folder, frames it made */
} enc;

static void enc_close(void *p)
{
    enc *E = p;
    if (!E) return;
    if (E->fr) { for (uint64_t g = 0; g < E->X.nb; g++) free(E->fr[g]); }
    free(E->fr); free(E->frn); chain_free(&E->ch); qtmenc_free(E->qe);
    lzxe_free(&E->lz); free(E->trees);
    buf_free(&E->tmp); buf_free(&E->seg); free(E->blk); free(E->pbuf);
    vgu_cursor_free(E->uc);
    eidx_free(&E->X);
    free(E);
}

typedef struct esink { enc *E; int bad; } esink;
static int enc_sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un)
{
    esink *S = arg; enc *E = S->E;
    const efold *F = &E->X.f[E->ch_f];
    if (E->ch_made >= F->nblocks || un != E->X.b[F->first + E->ch_made].cbUncomp) { S->bad = 1; return 1; }
    uint64_t g = F->first + E->ch_made++;
    uint8_t *q = malloc(n ? n : 1);
    if (!q) { S->bad = 1; return 1; }
    memcpy(q, p, n);
    free(E->fr[g]); E->fr[g] = q; E->frn[g] = n; E->kept += n;
    if (g < E->lo) E->lo = g;
    return 0;
}

/* frame g of a reproduced folder: kept, or made by running the chain forward (from its start when it is behind) */
static int enc_frame(enc *E, uint32_t f, uint64_t g, char *err, size_t errlen)
{
    if (!E->fr) {
        E->fr = calloc((size_t)E->X.nb, sizeof *E->fr); E->frn = calloc((size_t)E->X.nb, sizeof *E->frn);
        if (!E->fr || !E->frn) return fail(err, errlen, "out of memory");
        E->ch_f = -1; E->lo = UINT64_MAX;
    }
    if (E->fr[g]) return VG_OK;
    const efold *F = &E->X.f[f];
    int behind = E->ch_f > (int64_t)f || (E->ch_f == (int64_t)f && E->ch_made > g - F->first);
    if (behind) {
        /* (the chain starts over: the frames kept are dropped first, so the ones it makes on its way to g are the ones
         * kept; else a reader going backwards past the kept window, which keeps the oldest-indexed frames least, made
         * the chain start over for every frame: a 94 MB folder read backwards took hours. Only speed changes: the
         * frames, and so the bytes, are the same.) */
        chain_free(&E->ch); E->ch_f = -1; E->ch_flushed = 0;
        for (uint64_t q = 0; q < E->X.nb; q++) if (E->fr[q]) { free(E->fr[q]); E->fr[q] = NULL; }
        E->kept = 0; E->lo = UINT64_MAX;
    }
    while (!E->fr[g]) {
        if (E->ch_f < 0 || E->ch_flushed) {
            int64_t nf = E->ch_f + 1;
            /* (version 8) on from the last folder at or before f made by a compressor started anew, when the chain is
             * before it: nothing before that folder makes its frames */
            for (int64_t q = f; q > E->ch_f && q >= 0; q--) if (E->X.f[q].method == M_LZX_FRESH) { nf = q; break; }
            #define REPRO(m) ((m) == M_LZX_SAME || (m) == M_LZX_ITSS || (m) == M_LZX_FRESH)
            while (nf < (int64_t)E->X.nfolders && !REPRO(E->X.f[nf].method)) nf++;
            #undef REPRO
            if (nf >= (int64_t)E->X.nfolders || nf > (int64_t)f) return fail(err, errlen, "the MAKECAB chain does not reach folder %u", f);
            const efold *G = &E->X.f[nf];
            if (G->method == M_LZX_FRESH) chain_free(&E->ch);   /* (version 8) a compressor started anew */
            if (chain_start(&E->ch, G->wbits, G->second, G->usize, G->variant ? LZXMK_VARIANT_ITSS : LZXMK_VARIANT_MAKECAB, E->work))
                return fail(err, errlen, "the MAKECAB compressor does not start");
            E->ch_f = nf; E->ch_fed = 0; E->ch_made = 0; E->ch_flushed = 0;
            continue;
        }
        const efold *G = &E->X.f[E->ch_f];
        esink S = { E, 0 };
        int r;
        if (E->ch_fed < G->usize) {
            uint32_t n = (uint32_t)min64(CAB_FRAME, G->usize - E->ch_fed);
            if (rread(E->content, G->ustart + E->ch_fed, E->frame, n)) return fail(err, errlen, "the CAB content does not read");
            r = LzxMakecabCompress(E->ch.m, E->frame, n, G->e8size, 1, enc_sink, &S);
            E->ch_fed += n;
        } else {
            r = LzxMakecabFlush(E->ch.m, enc_sink, &S);
            E->ch_flushed = 1;
            if (r == LZXMK_OK && E->ch_made != G->nblocks) S.bad = 1;
        }
        if (r != LZXMK_OK || S.bad) { chain_free(&E->ch); E->ch_f = -1; return fail(err, errlen, "the MAKECAB compressor does not make folder %u again", (unsigned)(E->ch_f < 0 ? f : (uint32_t)E->ch_f)); }
        /* the kept frames bounded: the oldest go, never the one asked for */
        for (uint64_t q = E->lo; E->kept > CAB_KEEP && q < E->X.nb; q++)
            if (E->fr[q] && q != g) { E->kept -= E->frn[q]; free(E->fr[q]); E->fr[q] = NULL; E->lo = q + 1; }
    }
    return VG_OK;
}

/* (version 14) frame g of a Quantum folder made again: kept, or made by running the compressor forward over the folder (from
 * its start when it is behind: the coder's models and the match finder's chains run on from frame to frame) */
static int enc_qframe(enc *E, uint32_t f, uint64_t g, char *err, size_t errlen)
{
    if (!E->fr) {
        E->fr = calloc((size_t)E->X.nb, sizeof *E->fr); E->frn = calloc((size_t)E->X.nb, sizeof *E->frn);
        if (!E->fr || !E->frn) return fail(err, errlen, "out of memory");
        E->ch_f = -1; E->lo = UINT64_MAX;
    }
    if (E->fr[g]) return VG_OK;
    const efold *F = &E->X.f[f];
    const uint64_t k = g - F->first;
    if (!E->qe || E->qe_f != (int64_t)f || E->qe_made > k) {
        qtmenc_free(E->qe);
        E->qe = qtmenc_new(F->wbits, F->level);
        if (!E->qe) return fail(err, errlen, "out of memory");
        E->qe_f = f; E->qe_made = 0;
    }
    uint8_t *out = malloc(QTMENC_CAP);
    if (!out) return fail(err, errlen, "out of memory");
    while (E->qe_made <= k) {
        const eblk *B = &E->X.b[F->first + E->qe_made];
        if (rread(E->content, F->ustart + B->uoff, E->frame, B->cbUncomp)) { free(out); return fail(err, errlen, "the CAB content does not read"); }
        size_t n = qtmenc_frame(E->qe, E->frame, B->cbUncomp, out, QTMENC_CAP);
        if (n == (size_t)-1) { free(out); qtmenc_free(E->qe); E->qe = NULL; return fail(err, errlen, "the Quantum compressor does not make folder %u", f); }
        const uint64_t gq = F->first + E->qe_made++;
        uint8_t *q = malloc(n ? n : 1);
        if (!q) { free(out); return fail(err, errlen, "out of memory"); }
        memcpy(q, out, n);
        free(E->fr[gq]); E->fr[gq] = q; E->frn[gq] = (uint32_t)n; E->kept += n;
        if (gq < E->lo) E->lo = gq;
        /* the kept frames bounded: the oldest go, never the one asked for */
        for (uint64_t q2 = E->lo; E->kept > CAB_KEEP && q2 < E->X.nb; q2++)
            if (E->fr[q2] && q2 != g && q2 != gq) { E->kept -= E->frn[q2]; free(E->fr[q2]); E->fr[q2] = NULL; E->lo = q2 + 1; }
    }
    free(out);
    return E->fr[g] ? VG_OK : fail(err, errlen, "the Quantum compressor does not make folder %u", f);
}

/* block g's whole CFDATA bytes into E->blk */
static int enc_block(enc *E, uint64_t g, char *err, size_t errlen)
{
    if (E->blk_g == g) return VG_OK;
    E->blk_g = UINT64_MAX;
    const eidx *X = &E->X;
    uint32_t f = 0;
    { uint32_t lo = 0, hi = X->nfolders; while (lo < hi) { uint32_t mid = (lo + hi) / 2; if (X->f[mid].first + X->f[mid].nblocks <= g) lo = mid + 1; else hi = mid; } f = lo; }
    if (f >= X->nfolders) return fail(err, errlen, "no such block");
    const efold *F = &X->f[f];
    const eblk *B = &X->b[g];
    const uint64_t k = g - F->first;
    uint8_t *pl = E->blk + 8 + X->resD;
    E->tmp.n = 0;
    switch (F->method) {
    case M_STORED:
        if (rread(E->content, F->ustart + B->uoff, pl, B->cbUncomp)) return fail(err, errlen, "the CAB content does not read");
        break;
    case M_MSZIP: {
        /* 'CK', then the block's unit: its stream may reach back into the folder's bytes before it */
        vgu_unit u = { B->seg_at, B->seg_at + B->seg_n, F->ustart + B->uoff, B->cbUncomp, B->uoff < CAB_FRAME ? B->uoff : CAB_FRAME,
                       B->cbData - 2, B->cbData - 2 - B->tail, NULL, 0 };
        {
            /* (version 11's units) an MSZIP unit of body version 2 warms up from up to VGU_MS_WARM_MAX blocks before it */
            uint8_t kv[2];
            if (B->seg_n >= 2 && rread(E->record, B->seg_at, kv, 2) == 0 && kv[0] == VGU_MSZIP && kv[1] == 2)
                u.hist_n = B->uoff < (uint64_t)VGU_MS_WARM_MAX * CAB_FRAME ? B->uoff : (uint64_t)VGU_MS_WARM_MAX * CAB_FRAME;
        }
        char why[512];
        pl[0] = 'C'; pl[1] = 'K';
        if (vgu_cursor_open(E->uc, E->content, E->record, &u, why, sizeof why) || vgu_cursor_read(E->uc, 0, pl + 2, B->cbData - 2, why, sizeof why))
            return fail(err, errlen, "folder %u block %llu's MSZIP record does not encode: %s", f, (unsigned long long)k, why);
        break;
    }
    case M_RAW:
    case M_KEPT:
        if (rread(E->record, B->seg_at, pl, B->cbData)) return fail(err, errlen, "the CAB record does not read");
        break;
    case M_QTM:
        if (enc_qframe(E, f, g, err, errlen)) return VG_ERR;
        if (E->frn[g] != B->cbData) return fail(err, errlen, "folder %u block %llu: the Quantum frame is %u bytes, the record says %u", f, (unsigned long long)k, E->frn[g], B->cbData);
        memcpy(pl, E->fr[g], B->cbData);
        break;
    case M_LZX_SAME:
    case M_LZX_ITSS:
    case M_LZX_FRESH:
        if (enc_frame(E, f, g, err, errlen)) return VG_ERR;
        if (E->frn[g] != B->cbData) return fail(err, errlen, "folder %u block %llu: the MAKECAB frame is %u bytes, the record says %u", f, (unsigned long long)k, E->frn[g], B->cbData);
        memcpy(pl, E->fr[g], B->cbData);
        break;
    default:
        if (!E->lz_have || E->lz_f != f) {
            lzxe_free(&E->lz); free(E->trees); E->trees = NULL; E->lz_have = 0;
            E->trees = malloc(F->trees_n ? (size_t)F->trees_n : 1);
            if (!E->trees || rread(E->record, F->trees_at, E->trees, (size_t)F->trees_n)) return fail(err, errlen, "the CAB record's LZX trees do not read");
            lzxe_init(&E->lz, F->wbits, F->e8flag, F->e8size);
            E->lz_f = f; E->lz_have = 1;
        }
        E->seg.n = 0;
        if (!buf_room(&E->seg, B->seg_n) || rread(E->record, B->seg_at, E->seg.p, B->seg_n)) return fail(err, errlen, "the CAB record does not read");
        if (rread(E->content, F->ustart + B->uoff, E->frame, B->cbUncomp)) return fail(err, errlen, "the CAB content does not read");
        if (e8_applies(F->e8flag, F->e8size, k, B->cbUncomp)) e8_forward(E->frame, B->cbUncomp, B->uoff, F->e8size);
        if (lzxe_frame(&E->lz, E->trees, (size_t)F->trees_n, B->uoff, B->cbUncomp, F->usize, E->seg.p, B->seg_n, E->frame, &E->tmp) || E->tmp.n != B->cbData)
            return fail(err, errlen, "folder %u block %llu's LZX record does not encode", f, (unsigned long long)k);
        memcpy(pl, E->tmp.p, B->cbData);
        break;
    }
    assemble(E->blk, X->resD, B->res == UINT32_MAX ? NULL : X->ix + B->res, B->cbData, B->cbUncomp, B->mode, B->csum);
    E->blkn = 8 + X->resD + B->cbData; E->blk_g = g;
    return VG_OK;
}

/* (version 8) the CFDATA of split frame g's first (part 0) or second (part 1) cabinet into E->pbuf, from its frame in E->blk */
static void enc_part(enc *E, uint64_t g, int part)
{
    if (E->pb_g == g && E->pb_p == part) return;
    const eidx *X = &E->X;
    const eblk *B = &X->b[g];
    const uint8_t *pl = E->blk + 8 + X->resD;
    if (!part) {
        memcpy(E->pbuf + 8 + X->resD, pl, B->cb1);
        assemble(E->pbuf, X->resD, B->res == UINT32_MAX ? NULL : X->ix + B->res, B->cb1, 0, B->mode, B->csum);
    } else {
        memcpy(E->pbuf + 8 + X->resD, pl + B->cb1, B->cbData - B->cb1);
        assemble(E->pbuf, X->resD, B->res2 == UINT32_MAX ? NULL : X->ix + B->res2, B->cbData - B->cb1, B->cbUncomp, B->mode2, B->csum2);
    }
    E->pb_g = g; E->pb_p = part;
}

static void *cab_encoder_open_x(const vg_reader *content, const vg_reader *record, int allow_set, uint32_t work, char *err, size_t errlen)
{
    enc *E = calloc(1, sizeof *E);
    if (!E) { fail(err, errlen, "out of memory"); return NULL; }
    E->content = content; E->record = record; E->blk_g = UINT64_MAX; E->ch_f = -1; E->pb_g = UINT64_MAX; E->work = work;
    if (eidx_read(&E->X, record, content->size, allow_set, err, errlen)) { enc_close(E); return NULL; }
    E->blk = malloc(CAB_MAX_CFDATA2); E->pbuf = malloc(CAB_MAX_CFDATA);
    E->uc = vgu_cursor_new();
    if (!E->blk || !E->pbuf || !E->uc) { enc_close(E); fail(err, errlen, "out of memory"); return NULL; }
    /* every MSZIP unit's checks now (a family unit's zlib among them): a record this build cannot make is refused here */
    for (uint32_t i = 0; i < E->X.nfolders; i++) {
        const efold *F = &E->X.f[i];
        if (F->method != M_MSZIP) continue;
        for (uint64_t k = 0; k < F->nblocks; k++) {
            const eblk *B = &E->X.b[F->first + k];
            char why[512];
            if (vgu_check(E->uc, record, B->seg_at, B->seg_at + B->seg_n, why, sizeof why)) {
                fail(err, errlen, "folder %u block %llu: %s", i, (unsigned long long)k, why);
                enc_close(E);
                return NULL;
            }
        }
    }
    return E;
}

static int cab_encode(void *p, uint64_t at, void *bufp, size_t n, char *err, size_t errlen)
{
    enc *E = p;
    uint8_t *o = bufp;
    const eidx *X = &E->X;
    if (at > X->size || n > X->size - at) return fail(err, errlen, "past the cabinet's end");
    while (n) {
        size_t lo = 0, hi = X->npc;
        while (lo < hi) { size_t mid = (lo + hi) / 2; if (X->pc[mid].at + X->pc[mid].n <= at) lo = mid + 1; else hi = mid; }
        if (lo >= X->npc) return fail(err, errlen, "past the cabinet's layout");
        const piece *P = &X->pc[lo];
        uint64_t in = at - P->at;
        size_t take = (size_t)min64(n, P->n - in);
        if (P->blk == UINT64_MAX) {
            if (rread(E->content, P->from + in, o, take)) return fail(err, errlen, "the CAB content does not read");
        } else {
            if (enc_block(E, P->blk, err, errlen)) return VG_ERR;
            const uint8_t *src = E->blk;
            if (X->b[P->blk].at2) { enc_part(E, P->blk, (int)P->from); src = E->pbuf; }   /* (version 8) a split frame's */
            memcpy(o, src + in, take);
        }
        o += take; at += take; n -= take;
    }
    return VG_OK;
}

static uint64_t cab_encoded_size_x(const vg_reader *content, const vg_reader *record, int allow_set, char *err, size_t errlen)
{
    eidx X;
    if (eidx_read(&X, record, content->size, allow_set, err, errlen)) return UINT64_MAX;
    uint64_t s = X.size;
    eidx_free(&X);
    return s;
}
static void *cab_encoder_open(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return cab_encoder_open_x(content, record, 0, CAB_WORK, err, errlen); }
static void *cab_encoder_open8(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return cab_encoder_open_x(content, record, 1, CAB_WORK, err, errlen); }
static uint64_t cab_encoded_size(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return cab_encoded_size_x(content, record, 0, err, errlen); }
static uint64_t cab_encoded_size8(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return cab_encoded_size_x(content, record, 1, err, errlen); }

/* ------------------------------------------------------------------------------------------------------------------ */
/* decode                                                                                                               */

typedef struct dfold { uint8_t method, flags, wbits, e8flag, fvariant, level; uint32_t e8size, second; uint64_t pay_at, trees_at, trees_n; } dfold;

typedef struct dec {
    const vg_reader *r; vg_writer *content, *record;
    cab C;
    uint64_t recn, conn;
    buf tc, tr; int tee;               /* copies of content and record for the whole-cabinet check, while they fit */
    char *err; size_t errlen;
    uint8_t *orig, *blk;               /* one CFDATA as found, and as built again */
    uint8_t *orig2, *pbuf, *mode2;     /* (version 8) a split frame's second CFDATA's header as found, one CFDATA built, the
                                          second CFDATAs' checksum modes */
    buf tmp, seg, trees;
    dfold *fi; uint8_t *mode; uint32_t *seglen, *tail;
    vgz_search *zs;                    /* the zlib family's search over the cabinet's MSZIP blocks */
    uint8_t frame[CAB_FRAME], frame2[CAB_FRAME];
    chain ch; int chain_ok;            /* the MAKECAB chain: every LZX folder so far was made again */
    int v3;                            /* version 3: a folder whose tokens cost more than its payloads keeps the payloads */
    int v4;                            /* version 4: LZX folders MAKECAB does not make again tried with the ITSS compressor */
    int v5;                            /* version 5: Quantum folders decoded (their payloads kept: method 4) */
    int v8;                            /* version 8: an LZX folder the carried compressor does not make tried with a new one */
    int nofb;                          /* version 9: no fallback (no tokens, kept payloads or MSZIP units but the family's);
                                          2 version 10, 3 versions 11 and 12, 4 version 13 (arc-misc5) */
    uint32_t work;                     /* the LZX family's work bound, steps a byte (CAB_WORK; version 12: CAB_WORK12) */
    uint64_t nfresh;                   /* (version 8) folders made by a compressor started anew (method 7) */
    int variant, made_again;           /* the chain's compressor; folders it made so far */
    buf hold;                          /* (version 3) an LZX folder's token segments until they are known to be smaller */
    uint64_t nraw;                     /* folders kept as their payloads */
    uint64_t nfamily;                  /* MSZIP blocks the zlib family made again */
    int qtm14;                         /* version 14: a Quantum folder made again by qtmenc.h (method 8), else refused */
    uint64_t nqtm;                     /* (version 14) Quantum folders made again */
} dec;

static int dec_content(dec *D, const void *p, size_t n)
{
    if (!n) return VG_OK;
    if (D->content->write(D->content->ctx, p, n) != VG_OK) return fail(D->err, D->errlen, "the content writer is out of room");
    D->conn += n;
    if (D->tee) { if (D->tc.n + D->tr.n + n > CAB_TEE) { D->tee = 0; buf_free(&D->tc); buf_free(&D->tr); } else buf_put(&D->tc, p, n); }
    return VG_OK;
}
static int dec_record(dec *D, const void *p, size_t n)
{
    if (!n) return VG_OK;
    if (D->record->write(D->record->ctx, p, n) != VG_OK) return fail(D->err, D->errlen, "the record writer is out of room");
    D->recn += n;
    if (D->tee) { if (D->tc.n + D->tr.n + n > CAB_TEE) { D->tee = 0; buf_free(&D->tc); buf_free(&D->tr); } else buf_put(&D->tr, p, n); }
    return VG_OK;
}
/* the same two as writers, for deflate.h's units */
static int dw_content(void *ctx, const void *p, size_t n) { return dec_content(ctx, p, n); }
static int dw_record(void *ctx, const void *p, size_t n) { return dec_record(ctx, p, n); }

/* a reader over bytes in memory (a CFDATA payload, or decode's copies for the whole-cabinet check) */
typedef struct memr { const uint8_t *p; } memr;
static int memr_read(void *ctx, uint64_t at, void *b, size_t n) { memcpy(b, ((memr *)ctx)->p + at, n); return VG_OK; }

/* block g as found: D->orig, its payload at orig + 8 + resD (version 8: a frame split over two cabinets is its first
 * CFDATA whole, then the second's payload; the second's header and reserve in D->orig2) */
static int dec_read_block(dec *D, uint64_t g)
{
    const cblock *B = &D->C.b[g];
    const uint32_t resD = D->C.resD;
    if (B->at2) {
        if (rread(D->r, B->at, D->orig, 8 + resD + B->cb1) || rread(D->r, B->at2, D->orig2, 8 + resD)
            || rread(D->r, B->at2 + 8 + resD, D->orig + 8 + resD + B->cb1, B->cbData - B->cb1))
            return fail(D->err, D->errlen, "a CFDATA block does not read");
        return VG_OK;
    }
    if (rread(D->r, B->at, D->orig, 8 + resD + B->cbData)) return fail(D->err, D->errlen, "a CFDATA block does not read");
    return VG_OK;
}

/* block g's payload as found (both CFDATA's of a split frame) */
static int dec_payload(dec *D, const cblock *B, uint8_t *t)
{
    const uint32_t resD = D->C.resD;
    if (!B->at2) return rread(D->r, B->at + 8 + resD, t, B->cbData);
    return rread(D->r, B->at + 8 + resD, t, B->cb1) || rread(D->r, B->at2 + 8 + resD, t + B->cb1, B->cbData - B->cb1) ? VG_ERR : VG_OK;
}

/* a CFDATA's checksum mode: its header and reserve at blk, its payload after them */
static int csum_mode(const uint8_t *blk, uint32_t resD, uint32_t cbData, uint32_t csum)
{
    if (csum == block_csum(blk, resD, cbData, 0)) return CS_COMPUTED;
    if (csum == 0) return CS_ZERO;
    if (resD && csum == block_csum(blk, resD, cbData, 1)) return CS_WITH_RESERVE;
    return CS_STORED;
}

/* (version 8) a split frame's two CFDATA built again from its payload at blk + 8 + resD, against the ones found */
static int dec_check_split(dec *D, uint32_t f, uint64_t g)
{
    const cblock *B = &D->C.b[g];
    const uint32_t resD = D->C.resD;
    for (int part = 0; part < 2; part++) {
        uint8_t *t = D->pbuf;
        const uint8_t *found = part ? D->orig2 : D->orig;
        const uint32_t n = part ? B->cbData - B->cb1 : B->cb1, un = part ? B->cbUncomp : 0, cs = part ? B->csum2 : B->csum;
        const uint8_t *fpl = D->orig + 8 + resD + (part ? B->cb1 : 0);
        memcpy(t + 8, found + 8, resD);
        memcpy(t + 8 + resD, D->blk + 8 + resD + (part ? B->cb1 : 0), n);
        st16(t + 4, n); st16(t + 6, un);
        int m = csum_mode(t, resD, n, cs), zero = 1;
        (part ? D->mode2 : D->mode)[g] = (uint8_t)m;
        for (uint32_t i = 0; i < resD; i++) if (found[8 + i]) zero = 0;
        assemble(t, resD, zero ? NULL : found + 8, n, un, m, cs);
        if (memcmp(t, found, 8 + resD) != 0 || memcmp(t + 8 + resD, fpl, n) != 0)
            return fail(D->err, D->errlen, "folder %u block %llu (split over two cabinets) does not encode back to itself", f, (unsigned long long)(g - D->C.f[f].first));
    }
    return VG_OK;
}

/* Block g's checksum mode, then its CFDATA built again from the payload at blk + 8 + resD and compared with the one
 * found: the header and reserve exactly as the encoder makes them. */
static int dec_check_block(dec *D, uint32_t f, uint64_t g)
{
    const cblock *B = &D->C.b[g];
    const uint32_t resD = D->C.resD;
    if (B->at2) return dec_check_split(D, f, g);
    memcpy(D->blk + 8, D->orig + 8, resD);
    st16(D->blk + 4, B->cbData); st16(D->blk + 6, B->cbUncomp);
    int m = csum_mode(D->blk, resD, B->cbData, B->csum);
    D->mode[g] = (uint8_t)m;
    int zero = 1;
    for (uint32_t i = 0; i < resD; i++) if (D->orig[8 + i]) zero = 0;
    assemble(D->blk, resD, zero ? NULL : D->orig + 8, B->cbData, B->cbUncomp, m, B->csum);
    if (memcmp(D->blk, D->orig, 8 + resD + B->cbData) != 0)
        return fail(D->err, D->errlen, "folder %u block %llu does not encode back to itself", f, (unsigned long long)(g - D->C.f[f].first));
    return VG_OK;
}

typedef struct dsink { dec *D; uint32_t f; uint64_t made; int bad; } dsink;
/* the MAKECAB compressor's frame against the folder's next CFDATA payload */
static int dec_sink(void *arg, const uint8_t *p, uint32_t n, uint32_t un)
{
    dsink *S = arg; dec *D = S->D;
    const cfolder *F = &D->C.f[S->f];
    if (S->made >= F->nblocks) { S->bad = 1; return 1; }
    const cblock *B = &D->C.b[F->first + S->made];
    if (n != B->cbData || un != B->cbUncomp) { S->bad = 1; return 1; }
    uint8_t *t = malloc(n ? n : 1);
    int same = t && dec_payload(D, B, t) == VG_OK && memcmp(t, p, n) == 0;
    free(t);
    if (!same) { S->bad = 1; return 1; }
    S->made++;
    return 0;
}

/* One pass over an LZX folder: every frame decoded; its real bytes written to the content from frame `write_from` on;
 * with S, fed to the MAKECAB chain (which stops at its first frame that differs); with capture, its tokens and trees
 * recorded and each frame encoded again from them and compared. *written: frames whose content is written. */
static int dec_lzx_pass(dec *D, uint32_t f, uint64_t write_from, dsink *S, int capture, uint64_t *written, uint64_t cap, int *toobig)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    lzxd *d = malloc(sizeof *d);
    lzxe e;
    int rc = VG_ERR, have_e = 0;
    if (!d || lzxd_init(d, F->wbits, F->usize)) { free(d); return fail(D->err, D->errlen, "out of memory"); }
    D->trees.n = 0;
    for (uint64_t k = 0; k < F->nblocks; k++) {
        const uint64_t g = F->first + k;
        const cblock *B = &D->C.b[g];
        const uint8_t *pl = D->orig + 8 + resD;
        if (k + 1 < F->nblocks && B->cbUncomp != CAB_FRAME) { fail(D->err, D->errlen, "folder %u: an LZX block of other than 32768 bytes before the last", f); goto out; }
        if (dec_read_block(D, g)) goto out;
        D->seg.n = 0;
        const char *why = lzxd_frame(d, pl, B->cbData, k * CAB_FRAME, B->cbUncomp, capture ? &D->seg : NULL, capture ? &D->trees : NULL);
        if (why) { fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why); goto out; }
        lzxd_copy(d, k * CAB_FRAME, B->cbUncomp, D->frame);
        if (e8_applies(d->e8flag, d->e8size, k, B->cbUncomp)) e8_inverse(D->frame, B->cbUncomp, k * CAB_FRAME, d->e8size);
        if (k >= write_from) { if (dec_content(D, D->frame, B->cbUncomp)) goto out; *written = k + 1; }
        if (S && !S->bad) {
            int r = LzxMakecabCompress(D->ch.m, D->frame, B->cbUncomp, d->e8flag ? d->e8size : 0, 1, dec_sink, S);
            if (r != LZXMK_OK) S->bad = 1;
            if (S->bad && !capture) { rc = VG_OK; goto out; }   /* not MAKECAB's: the token pass does the rest */
        }
        if (capture) {
            if (!have_e) { lzxe_init(&e, F->wbits, d->e8flag, d->e8size); have_e = 1; }
            if (D->seg.oom || D->trees.oom || D->trees.n > CAB_MAX_INDEX) { fail(D->err, D->errlen, "out of memory"); goto out; }
            memcpy(D->frame2, D->frame, B->cbUncomp);
            if (e8_applies(d->e8flag, d->e8size, k, B->cbUncomp)) e8_forward(D->frame2, B->cbUncomp, k * CAB_FRAME, d->e8size);
            D->tmp.n = 0;
            if (lzxe_frame(&e, D->trees.p, D->trees.n, k * CAB_FRAME, B->cbUncomp, F->usize, D->seg.p, D->seg.n, D->frame2, &D->tmp)
                || D->tmp.n != B->cbData || memcmp(D->tmp.p, pl, B->cbData) != 0) {
                fail(D->err, D->errlen, "folder %u block %llu: its LZX tokens do not encode back to it", f, (unsigned long long)k); goto out;
            }
            memcpy(D->blk + 8 + resD, D->tmp.p, B->cbData);
            if (cap) {   /* (version 3) held until the folder's tokens are known to cost less than its payloads */
                buf_put(&D->hold, D->seg.p, D->seg.n);
                if (D->hold.oom) { fail(D->err, D->errlen, "out of memory"); goto out; }
                if (D->hold.n + D->trees.n > cap) { *toobig = 1; rc = VG_OK; goto out; }
            } else if (dec_record(D, D->seg.p, D->seg.n)) goto out;
            D->seglen[g] = (uint32_t)D->seg.n;
        } else memcpy(D->blk + 8 + resD, pl, B->cbData);
        if (dec_check_block(D, f, g)) goto out;
    }
    if (S && !S->bad) {
        int r = LzxMakecabFlush(D->ch.m, dec_sink, S);
        if (r != LZXMK_OK || S->made != F->nblocks) S->bad = 1;
    }
    D->fi[f].e8flag = (uint8_t)d->e8flag; D->fi[f].e8size = d->e8size;
    rc = VG_OK;
out:
    if (have_e) lzxe_free(&e);
    free(d->win); free(d);
    return rc;
}

/* (version 3) An LZX folder kept as its payloads: every frame decoded again from the folder's start (the content from
 * frame write_from on), every payload into the record, every block checked. */
static int dec_lzx_raw(dec *D, uint32_t f, uint64_t write_from)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    lzxd *d = malloc(sizeof *d);
    int rc = VG_ERR;
    if (!d || lzxd_init(d, F->wbits, F->usize)) { free(d); return fail(D->err, D->errlen, "out of memory"); }
    D->fi[f].method = M_RAW;
    D->fi[f].pay_at = D->recn;
    for (uint64_t k = 0; k < F->nblocks; k++) {
        const uint64_t g = F->first + k;
        const cblock *B = &D->C.b[g];
        const uint8_t *pl = D->orig + 8 + resD;
        if (dec_read_block(D, g)) goto out;
        if (k >= write_from) {
            const char *why = lzxd_frame(d, pl, B->cbData, k * CAB_FRAME, B->cbUncomp, NULL, NULL);
            if (why) { fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why); goto out; }
            lzxd_copy(d, k * CAB_FRAME, B->cbUncomp, D->frame);
            if (e8_applies(d->e8flag, d->e8size, k, B->cbUncomp)) e8_inverse(D->frame, B->cbUncomp, k * CAB_FRAME, d->e8size);
            if (dec_content(D, D->frame, B->cbUncomp)) goto out;
        } else {
            const char *why = lzxd_frame(d, pl, B->cbData, k * CAB_FRAME, B->cbUncomp, NULL, NULL);
            if (why) { fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why); goto out; }
        }
        if (dec_record(D, pl, B->cbData)) goto out;
        D->seglen[g] = B->cbData;
        memcpy(D->blk + 8 + resD, pl, B->cbData);
        if (dec_check_block(D, f, g)) goto out;
    }
    D->nraw++;
    rc = VG_OK;
out:
    free(d->win); free(d);
    return rc;
}

/* (version 5) A Quantum folder: decoded (qtm.h) into the content, its payloads kept in the record (method 4, as version
 * 3's kept LZX folders): no Quantum compressor is known, and a frame's parse costs about as much as its payload. */
static int dec_qtm_raw(dec *D, uint32_t f)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    qtm *q = qtm_new(F->wbits);
    int rc = VG_ERR;
    if (!q) return fail(D->err, D->errlen, "out of memory");
    D->fi[f].method = M_RAW;
    D->fi[f].pay_at = D->recn;
    for (uint64_t k = 0; k < F->nblocks; k++) {
        const uint64_t g = F->first + k;
        const cblock *B = &D->C.b[g];
        const uint8_t *pl = D->orig + 8 + resD;
        if (k + 1 < F->nblocks && B->cbUncomp != CAB_FRAME) { fail(D->err, D->errlen, "folder %u: a Quantum block of other than 32768 bytes before the last", f); goto out; }
        if (dec_read_block(D, g)) goto out;
        const char *why = qtm_decode(q, pl, B->cbData, D->frame, B->cbUncomp, NULL, NULL, NULL);
        if (why) { fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why); goto out; }
        if (dec_content(D, D->frame, B->cbUncomp)) goto out;
        if (dec_record(D, pl, B->cbData)) goto out;
        D->seglen[g] = B->cbData;
        memcpy(D->blk + 8 + resD, pl, B->cbData);
        if (dec_check_block(D, f, g)) goto out;
    }
    D->nraw++;
    rc = VG_OK;
out:
    qtm_free(q);
    return rc;
}

/* (version 14) A Quantum folder made again: decoded (qtm.h) into the content, and each frame made again by the Quantum
 * compressor at the folder's window and level (qtmenc.h) and compared with its payload: when every frame is the same the
 * record says only method 8 with the window and the level; otherwise the folder is refused (nothing is kept). */
static int dec_qtm_made(dec *D, uint32_t f)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    const int level = (int)((F->type >> 4) & 15);
    if (!qtmenc_level_known(level))
        return fail(D->err, D->errlen, "folder %u is Quantum at level %d: no Quantum compressor of that level is known (levels 1, 2 and 3 are)", f, level);
    qtm *q = qtm_new(F->wbits);
    qtmenc *e = qtmenc_new(F->wbits, level);
    uint8_t *mine = malloc(QTMENC_CAP);
    int rc = VG_ERR;
    if (!q || !e || !mine) { fail(D->err, D->errlen, "out of memory"); goto out; }
    D->fi[f].method = M_QTM; D->fi[f].wbits = (uint8_t)F->wbits; D->fi[f].level = (uint8_t)level;
    for (uint64_t k = 0; k < F->nblocks; k++) {
        const uint64_t g = F->first + k;
        const cblock *B = &D->C.b[g];
        const uint8_t *pl = D->orig + 8 + resD;
        if (k + 1 < F->nblocks && B->cbUncomp != CAB_FRAME) { fail(D->err, D->errlen, "folder %u: a Quantum block of other than 32768 bytes before the last", f); goto out; }
        if (dec_read_block(D, g)) goto out;
        const char *why = qtm_decode(q, pl, B->cbData, D->frame, B->cbUncomp, NULL, NULL, NULL);
        if (why) { fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why); goto out; }
        size_t n = qtmenc_frame(e, D->frame, B->cbUncomp, mine, QTMENC_CAP);
        if (n != B->cbData || memcmp(mine, pl, n)) {
            fail(D->err, D->errlen, "folder %u (Quantum, window %u, level %d) frame %llu: the Quantum compressor does not make it again", f, F->wbits, level, (unsigned long long)k);
            goto out;
        }
        if (dec_content(D, D->frame, B->cbUncomp)) goto out;
        memcpy(D->blk + 8 + resD, mine, n);
        if (dec_check_block(D, f, g)) goto out;
    }
    D->nqtm++;
    rc = VG_OK;
out:
    qtm_free(q); qtmenc_free(e); free(mine);
    return rc;
}

/* (version 6) a KEPT folder: its payloads into the record, as they are; nothing into the content */
static int dec_kept(dec *D, uint32_t f)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    D->fi[f].method = M_KEPT;
    D->fi[f].pay_at = D->recn;
    for (uint64_t k = 0; k < F->nblocks; k++) {
        const uint64_t g = F->first + k;
        const cblock *B = &D->C.b[g];
        if (dec_read_block(D, g) || dec_record(D, D->orig + 8 + resD, B->cbData)) return VG_ERR;
        D->seglen[g] = B->cbData;
        memcpy(D->blk + 8 + resD, D->orig + 8 + resD, B->cbData);
        if (dec_check_block(D, f, g)) return VG_ERR;
    }
    D->nraw++;
    return VG_OK;
}

static int dec_folder(dec *D, uint32_t f)
{
    const cfolder *F = &D->C.f[f];
    const uint32_t resD = D->C.resD;
    dfold *I = &D->fi[f];
    if (F->kept) {
        if (D->nofb) return fail(D->err, D->errlen, "folder %u continues from or into a cabinet this container does not hold: its payloads would be kept, and version 9 keeps none", f);
        return dec_kept(D, f);
    }
    if (F->method == 2) {
        if (D->qtm14) return dec_qtm_made(D, f);
        if (D->nofb) return fail(D->err, D->errlen, "folder %u is Quantum: no Quantum compressor is known, and version 9 keeps no payloads", f);
        return dec_qtm_raw(D, f);
    }
    I->method = (uint8_t)(F->method == 0 ? M_STORED : F->method == 1 ? M_MSZIP : M_LZX_TOKENS);
    I->wbits = (uint8_t)F->wbits;
    I->pay_at = I->trees_at = D->recn;
    if (F->method == 0) {
        for (uint64_t k = 0; k < F->nblocks; k++) {
            const uint64_t g = F->first + k;
            const cblock *B = &D->C.b[g];
            if (B->cbData != B->cbUncomp) return fail(D->err, D->errlen, "folder %u block %llu is stored but its sizes differ", f, (unsigned long long)k);
            if (dec_read_block(D, g) || dec_content(D, D->orig + 8 + resD, B->cbData)) return VG_ERR;
            memcpy(D->blk + 8 + resD, D->orig + 8 + resD, B->cbData);
            if (dec_check_block(D, f, g)) return VG_ERR;
        }
        return VG_OK;
    }
    if (F->method == 1) {
        /* each block 'CK' and a unit (deflate.h): the zlib family when zlib makes its stream again, its tokens otherwise;
         * the folder's last 32 KiB carried from one block to the next as the stream's history */
        unsigned char *hist = malloc(CAB_FRAME), *next = malloc(CAB_FRAME);
        size_t nhist = 0, nnext = 0;
        /* (version 11) the folder's last VGU_MS_WARM_MAX blocks, the history Microsoft's MSZIP warms up from */
        unsigned char *fh = D->nofb >= 3 ? malloc((size_t)VGU_MS_WARM_MAX * CAB_FRAME) : NULL;
        size_t nfh = 0;
        if (!hist || !next || (D->nofb >= 3 && !fh)) { free(hist); free(next); free(fh); return fail(D->err, D->errlen, "out of memory"); }
        vg_writer cw = { D, dw_content }, rw = { D, dw_record };
        int rc = VG_OK, ms_prev = 0;   /* (version 10: the block before was Microsoft's MSZIP: it is tried first) */
        I->pay_at = D->recn;
        for (uint64_t k = 0; k < F->nblocks && rc == VG_OK; k++) {
            const uint64_t g = F->first + k;
            const cblock *B = &D->C.b[g];
            if (dec_read_block(D, g)) { rc = VG_ERR; break; }
            const uint8_t *pl = D->orig + 8 + resD;
            if (B->cbData < 3 || pl[0] != 'C' || pl[1] != 'K') { rc = fail(D->err, D->errlen, "folder %u block %llu: an MSZIP block without its 'CK' signature and a stream", f, (unsigned long long)k); break; }
            memr m = { pl + 2 };
            vg_reader pr = { &m, B->cbData - 2, memr_read };
            vgu_decode_args a = { &pr, 0, B->cbData - 2, B->cbUncomp, nhist ? hist : NULL, nhist, &cw, &rw, D->recn, NULL, NULL, D->zs, next, &nnext };
            if (D->nofb >= 3) { a.history = nfh ? fh : NULL; a.nhistory = nfh; }
            vgu_decode_result res;
            uint64_t rec0 = D->recn;
            char why[512];
            int dr;
            /* (version 13: nofb 4) DirectX 8.1's reading of a block's end after all of version 11's */
            if (D->nofb == 4) dr = vgu_decode_exact_with(&a, VGU_X_MS | VGU_X_MS2 | VGU_X_MS3 | (ms_prev ? VGU_X_MS_FIRST : 0), &res, why, sizeof why);
            else if (D->nofb == 3) dr = vgu_decode_exact_with(&a, VGU_X_MS | VGU_X_MS2 | (ms_prev ? VGU_X_MS_FIRST : 0), &res, why, sizeof why);
            else if (D->nofb == 2) dr = vgu_decode_exact_with(&a, VGU_X_MS | (ms_prev ? VGU_X_MS_FIRST : 0), &res, why, sizeof why);
            else dr = D->nofb ? vgu_decode_exact(&a, &res, why, sizeof why) : vgu_decode(&a, &res, why, sizeof why);
            if (dr != VG_OK) {
                /* (version 9: the zlib family's units only, the only exact MSZIP path version 8 has) */
                rc = fail(D->err, D->errlen, "folder %u block %llu: %s", f, (unsigned long long)k, why);
                break;
            }
            if (res.produced != B->cbUncomp) { rc = fail(D->err, D->errlen, "folder %u block %llu: an MSZIP block gives other than its cbUncomp bytes", f, (unsigned long long)k); break; }
            if (res.record_end != D->recn || res.record_end - rec0 > CAB_MAX_INDEX) { rc = fail(D->err, D->errlen, "folder %u block %llu: its unit is not where it was written", f, (unsigned long long)k); break; }
            D->seglen[g] = (uint32_t)(res.record_end - rec0);
            D->tail[g] = (uint32_t)(B->cbData - 2 - res.used);
            if (res.kind == VGU_FAMILY) D->nfamily++;
            ms_prev = res.kind == VGU_MSZIP;
            memcpy(D->blk + 8 + resD, pl, B->cbData);
            if (dec_check_block(D, f, g)) { rc = VG_ERR; break; }
            unsigned char *t = hist; hist = next; next = t;
            nhist = nnext;
            if (fh) {
                /* (version 11) the block's bytes onto the folder's history: the last cbUncomp of the window after it */
                const size_t nb = B->cbUncomp < nhist ? B->cbUncomp : nhist, cap = (size_t)VGU_MS_WARM_MAX * CAB_FRAME;
                if (nfh + nb > cap) { memmove(fh, fh + (nfh + nb - cap), cap - nb); nfh = cap - nb; }
                memcpy(fh + nfh, hist + nhist - nb, nb);
                nfh += nb;
            }
        }
        free(hist); free(next); free(fh);
        return rc;
    }
    /* LZX: MAKECAB 1.00 first (while every LZX folder before this one was made again by it), the tokens otherwise */
    uint64_t written = 0;
    if (F->nblocks == 0) return VG_OK;
    int fresh_tried[2] = { 0, 0 };   /* (version 8) the variants a compressor started anew has already been tried with */
    if (D->chain_ok) {
        dsink S = { D, f, 0, 0 };
        if (!D->ch.m) fresh_tried[D->variant] = 1;
        if (chain_start(&D->ch, F->wbits, CAB_SECOND_PARTITION, F->usize, D->variant, D->work)) S.bad = 1;
        else if (dec_lzx_pass(D, f, 0, &S, 0, &written, 0, NULL)) return VG_ERR;
        if (S.bad && D->v4 && !D->made_again && D->variant == LZXMK_VARIANT_MAKECAB) {
            /* (version 4) the cabinet's first LZX folder: the ITSS compressor (cabinet.dll's: PhysX's installers) */
            dsink S2 = { D, f, 0, 0 };
            chain_free(&D->ch);
            uint64_t w2 = written;
            fresh_tried[LZXMK_VARIANT_ITSS] = 1;
            if (chain_start(&D->ch, F->wbits, CAB_SECOND_PARTITION, F->usize, LZXMK_VARIANT_ITSS, D->work)) S2.bad = 1;
            else if (dec_lzx_pass(D, f, written, &S2, 0, &w2, 0, NULL)) return VG_ERR;
            written = w2 > written ? w2 : written;
            if (!S2.bad) { D->variant = LZXMK_VARIANT_ITSS; S.bad = 0; }
        }
        if (!S.bad) { I->method = D->variant == LZXMK_VARIANT_ITSS ? M_LZX_ITSS : M_LZX_SAME; I->second = CAB_SECOND_PARTITION; D->made_again++; return VG_OK; }
        D->chain_ok = 0; chain_free(&D->ch);
    }
    if (D->v8) {
        /* (version 8) a compressor started anew for this folder: the cabinet's variant first, then the other (Rise of
         * Legends' cabinets: every folder is made by a new ITSS compressor, few by the one carried from the folder before) */
        const int vs[2] = { D->variant, D->variant == LZXMK_VARIANT_ITSS ? LZXMK_VARIANT_MAKECAB : LZXMK_VARIANT_ITSS };
        for (int q = 0; q < 2; q++) {
            if (fresh_tried[vs[q]]) continue;
            dsink S = { D, f, 0, 0 };
            uint64_t w2 = written;
            chain_free(&D->ch);
            if (chain_start(&D->ch, F->wbits, CAB_SECOND_PARTITION, F->usize, vs[q], D->work)) S.bad = 1;
            else if (dec_lzx_pass(D, f, written, &S, 0, &w2, 0, NULL)) return VG_ERR;
            written = w2 > written ? w2 : written;
            if (!S.bad) {
                I->method = M_LZX_FRESH; I->fvariant = (uint8_t)vs[q]; I->second = CAB_SECOND_PARTITION;
                D->variant = vs[q]; D->chain_ok = 1; D->made_again++; D->nfresh++;
                return VG_OK;
            }
        }
        chain_free(&D->ch);
    }
    if (D->nofb)
        return fail(D->err, D->errlen, "folder %u: an LZX folder neither MAKECAB 1.00's nor the ITSS compressor makes again (carried on or "
                    "started anew): version 9 keeps no tokens or payloads", f);
    I->method = M_LZX_TOKENS;
    I->pay_at = D->recn;
    if (D->v3) {
        /* the tokens held; past the payloads' bytes, the payloads instead (a fallback costs no more than the folder) */
        uint64_t pay = 0;
        int toobig = 0;
        for (uint64_t k = 0; k < F->nblocks; k++) pay += D->C.b[F->first + k].cbData;
        D->hold.n = 0;
        if (dec_lzx_pass(D, f, written, NULL, 1, &written, pay ? pay : 1, &toobig)) return VG_ERR;
        if (toobig) { D->hold.n = 0; return dec_lzx_raw(D, f, written); }
        if (dec_record(D, D->hold.p, D->hold.n)) return VG_ERR;
        D->hold.n = 0;
    } else if (dec_lzx_pass(D, f, written, NULL, 1, &written, 0, NULL)) return VG_ERR;
    if (written != F->nblocks) return fail(D->err, D->errlen, "folder %u: not every frame was written", f);
    I->trees_at = D->recn; I->trees_n = D->trees.n;
    return dec_record(D, D->trees.p, D->trees.n);
}

/* the index of everything decode found and decided */
static void dec_index(dec *D, buf *ix)
{
    const cab *C = &D->C;
    buf_v(ix, C->size); buf_v(ix, C->headlen); buf_v(ix, C->resD); buf_v(ix, C->nfolders);
    for (uint32_t i = 0; i < C->nfolders; i++) {
        const cfolder *F = &C->f[i];
        dfold *I = &D->fi[i];
        const cblock *B = C->b + F->first;
        const uint8_t *M = D->mode + F->first;
        unsigned fl = FF_STD_SIZES | FF_DATA_IS_UNCOMP | FF_ALL_COMPUTED | FF_ALL_ZERO;
        for (uint32_t k = 0; k < F->nblocks; k++) {
            if (B[k].cbUncomp != (k + 1 < F->nblocks ? CAB_FRAME : B[k].cbUncomp)) fl &= ~(unsigned)FF_STD_SIZES;
            if (B[k].cbData != B[k].cbUncomp) fl &= ~(unsigned)FF_DATA_IS_UNCOMP;
            if (M[k] != CS_COMPUTED) fl &= ~(unsigned)FF_ALL_COMPUTED;
            if (M[k] != CS_ZERO) fl &= ~(unsigned)FF_ALL_ZERO;
        }
        if (fl & FF_ALL_COMPUTED) fl &= ~(unsigned)FF_ALL_ZERO;
        uint64_t usize = F->usize;
        if (I->method == M_KEPT) {   /* (version 6) every size written; the sum, though none of it is content */
            fl &= ~(unsigned)(FF_STD_SIZES | FF_DATA_IS_UNCOMP);
            usize = 0;
            for (uint32_t k = 0; k < F->nblocks; k++) usize += B[k].cbUncomp;
        }
        /* reserves: zero unless a block's reserve was not (dec_check_block kept them in the record only then) */
        int zero = 1;
        if (C->resD) {
            uint8_t *t = malloc(C->resD);
            for (uint32_t k = 0; t && k < F->nblocks && zero; k++) {
                if (rread(D->r, B[k].at + 8, t, C->resD)) { zero = 0; break; }
                for (uint32_t q = 0; q < C->resD; q++) if (t[q]) zero = 0;
                if (B[k].at2) {   /* (version 8) a split frame's second CFDATA's too */
                    if (rread(D->r, B[k].at2 + 8, t, C->resD)) { zero = 0; break; }
                    for (uint32_t q = 0; q < C->resD; q++) if (t[q]) zero = 0;
                }
            }
            if (!t) ix->oom = 1;
            free(t);
        }
        if (zero) fl |= FF_ZERO_RESERVE;
        I->flags = (uint8_t)fl;
        buf_u8(ix, I->method); buf_u8(ix, fl);
        buf_v(ix, F->coff); buf_v(ix, F->nblocks); buf_v(ix, usize);
        if (C->set) {
            /* (version 8) the folder's parts: a new one where a block is not right after the one before, and where a frame
             * is split (its second CFDATA, in the next cabinet), with the second CFDATA's size, checksum and reserve */
            buf pt = { 0 };
            uint64_t np = 1, expect = F->coff;
            const uint8_t *M2 = D->mode2 + F->first;
            for (uint32_t k = 0; k < F->nblocks; k++) {
                if (k > 0 && B[k].at != expect) { buf_v(&pt, B[k].at); buf_v(&pt, k); buf_u8(&pt, 0); np++; }
                if (B[k].at2) {
                    buf_v(&pt, B[k].at2); buf_v(&pt, k); buf_u8(&pt, 1); np++;
                    buf_v(&pt, B[k].cb1); buf_u8(&pt, M2[k]);
                    if (M2[k] == CS_STORED) { uint8_t t[4]; st32(t, B[k].csum2); buf_put(&pt, t, 4); }
                    if (!zero) {
                        uint8_t t[255];
                        if (rread(D->r, B[k].at2 + 8, t, C->resD)) pt.oom = 1;
                        buf_put(&pt, t, C->resD);
                    }
                    expect = B[k].at2 + 8 + C->resD + B[k].cbData - B[k].cb1;
                } else expect = B[k].at + 8 + C->resD + B[k].cbData;
            }
            buf_v(ix, np); buf_put(ix, pt.p, pt.n);
            if (pt.oom) ix->oom = 1;
            buf_free(&pt);
        }
        if (!(fl & FF_STD_SIZES)) for (uint32_t k = 0; k < F->nblocks; k++) buf_v(ix, B[k].cbUncomp);
        if (!(fl & FF_DATA_IS_UNCOMP)) for (uint32_t k = 0; k < F->nblocks; k++) buf_v(ix, B[k].cbData);
        if (!(fl & (FF_ALL_COMPUTED | FF_ALL_ZERO)))
            for (uint32_t k = 0; k < F->nblocks; k++) { buf_u8(ix, M[k]); if (M[k] == CS_STORED) { uint8_t t[4]; st32(t, B[k].csum); buf_put(ix, t, 4); } }
        if (!(fl & FF_ZERO_RESERVE))
            for (uint32_t k = 0; k < F->nblocks; k++) {
                uint8_t t[255];
                if (rread(D->r, B[k].at + 8, t, C->resD)) { ix->oom = 1; break; }
                buf_put(ix, t, C->resD);
            }
        if (I->method == M_RAW || I->method == M_KEPT) buf_v(ix, I->pay_at);
        if (I->method == M_MSZIP || I->method == M_LZX_TOKENS) {
            buf_v(ix, I->pay_at);
            for (uint32_t k = 0; k < F->nblocks; k++) {
                buf_v(ix, D->seglen[F->first + k]);
                if (I->method == M_MSZIP) buf_v(ix, D->tail[F->first + k]);
            }
        }
        if (I->method == M_LZX_SAME || I->method == M_LZX_ITSS || I->method == M_LZX_TOKENS || I->method == M_LZX_FRESH) buf_u8(ix, I->wbits);
        if (I->method == M_LZX_SAME || I->method == M_LZX_ITSS || I->method == M_LZX_FRESH) { buf_v(ix, I->e8flag ? I->e8size : 0); buf_v(ix, I->second); }
        if (I->method == M_LZX_FRESH) buf_u8(ix, I->fvariant);
        if (I->method == M_LZX_TOKENS) { buf_u8(ix, I->e8flag); buf_v(ix, I->e8size); buf_v(ix, I->trees_at); buf_v(ix, I->trees_n); }
        if (I->method == M_QTM) { buf_u8(ix, I->wbits); buf_u8(ix, I->level); }
    }
}

/* the index parsed back as the encoder reads it, against what decode found */
static int dec_check_index(dec *D, const buf *ix, uint64_t recsize)
{
    eidx X;
    uint8_t *copy = malloc(ix->n ? ix->n : 1);
    if (!copy) return fail(D->err, D->errlen, "out of memory");
    memcpy(copy, ix->p, ix->n);
    char why[256];
    if (eidx_parse(&X, copy, ix->n, recsize, D->conn, D->nqtm ? 2 : D->C.set || D->nfresh, D->C.set != 0, why, sizeof why)) { eidx_free(&X); return fail(D->err, D->errlen, "the index does not read back: %s", why); }
    const cab *C = &D->C;
    int ok = X.size == C->size && X.headlen == C->headlen && X.nb == C->nb && X.nfolders == C->nfolders && X.resD == C->resD;
    for (uint32_t i = 0; ok && i < C->nfolders; i++) {
        const efold *F = &X.f[i]; const dfold *I = &D->fi[i];
        ok = F->method == I->method && F->coff == C->f[i].coff && F->usize == C->f[i].usize && F->ustart == C->f[i].ustart && F->nblocks == C->f[i].nblocks;
        if (ok && I->method != M_STORED && I->method != M_MSZIP && I->method != M_RAW && I->method != M_KEPT) ok = F->wbits == I->wbits;
        if (ok && (I->method == M_RAW || I->method == M_KEPT)) ok = F->pay_at == I->pay_at;
        if (ok && I->method == M_LZX_FRESH) ok = F->variant == I->fvariant;
        if (ok && I->method == M_QTM) ok = F->level == I->level;
        if (ok && I->method == M_LZX_TOKENS) ok = F->trees_at == I->trees_at && F->trees_n == I->trees_n && F->e8flag == I->e8flag && F->e8size == I->e8size;
    }
    for (uint32_t f = 0; ok && f < C->nfolders; f++)
        for (uint64_t g = C->f[f].first; ok && g < C->f[f].first + C->f[f].nblocks; g++) {
            const eblk *B = &X.b[g]; const cblock *Q = &C->b[g];
            ok = B->at == Q->at && B->cbData == Q->cbData && B->cbUncomp == Q->cbUncomp && B->mode == D->mode[g] && (B->mode != CS_STORED || B->csum == Q->csum);
            if (ok) ok = B->at2 == Q->at2 && (!Q->at2 || (B->cb1 == Q->cb1 && B->mode2 == D->mode2[g] && (B->mode2 != CS_STORED || B->csum2 == Q->csum2)));
            if (ok && (D->fi[f].method == M_MSZIP || D->fi[f].method == M_LZX_TOKENS || D->fi[f].method == M_RAW || D->fi[f].method == M_KEPT)) ok = B->seg_n == D->seglen[g];
            if (ok && D->fi[f].method == M_MSZIP) ok = B->tail == D->tail[g];
        }
    eidx_free(&X);
    return ok ? VG_OK : fail(D->err, D->errlen, "the index reads back other than it was written");
}

/* the whole cabinet encoded from the content and record decode kept, against the cabinet */
static int dec_check_whole(dec *D)
{
    if (D->tc.oom || D->tr.oom) return VG_OK;   /* (its copies did not fit in memory: each block was checked on its own) */
    memr mc = { D->tc.p }, mr = { D->tr.p };
    vg_reader rc = { &mc, D->tc.n, memr_read }, rr = { &mr, D->tr.n, memr_read };
    char why[256];
    uint8_t *a = malloc(1 << 16), *b = malloc(1 << 16);
    void *E = a && b ? cab_encoder_open_x(&rc, &rr, D->qtm14 ? 2 : D->v8, D->work, why, sizeof why) : NULL;
    int rc2 = VG_ERR;
    if (!a || !b) fail(D->err, D->errlen, "out of memory");
    else if (!E) fail(D->err, D->errlen, "the record does not open: %s", why);
    else {
        if (cab_encoded_size_x(&rc, &rr, D->qtm14 ? 2 : D->v8, why, sizeof why) != D->C.size) { fail(D->err, D->errlen, "the encoded size differs"); goto out; }
        for (uint64_t at = 0; at < D->C.size;) {
            size_t n = (size_t)min64(1 << 16, D->C.size - at);
            if (cab_encode(E, at, a, n, why, sizeof why)) { fail(D->err, D->errlen, "the cabinet does not encode: %s", why); goto out; }
            if (rread(D->r, at, b, n) || memcmp(a, b, n)) { fail(D->err, D->errlen, "the cabinet encodes other than it is at %llu", (unsigned long long)at); goto out; }
            at += n;
        }
        rc2 = VG_OK;
    }
out:
    enc_close(E); free(a); free(b);
    return rc2;
}

static int cab_decode_vx(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb);
static int cab_decode_vxw(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb,
                          uint32_t work);
static int cab_decode_v(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5)
{
    return cab_decode_vx(container, content, record, v3, err, errlen, v4, v5, 0);
}

static int cab_decode_vx(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb)
{
    return cab_decode_vxw(container, content, record, v3, err, errlen, v4, v5, nofb, CAB_WORK);
}

static int cab_decode_vxq(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb,
                          uint32_t work, int qtm14);
static int cab_decode_vxw(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb,
                          uint32_t work)
{
    return cab_decode_vxq(container, content, record, v3, err, errlen, v4, v5, nofb, work, 0);
}

static int cab_decode_vxq(const vg_reader *container, vg_writer *content, vg_writer *record, int v3, char *err, size_t errlen, int v4, int v5, int nofb,
                          uint32_t work, int qtm14)
{
    dec *D = calloc(1, sizeof *D);
    if (!D) return fail(err, errlen, "out of memory");
    int rc = VG_ERR;
    buf ix = { 0 };
    D->r = container; D->content = content; D->record = record; D->err = err; D->errlen = errlen; D->tee = 1; D->chain_ok = 1;
    D->v3 = v3; D->v4 = v4; D->v5 = v5; D->v8 = v5 == 4; D->nofb = nofb; D->work = work; D->qtm14 = qtm14;
    if (cab_parse_any(container, &D->C, v5, err, errlen)) goto out;   /* (v5: 1 for version 5, 2 for version 6, 4 for version 8) */
    const cab *C = &D->C;
    D->orig = malloc(CAB_MAX_CFDATA2); D->blk = malloc(CAB_MAX_CFDATA2);
    D->orig2 = malloc(CAB_MAX_CFDATA); D->pbuf = malloc(CAB_MAX_CFDATA); D->mode2 = calloc(C->nb ? (size_t)C->nb : 1, 1);
    D->fi = calloc(C->nfolders ? C->nfolders : 1, sizeof *D->fi);
    D->mode = calloc(C->nb ? (size_t)C->nb : 1, 1); D->seglen = calloc(C->nb ? (size_t)C->nb : 1, sizeof *D->seglen);
    D->tail = calloc(C->nb ? (size_t)C->nb : 1, sizeof *D->tail);
    D->zs = vgz_search_new();
    if (!D->orig || !D->blk || !D->fi || !D->mode || !D->seglen || !D->tail || !D->zs || !D->orig2 || !D->pbuf || !D->mode2) { fail(err, errlen, "out of memory"); goto out; }
    if (dec_record(D, C->set ? REC_MAGIC3 : REC_MAGIC, 8)) goto out;
    /* the head: every byte outside the runs, in the cabinet's order (version 8: a set's physical runs, in its order) */
    uint64_t at = 0;
    for (uint32_t q = 0; C->set && q <= C->nph; q++) {
        uint64_t to = q < C->nph ? C->ph[2 * q] : C->size;
        if (to < at) { fail(err, errlen, "the set's runs overlap"); goto out; }
        while (at < to) {
            size_t n = (size_t)min64(CAB_FRAME, to - at);
            if (rread(container, at, D->frame, n) || dec_content(D, D->frame, n)) { fail(err, errlen, "the set does not read"); goto out; }
            at += n;
        }
        if (q < C->nph) at = C->ph[2 * q + 1];
    }
    for (uint32_t q = 0; !C->set && q <= C->nruns; q++) {
        uint64_t to = q < C->nruns ? C->f[C->order[q]].coff : C->size;
        while (at < to) {
            size_t n = (size_t)min64(CAB_FRAME, to - at);
            if (rread(container, at, D->frame, n) || dec_content(D, D->frame, n)) { fail(err, errlen, "the cabinet does not read"); goto out; }
            at += n;
        }
        if (q < C->nruns) at = C->f[C->order[q]].end;
    }
    if (D->conn != C->headlen) { fail(err, errlen, "the head is not where the layout says"); goto out; }
    for (uint32_t f = 0; f < C->nfolders; f++)
        if (dec_folder(D, f)) goto out;
    if (D->conn != C->headlen + C->usize) { fail(err, errlen, "the content is not as long as the layout says"); goto out; }
    dec_index(D, &ix);
    if (ix.oom || ix.n > CAB_MAX_INDEX) { fail(err, errlen, "out of memory, or an index past %u bytes", CAB_MAX_INDEX); goto out; }
    {
        uint8_t ft[24];
        const uint64_t ixat = D->recn;
        st32(ft, (uint32_t)ixat); st32(ft + 4, (uint32_t)(ixat >> 32)); st32(ft + 8, (uint32_t)ix.n); st32(ft + 12, 0);
        memcpy(ft + 16, D->nqtm ? IDX_MAGIC4 : C->set || D->nfresh ? IDX_MAGIC3 : IDX_MAGIC, 8);
        if (dec_check_index(D, &ix, ixat + ix.n + 24)) goto out;
        if (dec_record(D, ix.p, ix.n) || dec_record(D, ft, 24)) goto out;
    }
    if (D->tee && dec_check_whole(D)) goto out;
    rc = VG_OK;
out:
    buf_free(&ix);
    if (D) {
        chain_free(&D->ch);
        buf_free(&D->tc); buf_free(&D->tr); buf_free(&D->tmp); buf_free(&D->seg); buf_free(&D->trees); buf_free(&D->hold);
        free(D->orig); free(D->blk); free(D->fi); free(D->mode); free(D->seglen); free(D->tail); free(D->orig2); free(D->pbuf); free(D->mode2);
        vgz_search_free(D->zs);
        cab_free(&D->C);
        free(D);
    }
    return rc;
}

static int cab_decode(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 0, err, errlen, 0, 0);
}

static int cab_decode3(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 1, err, errlen, 0, 0);
}

static int cab_decode4(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 1, err, errlen, 1, 0);
}

static int cab_decode5(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 1, err, errlen, 1, 1);
}

static int cab_decode6(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 1, err, errlen, 1, 2);
}

static int cab_decode8(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    return cab_decode_v(container, content, record, 1, err, errlen, 1, 4);
}

/* ------------------------------------------------------------------------------------------------------------------ */

static int cab_recognise(const vg_reader *r)
{
    uint8_t h[36];
    if (r->size < 36 || rread(r, 0, h, 36)) return 0;
    if (memcmp(h, "MSCF", 4) != 0 || h[25] != 1) return 0;
    const uint32_t cb = le32(h + 8), files = le32(h + 16);
    return cb >= 36 && cb <= r->size && files >= 36 && files <= cb;
}

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t cab_record_kept(const vg_reader *record);
static uint64_t cab_record_kept8(const vg_reader *record);

const vg_plugin vg_plugin_cab2 = {
    VG_PLUGIN_ABI, "CAB", 2,
    "Microsoft Cabinet (MSCF): stored, MSZIP and LZX folders; LZX made again by MAKECAB 1.00, MSZIP by zlib, where they can be",
    cab_recognise, cab_list, cab_decode, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab3 = {
    VG_PLUGIN_ABI, "CAB", 3,
    "Microsoft Cabinet (MSCF): as version 2, and an LZX folder no encoder here makes again whose tokens would cost more "
    "than its payloads keeps the payloads (never more than the cabinet's bytes)",
    cab_recognise, cab_list, cab_decode3, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab4 = {
    VG_PLUGIN_ABI, "CAB", 4,
    "Microsoft Cabinet (MSCF): as version 3, and LZX folders the MAKECAB compressor does not make again tried with the "
    "ITSS one (cabinet.dll's: PhysX's installers), made again bit for bit at no cost",
    cab_recognise, cab_list, cab_decode4, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab5 = {
    VG_PLUGIN_ABI, "CAB", 5,
    "Microsoft Cabinet (MSCF): as version 4, and Quantum folders decoded (Internet Explorer 4's cabinets), their payloads kept",
    cab_recognise, cab_list5, cab_decode5, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab6 = {
    VG_PLUGIN_ABI, "CAB", 6,
    "Microsoft Cabinet (MSCF): as version 5, and cabinets of a set whose folders continue from or into another cabinet "
    "(Internet Explorer 4's): what this cabinet holds alone decoded, a folder begun in the cabinet before kept as its payloads",
    cab_recognise, cab_list6, cab_decode6, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab7 = {
    VG_PLUGIN_ABI, "CAB", 7,
    "Microsoft Cabinet (MSCF): as version 6, and a file name beginning with one backslash (InstallShield PackageForTheWeb's "
    "older cabinets: Contract J.A.C.K, Adobe Acrobat Reader 4.05 and 5.1) listed without it, \".\" parts dropped (the VS 2008 "
    "self-extractor's \".\\install.exe\"); content and record as version 6's",
    cab_recognise, cab_list7, cab_decode6, cab_encoded_size, cab_encoder_open, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept
};

const vg_plugin vg_plugin_cab8 = {
    VG_PLUGIN_ABI, "CAB", 8,
    "Microsoft Cabinet (MSCF): as version 7, and a whole cabinet SET joined in one container (its cabinets back to back, "
    "in order: NAM's Internet Explorer 4 IE4_1..5.CAB) read as one: folders continued from one cabinet into the next "
    "decoded as one folder, a frame split over two cabinets as one frame, every file listed once; record layout CAB/8 "
    "for a set; and an LZX folder the carried compressor does not make tried with a new one (method 7, layout CAB/8)",
    cab_recognise, cab_list8, cab_decode8, cab_encoded_size8, cab_encoder_open8, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* ---- record_kept (vgplugin.h). Per folder: stored (0) and LZX folders made again by a MAKECAB or ITSS compressor
 * (methods 2, 5, 7: a window and partition, a variant) are exact; an MSZIP block's unit counts by vgu_record_kept (a
 * family unit 0, a token, model or 7-Zip unit kept, its tail with it); an LZX token folder (3) keeps its blocks' token
 * records and its trees section; payloads kept as they are (methods 4 and 6) are kept. The block sizes, checksums and
 * reserves, the head (the cabinet's bytes outside its folders' data) and the index are layout. The index is read without
 * a content (eidx_parse skips the content's size check for UINT64_MAX). ---- */
static uint64_t cab_record_kept_x(const vg_reader *record, int allow_set)
{
    char err[160];
    eidx X;
    if (eidx_read(&X, record, UINT64_MAX, allow_set, err, sizeof err)) return UINT64_MAX;
    uint64_t kept = 0;
    for (uint32_t f = 0; f < X.nfolders && kept != UINT64_MAX; ++f) {
        const efold *F = &X.f[f];
        const eblk *B = X.b + F->first;
        if (F->method == M_MSZIP)
            for (uint64_t k = 0; k < F->nblocks && kept != UINT64_MAX; ++k) {
                uint64_t u = vgu_record_kept(record, B[k].seg_at, B[k].seg_n);
                kept = u == UINT64_MAX ? UINT64_MAX : kept + u;
            }
        else if (F->method == M_LZX_TOKENS || F->method == M_RAW || F->method == M_KEPT) {
            for (uint64_t k = 0; k < F->nblocks; ++k) kept += B[k].seg_n;
            if (F->method == M_LZX_TOKENS) kept += F->trees_n;
        }
    }
    eidx_free(&X);
    return kept;
}
static uint64_t cab_record_kept(const vg_reader *record) { return cab_record_kept_x(record, 0); }
static uint64_t cab_record_kept8(const vg_reader *record) { return cab_record_kept_x(record, 1); }

/* version 9 (arc-cutshort): see VERSION 9 at the top of this file */
static int cab_cut(const vg_reader *r, uint64_t *need)
{
    uint8_t h[36];
    if (r->size < 36 || rread(r, 0, h, 36) || memcmp(h, "MSCF", 4) != 0 || h[25] != 1) return 0;
    uint64_t *st = malloc((CAB_MAX_SET + 1) * sizeof *st);
    uint32_t n = 0;
    if (!st) return 0;
    int cut = 0;
    if (cab_set_walk(r, st, &n) == VG_OK && n >= 1 && (n == 1 || cab_recognise(r))) {
        const uint64_t s = st[n - 1];
        if (r->size - s >= 36 && !rread(r, s, h, 36) && !memcmp(h, "MSCF", 4) && h[25] == 1) {
            const uint64_t cb = le32(h + 8), files = le32(h + 16);
            if (cb >= 36 && files >= 36 && files <= cb && cb > r->size - s) { *need = s + cb; cut = 1; }
        }
    }
    free(st);
    return cut;
}

static int cab_recognise9(const vg_reader *r)
{
    uint64_t need;
    return cab_recognise(r) || cab_cut(r, &need);
}

static int cab_list9(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(c, &need)) { vg_cut_short(err, errlen, need, c->size); return VG_ERR; }
    return cab_list8(c, fn, user, err, errlen);
}

static int cab_decode9(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vx(container, content, record, 1, err, errlen, 1, 4, 1);
}

static void *cab_encoder_open9(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    const uint64_t k = cab_record_kept8(record);
    if (k != 0 && k != UINT64_MAX) { fail(err, errlen, "the record keeps %llu bytes (a fallback): version 9 closes no fallback", (unsigned long long)k); return NULL; }
    return cab_encoder_open8(content, record, err, errlen);
}

const vg_plugin vg_plugin_cab9 = {
    VG_PLUGIN_ABI, "CAB", 9,
    "Microsoft Cabinet (MSCF): as version 8 with no fallback (stored folders, zlib-family MSZIP, LZX by the MAKECAB or "
    "ITSS compressor made again exactly; anything else refused), and a cabinet cut short (its cbCabinet past the end) "
    "refused as \"cut short: the format says N bytes, the file has M\"",
    cab_recognise9, cab_list9, cab_decode9, cab_encoded_size8, cab_encoder_open9, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* VERSION 10 (arc-deflatezoo, 28 December): version 9's exact paths (stored folders, the zlib family's MSZIP units,
 * MAKECAB 1.00's and ITSS's LZX, a set joined, the cut-short refusal), and MSZIP blocks Microsoft's own compressor made
 * (FCI, cabarc, makecab: dizip.h's MSZIP mode, deflate.h's unit kind 8), each made again from the block before it.
 * Order per block: the zlib family first, then Microsoft's; once a folder's block was Microsoft's, Microsoft's first for
 * the next (the family is tried only when it fails), so a Microsoft folder costs one family search, not one a block.
 * Still refused: a block neither makes (Microsoft's compressor can choose a block's last match by bytes past the block
 * that its memory held and the cabinet does not: those blocks are refused, and the cabinet with them). The record is
 * version 9's layout (CAB/6 or CAB/8) with kind 8 units beside kind 2; version 9 cannot open a kind 8 unit's record
 * in builds before this one (an unknown unit kind). record_kept: 0 for kinds 2 and 8. */
static int cab_decode10(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vx(container, content, record, 1, err, errlen, 1, 4, 2);
}

const vg_plugin vg_plugin_cab10 = {
    VG_PLUGIN_ABI, "CAB", 10,
    "Microsoft Cabinet (MSCF): as version 9 (no fallback, cut short refused), and MSZIP blocks Microsoft's own compressor "
    "made, made again exactly from the block before each",
    cab_recognise9, cab_list9, cab_decode10, cab_encoded_size8, cab_encoder_open9, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* VERSION 11 (arc-deflatezoo, 29 December): version 10's exact paths (stored folders, the zlib family's MSZIP units,
 * MAKECAB 1.00's and ITSS's LZX, Microsoft's MSZIP from the block before, a set joined, the cut-short refusal), and the
 * rest of Microsoft's MSZIP: a match at a block's end compares bytes past the block that the cabinet does not hold, and
 * they are not kept bytes but the compressor's: 0x03 in the DirectX 9.0c redistributables' cabinets (2004: BDA, BDANT,
 * BDAXP, DirectX, dxnt), 0x00 in the August 2005 SDK's; and a block can need two or more blocks of warm-up (its chains
 * depend on the matches of the blocks before); DirectX 7's (2000) compares the block before's bytes at the same offsets
 * (a reused 32 KiB input buffer). Each MSZIP block is tried as version 10 tries it, then with the end byte 0x03, then
 * 0x00, then the block before's bytes, each with 1, 2 and 4 blocks of warm-up; the unit (kind 8, body version 2) names the byte and the
 * warm-up, and its history is up to 4 blocks of the folder before it (the encoder gives that to every unit of body
 * version 2, 32 KiB to every other). Found on Rise of Legends' eight DirectX cabinets (dizip.h). The record is version
 * 10's layout. record_kept: 0 for kinds 2 and 8. */
static int cab_decode11(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vx(container, content, record, 1, err, errlen, 1, 4, 3);
}

const vg_plugin vg_plugin_cab11 = {
    VG_PLUGIN_ABI, "CAB", 11,
    "Microsoft Cabinet (MSCF): as version 10 (no fallback, cut short refused), with Microsoft's MSZIP made again exactly "
    "at a block's end too (the byte its compressor compares past the block, and a longer warm-up, named in the record)",
    cab_recognise9, cab_list9, cab_decode11, cab_encoded_size8, cab_encoder_open9, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* VERSION 12 (arc-lzx, 29 December): version 11's exact paths, every one (stored folders; the zlib family's MSZIP units;
 * Microsoft's MSZIP from the blocks before, with the byte its compressor compares past a block and the warm-up named in
 * the unit; MAKECAB 1.00's and the ITSS compressor's LZX, carried on or started anew; a set joined; Quantum and folders
 * of cabinets the container does not hold refused; the cut-short refusal), with the LZX family's work bound raised from
 * 64 to 8192 match finder steps a byte (plus a million a folder). Nothing else
 * changes: the same record (layout CAB/6 or CAB/8, byte for byte as version 11's), record_kept 0 for it.
 * WHY. Microsoft's LZX "of today" is not another compressor. Windows' own cabinet.dll (Windows Server 2022's, build
 * 10.0.20348, run as a black box under Wine through its public FCI interface: tools in the arc-lzx report) makes LZX
 * exactly as the ITSS variant of the family does, at every window 15..21, over several folders, across window changes
 * between folders and windows that slide (2 to 6 MB probes): CAB 11 makes all of its cabinets again; the Cabinet SDK's
 * cabinet.dll of 1997 is the MAKECAB variant. What CAB 11 refused were folders whose input the family's match finder
 * walks long: a Windows update's WSUSSCAN.cab (Blood's KB4019990, 2017; the .NET 4 libraries' KB956250 and KB958488;
 * the Visual C++ 2015-2022 redistributable's) is one LZX folder holding package.cab, itself LZX: about 390 steps a byte
 * in its slowest frame and 88 over the folder, past version 11's bound (64 a byte and a million), so version 11 stopped
 * the compressor and refused a folder the ITSS variant makes bit for bit. Ordinary data can cost far more: the binary
 * trees degenerate on sorted text (lines of zero-padded numbers: 1,345 steps a byte for 16 digits a line, 2,617 for 12
 * over a larger file, 4,032 for 20), where Microsoft's compressor, which has no bound, still makes its cabinet. The
 * bound stays (the trees have no depth limit: hostile input could make the search quadratic) at 8192 a byte, about 27
 * microseconds a byte at most (the search runs ~300 million steps a second).
 * A version 12 record that needs the higher bound does not close under version 11's encoder (it stops at 64 a byte); a
 * version 11 record closes under version 12's. */
static int cab_decode12(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vxw(container, content, record, 1, err, errlen, 1, 4, 3, CAB_WORK12);
}

static void *cab_encoder_open12(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    const uint64_t k = cab_record_kept8(record);
    if (k != 0 && k != UINT64_MAX) { fail(err, errlen, "the record keeps %llu bytes (a fallback): version 12 closes no fallback", (unsigned long long)k); return NULL; }
    return cab_encoder_open_x(content, record, 1, CAB_WORK12, err, errlen);
}

const vg_plugin vg_plugin_cab12 = {
    VG_PLUGIN_ABI, "CAB", 12,
    "Microsoft Cabinet (MSCF): as version 11 (no fallback, cut short refused, Microsoft's MSZIP exact), with the LZX "
    "family's work bound raised to 8192 steps a byte: Windows update cabinets (WSUSSCAN.cab) and sorted text that "
    "Microsoft's cabinet.dll made, which version 11 stopped, made again exactly",
    cab_recognise9, cab_list9, cab_decode12, cab_encoded_size8, cab_encoder_open12, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* VERSION 13 (arc-misc5, 29 December): version 12's exact paths, every one (stored folders; the zlib family's MSZIP
 * units; Microsoft's MSZIP from the blocks before, with the stale window, 0x03, 0x00 or the block before's bytes past a
 * block's end and 1, 2 or 4 blocks of warm-up, with or without the search at 3 bytes left; MAKECAB 1.00's and the ITSS
 * compressor's LZX, carried on or started anew, at version 12's work bound; a set joined; Quantum and folders of
 * cabinets the container does not hold refused; the cut-short refusal), tried in version 12's order, and after all of
 * them one more reading of a block's end: DirectX 8.1's compressor (October 2001) compares the bytes 03 10 there
 * (dizip.h's DIZIP_PAST_HEAP: the size field of the heap entry after its input buffer, read 03 10 03 10 ...), with 1, 2
 * and 4 blocks of warm-up, without and with the search at 3 bytes left (deflate.h's VGU_X_MS3).
 * Found on RollerCoaster Tycoon 2's Install/DirectX/dxnt.cab (9,917,535 bytes, one MSZIP folder of 745 blocks), whose
 * block 541 versions 11 and 12 refuse: it ends with a run of 0x03, and its last match (5 bytes, 5 left) is taken 9,539
 * back, where the bytes after the run are 03 10; with 0x03 past the end the run 1 back reaches as far and is nearer. Of
 * the 65,536 two-byte beginnings exactly 03 10 picks 9,539 (study tools in the arc-misc5 report). The same reading makes
 * every block of RollerCoaster Tycoon 2's DirectX.cab, Splinter Cell's and F.E.A.R.'s dxnt.cab.
 * A block version 12 makes gets the same unit here (the new reading is tried last), so a version 12 record is a version
 * 13 record; a version 13 record whose units read 258 does not close under version 12 in builds before this one. The
 * record is version 12's layout (CAB/6 or CAB/8). record_kept: 0 for kinds 2 and 8. */
static int cab_decode13(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vxw(container, content, record, 1, err, errlen, 1, 4, 4, CAB_WORK12);
}

static void *cab_encoder_open13(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    const uint64_t k = cab_record_kept8(record);
    if (k != 0 && k != UINT64_MAX) { fail(err, errlen, "the record keeps %llu bytes (a fallback): version 13 closes no fallback", (unsigned long long)k); return NULL; }
    return cab_encoder_open_x(content, record, 1, CAB_WORK12, err, errlen);
}

const vg_plugin vg_plugin_cab13 = {
    VG_PLUGIN_ABI, "CAB", 13,
    "Microsoft Cabinet (MSCF): as version 12 (no fallback, cut short refused, Microsoft's MSZIP and LZX exact), with "
    "DirectX 8.1's MSZIP at a block's end too (its compressor compares 03 10 past the block)",
    cab_recognise9, cab_list9, cab_decode13, cab_encoded_size8, cab_encoder_open13, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept8
};

/* VERSION 14 (arc-quantum, 30 December): version 13's exact paths, every one, tried in version 13's order (stored folders;
 * the zlib family's MSZIP units; Microsoft's MSZIP from the blocks before with every reading of a block's end versions 11
 * to 13 know; MAKECAB 1.00's and the ITSS compressor's LZX, carried on or started anew, at version 12's work bound; a set
 * joined; folders of cabinets the container does not hold refused; the cut-short refusal), and QUANTUM FOLDERS MADE
 * AGAIN: a folder of compression type 2 is decoded (qtm.h) and each of its frames made again by the Quantum compressor
 * of Microsoft's tools at the folder's window and level (qtmenc.h: COMPRESS.EXE -zq's and the cabinet tool's, found by
 * differential testing against COMPRESS.EXE 2.50 of the Windows 98 Resource Kit, from Microsoft's public FTP). When every
 * frame is the same the folder is method 8 (M_QTM: its window and level, nothing else); when one is not, or the level is
 * one the compressor does not know (levels 1, 2 and 3 are known: 4 to 7 are a price-driven parse not made here), the
 * cabinet is refused as version 13 refuses it. Made by levels 1-3: Internet Explorer 4's IE4SHL95.CAB (NAM), the Word 95
 * viewer's VIEWER71 set (Shadow Warrior), MSXML 6's XML_Core.cab (Fallout 3's .NET 3.0, x86 and x64).
 * RECORD LAYOUT CAB/14 (index magic VGCABIX4, record magic VGCABRC2 or VGCABRC3 as for CAB/8): CAB/8's, with method 8
 * after a folder's checksums and reserves: its window bits (u8, 10..21) and level (u8). A cabinet with no Quantum folder
 * gets version 13's record byte for byte (layout CAB/6 or CAB/8), so a version 13 record is a version 14 record; a CAB/14
 * record does not open in versions 1-13. record_kept: 0 for method 8 (parameters only).
 * Random access: a Quantum folder's frame is made by running the compressor from the folder's start (its models and its
 * chains carry over); the frames made on the way are kept (CAB_KEEP bytes, as MAKECAB's) for the reads that follow. */
static int cab_decode14(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    uint64_t need;
    if (cab_cut(container, &need)) { vg_cut_short(err, errlen, need, container->size); return VG_ERR; }
    return cab_decode_vxq(container, content, record, 1, err, errlen, 1, 4, 4, CAB_WORK12, 1);
}

static uint64_t cab_record_kept14(const vg_reader *record) { return cab_record_kept_x(record, 2); }
static uint64_t cab_encoded_size14(const vg_reader *content, const vg_reader *record, char *err, size_t errlen) { return cab_encoded_size_x(content, record, 2, err, errlen); }

static void *cab_encoder_open14(const vg_reader *content, const vg_reader *record, char *err, size_t errlen)
{
    const uint64_t k = cab_record_kept14(record);
    if (k != 0 && k != UINT64_MAX) { fail(err, errlen, "the record keeps %llu bytes (a fallback): version 14 closes no fallback", (unsigned long long)k); return NULL; }
    return cab_encoder_open_x(content, record, 2, CAB_WORK12, err, errlen);
}

const vg_plugin vg_plugin_cab14 = {
    VG_PLUGIN_ABI, "CAB", 14,
    "Microsoft Cabinet (MSCF): as version 13 (no fallback, cut short refused, Microsoft's MSZIP and LZX exact), with "
    "Quantum folders made again by Microsoft's Quantum compressor at levels 1 to 3 (layout CAB/14)",
    cab_recognise9, cab_list9, cab_decode14, cab_encoded_size14, cab_encoder_open14, cab_encode, enc_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs */,
    .record_kept = cab_record_kept14
};
