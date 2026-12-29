/* rar.c - the RAR format plugin (vgplugin.h): RAR archives of the 1.5-4.x header format (RAR4, "Rar!\x1A\x07\x00") and of
 * RAR 5.0 ("Rar!\x1A\x07\x01\x00"), single archives and VOLUME SETS. Version 1 takes archives whose every file is STORED;
 * versions 2 and 3 also those with files compressed by RAR 2.9 to 4.x (below).
 *
 * THE FORMAT, RAR4. A 7-byte marker, then blocks. A block is HEAD_CRC (16 bits: the low half of the CRC-32 of the header
 * from its type to its end), HEAD_TYPE (8), HEAD_FLAGS (16), HEAD_SIZE (16), the rest of the header, then, when flag
 * 0x8000 is set (and always for file and service blocks), ADD_SIZE bytes of data: a file block (0x74) and a service block
 * (0x7A: comments "CMT", recovery records "RR", NTFS streams "STM", ...) give it as PACK_SIZE (32 bits right after the
 * base header, its high half in HIGH_PACK_SIZE with flag 0x100), any other block as the 32 bits after the base header.
 * Types: 0x72 the marker (a new volume begins), 0x73 the main header (flags: 0x01 a volume, 0x08 solid, 0x80 encrypted
 * headers, 0x100 the first volume), 0x74 a file, 0x75 an old comment, 0x76 old authenticity, 0x77 an old service block,
 * 0x78 an old recovery record, 0x79 old authenticity, 0x7A a service block, 0x7B the end of the archive (flag 0x01:
 * another volume follows). A file header: PACK_SIZE, UNP_SIZE, HOST_OS, FILE_CRC, FTIME, UNP_VER, METHOD (0x30 stored,
 * 0x31-0x35 compressed), NAME_SIZE, ATTR, [HIGH_PACK_SIZE, HIGH_UNP_SIZE with 0x100], the name, ... Its flags: 0x01
 * continued from the previous volume, 0x02 continued in the next, 0x04 encrypted, 0x10 solid, 0xE0 the dictionary (0xE0
 * all set: a folder), 0x200 a Unicode name (the name's bytes, a NUL, then RAR's compressed UTF-16; no NUL: UTF-8).
 *
 * THE FORMAT, RAR5. An 8-byte signature, then blocks: CRC-32 (of what follows up to the header's end), the header's size
 * (a varint: 7 bits a byte, low first), then the header: type, flags (0x01 an extra area, 0x02 a data area, 0x08 data
 * continued from the previous volume, 0x10 continued in the next), [extra area size], [data size], the type's fields, the
 * extra area; then the data. Types: 1 main (archive flags: 0x01 a volume, 0x02 its number follows), 2 a file, 3 a service
 * (QO quick open, RR recovery, CMT, STM, ACL), 4 encryption (the headers are encrypted), 5 the end (flag 0x01: another
 * volume follows). A file header: file flags (0x01 a folder, 0x02 a time, 0x04 a CRC-32), unpacked size, attributes,
 * [time], [CRC-32], compression info (bits 7-9 the method: 0 stored), host OS, the name (UTF-8); an extra record of type
 * 1 means it is encrypted.
 *
 * VOLUME SETS. A set is ONE container: its volumes back to back in volume order (name.rar, name.r00, name.r01, ... or
 * name.part1.rar, name.part2.rar, ...); the host joins them and splits what encode makes at the volumes' own sizes. A
 * volume ends at its end block (or, without one, where the next volume's marker or signature begins); after the end block
 * of a volume that says another follows, the next volume must begin. A file split over volumes is one member: its pieces
 * (each with its own file header) back to back.
 *
 * MEMBERS: every file (not folders: implied by the paths), named as segrec.h's listing names them ('\' and '/' separate;
 * UTF-8 kept, else Windows-1252), at its data in the content. CONTENT: every file's data in archive order.
 *
 * RECORD (layout RAR/1: segrec.h, trailer magic "VGRAR001"): SR_RAW segments for every byte that is not a stored file's
 * data (markers, headers, service blocks with their data: comments, quick-open caches, recovery records; bytes after the
 * last end block), SR_STORED for each stored file's data (each piece of a split file). No head, no coded kind.
 *
 * Refused (version 1): a file that is compressed or encrypted, encrypted headers, a header whose CRC does not hold, a
 * split file whose pieces do not follow one another, a set whose next volume is missing, sizes past the container.
 *
 * VERSION 2 lists and makes the stored archives as version 1 does, and also reads files compressed by RAR 2.9 to 4.x
 * (RAR4 file headers with UNP_VER 29 or 36, methods 0x31-0x35), decoded by rar3.h (LZ blocks, PPMd blocks, the standard
 * filters); a solid archive's files (file flag 0x10) run on from the file before, stored files leaving the decoder's state
 * as it is. A compressed file's CONTENT is its decoded bytes (in archive order with the stored ones), checked against the
 * CRC-32 its last piece's header gives: a file that does not decode, or whose CRC does not hold, refuses the archive (the
 * whole archive: list states each file's size from its header, so a member cannot be left out). Its packed bytes are cut
 * into UNITS (rar3.h: runs of whole tokens, cut at every volume boundary and at about 8 MiB of output, and each PPM block
 * on its own): an LZ unit is a coded segment (kind 3) whose record bytes are its R3LZ/1 record, a PPM block that starts
 * a model one of kind 4 (its R3PPM/1 record); a unit no rebuild makes again is SR_KEEP (its packed bytes kept, its decoded
 * bytes in the content: the per-unit fallback), as is a PPM block that goes on with an earlier block's model or that runs
 * over a volume boundary (one kept segment per volume, its decoded bytes with the first). RECORD (layout RAR/2): segrec.h,
 * trailer magic "VGRAR002", the RAW and STORED segments of version 1 and those coded and kept units. Refused: a file
 * compressed by RAR 1.5 to 2.6 (UNP_VER 15, 20, 26) or by RAR 5 (RAR5's methods 1-5), a filter program that is not one of
 * the standard ones.
 *
 * VERSION 3 decodes as version 2; its LZ units are R3LZ/2 (rar3.h: each explicit distance the nearest place that matches,
 * found again by a model of the match finder over the window, and so not kept). Such a unit's record bytes are its WINDOW
 * SPEC (varints: the number of parts, then per part, oldest first, how many segments back it is and how many bytes it
 * gives, the last bytes of that segment's window bytes: a coded LZ unit's content with its transforms undone, rar3.h's
 * r3_window, a kept or PPM unit's content), then its R3LZ/2 record; the window is the group's last bytes up to its
 * dictionary, starting again at every file that is not solid. RECORD (layout RAR/3): as RAR/2 with trailer magic
 * "VGRAR003". Version 3's records are smaller and its rebuild slower (the window is hashed again for each unit made):
 * version 2 is the fast layout.
 *
 * VERSION 6 decodes as version 5 and also reads RAR5 files compressed by RAR 5.0's own method (methods 1-5, format
 * version 0; rar5lz.h): each such file, not solid and at most SR_MAX_SEG bytes packed and unpacked, decoded whole and
 * made again from its R5LZ/2 record (its parse kept, matches at the longest nearest place and distances at the nearest
 * place of their length predicted): a coded segment of kind 9 when its data is one piece, else kept (one kept segment per
 * volume piece, the decoded bytes with the first). RECORD (layout RAR/6): as version 5's with trailer magic "VGRAR006".
 * Refused: a solid file compressed by RAR 5.0, format version 1 (RAR 7's larger dictionaries), a file larger than
 * SR_MAX_SEG.
 *
 * VERSION 7 decodes as version 6 and also reads ENCRYPTED RAR4 archives whose password the program that ships them gives
 * in the clear (USER 12-14: keys a program ships may be used): files encrypted by RAR 2.9 to 4.x (file flag 0x04 with a
 * salt, flag 0x400; UNP_VER 29 or 36) and archives whose headers are encrypted too (main header flag 0x80: every block
 * after the main header is its 8-byte salt, then the header AES-encrypted, padded to 16 bytes), under rarcrypt.h's
 * cipher. The passwords tried are RAR_PASSWORDS below (DxWnd's three); an archive under any other is refused as versions 1
 * to 6 refuse it ("an encrypted file", "the headers are encrypted"). Encrypted headers are kept as they are (RAW: a few
 * bytes each), the names and sizes read from their decrypted copies. An encrypted file (its data one piece, at most
 * SR_MAX_SEG bytes, a multiple of 16) is decrypted, decoded (stored, or RAR 2.9 compression on the decoder the
 * archive's other files share, so a solid group runs on) and checked against its CRC-32; it is then ONE coded segment of
 * kind K_AES over its encrypted data: content its decoded bytes, record bytes (layout RAR/7's K_AES): a varint and the
 * password's bytes, the 8-byte salt, a varint WINDOW size (the file's dictionary, at most 4 MiB), a varint count of
 * UNITS, then per unit varints kind, packed bytes, decoded bytes and: kind 0 an LZ unit, its R3LZ/1 record's length and
 * the record; kind 1 a PPM block that starts a model, its R3PPM/1 record's length and the record; kind 2 its packed bytes
 * kept as they are; kind 3 stored bytes (the decoded bytes as they are); kind 4 an LZ unit as R3LZ/3 (rar3.h: the
 * distances and longest matches found again) over the WINDOW of the file's units before it, its record's length and the
 * record. The window starts empty for each encrypted file and takes, after each unit, its window bytes (a kind 0 or 4
 * unit's: r3_window of its record; any other's: its decoded bytes), keeping the last WINDOW of them; a solid file's units
 * that reach into the files before it are not kind 4 (they are kind 0, or kept). The generator makes the units' packed
 * bytes again (rar3.h), the padding with them (a kept unit or the last unit's tail), and encrypts them. A file whose segment does not come back exactly is kept (SR_KEEP: its encrypted
 * bytes, its decoded bytes in the content). RECORD (layout RAR/7): as version 6's with trailer magic "VGRAR007" and
 * K_AES. Refused: an encrypted file split over volumes, of an older cipher (no salt, or RAR 2.0's), or larger than
 * SR_MAX_SEG; a solid file whose password differs from the file's before it.
 *
 * VERSION 8 (arc-cutshort, 28 December): version 7's exact paths, no fallback, and a container CUT SHORT named.
 * Lists as version 7 and decodes as version 7 where version 7's record keeps nothing (record_kept 0: stored files, the
 * headers and service blocks as they are, recovery records computed, encrypted stored files whose size is whole cipher
 * blocks), with the same record byte for byte (layout RAR/7, trailer "VGRAR007"). Refused instead of kept (USER 12-28, no
 * fallbacks): a compressed file of any method (RAR 1.5 to 5: no encoder here makes WinRAR's output again, and version 7
 * kept its parse or its packed bytes), an encrypted file's padding, an encrypted file not made again exactly. The encoder
 * closes only RAR/7 records that keep nothing.
 * CUT SHORT: a RAR4 or RAR5 archive (or set) whose walk, from its signature, meets a block that runs past the container's
 * end is refused, in list and decode, with exactly "cut short: the format says N bytes, the file has M" (cutshort.h),
 * where M is the container's size and N where that block ends:
 *   RAR4  a block after the main header, of a known type (0x74 to 0x7B), whose HEAD_SIZE runs past the end: N is its
 *         start plus HEAD_SIZE; or a block whose header reads whole with its CRC holding and whose data (PACK_SIZE with
 *         HIGH_PACK_SIZE, or ADD_SIZE) runs past the end: N is its start plus its header plus its data;
 *   RAR5  a block after the main header whose header (CRC, size, then a type 1 to 5) runs past the end: N is its start
 *         plus the CRC's 4 bytes, the size's own varint bytes and the size; or a block whose header reads whole with its CRC holding and whose data size
 *         runs past the end: N is its start plus its header plus its data.
 * The first such block in the walk names N. Not cut short (as version 7): fewer than 7 bytes after the last block (no
 * block's), a main header cut (no RAR archive: recognise, version 7's, needs the main header whole), an end block saying
 * another volume follows that is not there, encrypted headers (version 7 refuses one that does not read whole).
 *
 * VERSION 9 (arc-rarexact, 28-29 December): version 8's exact paths, with the same record for them (layout RAR/7,
 * "VGRAR007", which version 9's encoder also closes), and RAR4 files compressed by WinRAR 3.50-4.11's -m1 with the 64 KiB
 * dictionary, not solid, made again exactly by rar29x.h's encoder (found by differential testing against RARLAB's
 * programs run as black boxes): such an archive's record is layout RAR/9 ("VGRAR009"), the kinds of RAR/7 plus K_X29.
 * The file is decoded by rar3.h while a planning encoder makes the stream again, block by block; the stream is cut into
 * K_X29 segments at volume boundaries and every 56 MiB, each segment's content running to 276 bytes past the end of the
 * block that holds its last packed byte (the encoder's look-ahead); its record bytes (layout X29/1, x29_rec below) are
 * parameters and a restart point (rar29x.h), record_kept 0. Every segment is checked by its generator before it is put; a
 * stream the encoder does not make exactly is refused, never kept. Refused too, with the method and dictionary named:
 * any other RAR 2.9 compression, RAR 2.0, RAR 5.0, an encrypted compressed file (the reasons version 8 gave).
 *
 * VERSION 10 (arc-rarm3, 29-30 December): version 9's exact paths (its decode and encode; records RAR/7 and RAR/9 still
 * closed), and RAR4 files compressed by WinRAR 3.x's -m3 to -m5 (methods 0x33-0x35, UNP_VER 29, not encrypted, each file
 * one piece) made again by rar29m3.h, a model of WinRAR 3.60-4.11's one-thread engine found by differential testing. A
 * SOLID GROUP (a file that is not solid and the solid files after it, one method and dictionary) is decoded whole by
 * rar3.h, each file's mode found (no PPM block: LZ; one PPM block and no literal: PPM; a filter or both kinds: refused),
 * made again whole by rar29m3.h and compared byte for byte; then each file is a K_M3 segment over its packed data (content
 * its decoded bytes, record bytes layout M3/1: m3_rec below, parameters only, record_kept 0). The record is layout RAR/10
 * ("VGRAR010"). A group the model does not make exactly is refused, never kept, naming the method, dictionary and files.
 * Seeking: a K_M3 segment's generator makes its whole group (at most M3E_MAX_GROUP bytes) from the group's segments.
 * Bounds: at most VG_MAX_MEMBERS files, a header of at most 2 MiB; every size is checked against the container's.
 */
#include "rar20.h"
#include "rar3.h"
#include "rar3ppm.h"
#include "rar5lz.h"
#include "rar29x.h"
#include "rar29m3.h"
#include "rarcrypt.h"
#include "cutshort.h"
#include "segrec.h"
#include "vgplugin.h"

#include <zlib.h>

#include <stdlib.h>
#include <string.h>

#define HDR_MAX (2u << 20)

/* (version 7) passwords programs ship in the clear for their own RAR archives: DxWnd 2.06.15's cdtools.rar ("cdtools",
 * its cdtools.txt), injectAPC.rar ("injectAPC", its injectapc.txt) and proxy/proxy.rar ("proxy", proxy/readme.txt) */
static const char *const RAR_PASSWORDS[] = { "cdtools", "injectAPC", "proxy" };
#define NPASSWORDS (sizeof RAR_PASSWORDS / sizeof RAR_PASSWORDS[0])

/* ---- the archive's structure, as both header formats give it ----------------------------------------------------- */

typedef struct rpiece {        /* a run of the container: RAW, or a file's (piece of) data */
    uint64_t at, n;
    uint32_t file;             /* its file (UINT32_MAX: RAW) */
} rpiece;

typedef struct rfile {
    char *name;                /* UTF-8 or raw bytes as the archive has them (segrec's listing names them) */
    size_t namen;
    uint64_t unp;              /* its unpacked size as its header states */
    uint64_t data;             /* the bytes of its data seen (every piece) */
    uint32_t method;           /* RAR4: 0x30-0x35; RAR5: 0-5 */
    uint32_t ver;              /* RAR4: UNP_VER; RAR5: the algorithm (compression info bits 0-5) */
    uint32_t dict;             /* the dictionary in KiB */
    uint8_t rar5, solid, open; /* open: its last piece said it continues in the next volume */
    uint8_t hascrc;
    uint32_t crc;              /* its last piece's CRC-32 (the whole file's) */
    uint8_t enc;               /* (version 7) encrypted: RAR 2.9's AES under salt */
    unsigned char salt[8];
} rfile;

typedef struct rrinfo {         /* a recovery record's data (versions 4 and 5 compute it) */
    int kind;                  /* 4: RAR 3.x's (512-byte sectors, CRCs, XOR parity) */
    uint64_t data_at, data_n;  /* its data in the container */
    uint64_t prot_at, prot_n;  /* the bytes it protects: its volume's, up to its header */
    uint64_t rec, tot;         /* kind 4: parity sectors, sectors; kind 5: parity shards, data shards */
    uint64_t shard;            /* kind 5: the shard size */
} rrinfo;

typedef struct rkey { int pw; unsigned char salt[8]; rc3_key k; } rkey;   /* (version 7) a derived key */

typedef struct rarc {
    rpiece *p; size_t np, cp;
    rfile *f; size_t nf, cf;
    uint32_t vols;
    rrinfo *rr; size_t nrr, crr;
    int crypt;                 /* (version 7) encrypted files and headers are read */
    int cut;                   /* (version 8) a header or data running past the container's end: "cut short" */
    int nofb;                  /* (version 8) no fallback: an encrypted file's kept padding or a kept segment refused */
    int hpw;                   /* (version 7) the encrypted headers' password (RAR_PASSWORDS), or -1 */
    int fpw;                   /* (version 7) the password the last encrypted file decoded with, or -1 */
    rkey *keys; size_t nkeys, ckeys;
} rarc;

/* (version 7) the key of password pw (RAR_PASSWORDS) and a salt, derived once per archive; NULL: out of memory */
static const rc3_key *key_for(rarc *a, int pw, const unsigned char salt[8])
{
    for (size_t i = 0; i < a->nkeys; ++i)
        if (a->keys[i].pw == pw && !memcmp(a->keys[i].salt, salt, 8)) return &a->keys[i].k;
    if (a->nkeys == a->ckeys) {
        size_t c = a->ckeys ? a->ckeys * 2 : 4;
        rkey *q = realloc(a->keys, c * sizeof *q);
        if (!q) return NULL;
        a->keys = q; a->ckeys = c;
    }
    rkey *k = &a->keys[a->nkeys];
    k->pw = pw;
    memcpy(k->salt, salt, 8);
    if (rc3_derive(&k->k, RAR_PASSWORDS[pw], strlen(RAR_PASSWORDS[pw]), salt)) return NULL;
    a->nkeys++;
    return &k->k;
}

static void rarc_free(rarc *a)
{
    for (size_t i = 0; i < a->nf; ++i) free(a->f[i].name);
    free(a->rr);
    free(a->p);
    free(a->f);
    free(a->keys);
    memset(a, 0, sizeof *a);
}

static int add_piece(rarc *a, uint64_t at, uint64_t n, uint32_t file)
{
    if (!n) return 0;
    if (file == UINT32_MAX && a->np && a->p[a->np - 1].file == UINT32_MAX && a->p[a->np - 1].at + a->p[a->np - 1].n == at) {
        a->p[a->np - 1].n += n;
        return 0;
    }
    if (a->np == a->cp) {
        size_t c = a->cp ? a->cp * 2 : 64;
        rpiece *q = realloc(a->p, c * sizeof *q);
        if (!q) return -1;
        a->p = q; a->cp = c;
    }
    a->p[a->np++] = (rpiece){ at, n, file };
    return 0;
}

static int add_file(rarc *a, rfile *f)
{
    if (a->nf >= VG_MAX_MEMBERS) return -1;
    if (a->nf == a->cf) {
        size_t c = a->cf ? a->cf * 2 : 16;
        rfile *q = realloc(a->f, c * sizeof *q);
        if (!q) return -1;
        a->f = q; a->cf = c;
    }
    a->f[a->nf++] = *f;
    return 0;
}

static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; }

static const unsigned char SIG4[7] = { 'R', 'a', 'r', '!', 0x1A, 0x07, 0x00 };
static const unsigned char SIG5[8] = { 'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00 };

/* 4 or 5: a RAR signature at `at`; 0: none */
static int sig_at(const vg_reader *c, uint64_t at)
{
    unsigned char s[8];
    if (at > c->size || c->size - at < 7 || sr_rd(c, at, s, 7) != VG_OK || memcmp(s, SIG4, 6) != 0) return 0;
    if (s[6] == 0) return 4;
    if (s[6] == 1 && c->size - at >= 8 && sr_rd(c, at, s, 8) == VG_OK && s[7] == 0) return 5;
    return 0;
}

/* a RAR4 Unicode name: name[0, n) holds the plain name, a NUL, then RAR's coding of UTF-16 units; out: UTF-8 */
static size_t utf8_put(unsigned char *o, uint32_t u)
{
    if (u < 0x80) { o[0] = (unsigned char)u; return 1; }
    if (u < 0x800) { o[0] = (unsigned char)(0xC0 | u >> 6); o[1] = (unsigned char)(0x80 | (u & 63)); return 2; }
    if (u < 0x10000) { o[0] = (unsigned char)(0xE0 | u >> 12); o[1] = (unsigned char)(0x80 | (u >> 6 & 63)); o[2] = (unsigned char)(0x80 | (u & 63)); return 3; }
    o[0] = (unsigned char)(0xF0 | u >> 18); o[1] = (unsigned char)(0x80 | (u >> 12 & 63)); o[2] = (unsigned char)(0x80 | (u >> 6 & 63)); o[3] = (unsigned char)(0x80 | (u & 63));
    return 4;
}

static char *unicode_name(const unsigned char *name, size_t n, size_t *outn)
{
    size_t plain = 0;
    while (plain < n && name[plain]) ++plain;
    if (plain == n) {   /* no NUL: the name is UTF-8 */
        char *o = malloc(n + 1);
        if (!o) return NULL;
        memcpy(o, name, n); o[n] = 0; *outn = n;
        return o;
    }
    const unsigned char *enc = name + plain + 1;
    size_t encn = n - plain - 1, ep = 0, dp = 0, maxd = plain > 0 ? 2 * plain + 512 : 512;
    uint16_t *w = malloc(maxd * sizeof *w);
    if (!w) return NULL;
    unsigned high = encn ? enc[ep++] : 0, flags = 0, fbits = 0;
    while (ep < encn && dp < maxd) {
        if (!fbits) { flags = enc[ep++]; fbits = 8; }
        switch (flags >> 6) {
        case 0: if (ep < encn) w[dp++] = enc[ep++]; else ep = encn; break;
        case 1: if (ep < encn) w[dp++] = (uint16_t)(enc[ep++] + (high << 8)); else ep = encn; break;
        case 2: if (ep + 1 < encn) { w[dp++] = (uint16_t)(enc[ep] | enc[ep + 1] << 8); ep += 2; } else ep = encn; break;
        default: {
            if (ep >= encn) { ep = encn; break; }
            unsigned len = enc[ep++];
            if (len & 0x80) {
                if (ep >= encn) { ep = encn; break; }
                unsigned corr = enc[ep++];
                for (len = (len & 0x7f) + 2; len > 0 && dp < maxd; --len, ++dp)
                    w[dp] = (uint16_t)(((dp < plain ? name[dp] : 0) + corr) & 0xff) | (uint16_t)(high << 8);
            } else {
                for (len += 2; len > 0 && dp < maxd; --len, ++dp) w[dp] = dp < plain ? name[dp] : 0;
            }
        }
        }
        flags = (flags << 2) & 0xff;
        fbits -= 2;
    }
    unsigned char *o = malloc(dp * 3 + 1);
    if (!o) { free(w); return NULL; }
    size_t k = 0;
    for (size_t i = 0; i < dp; ++i) {
        uint32_t u = w[i];
        if (!u) break;
        if (u >= 0xD800 && u < 0xDC00 && i + 1 < dp && w[i + 1] >= 0xDC00 && w[i + 1] < 0xE000) { u = 0x10000 + ((u - 0xD800) << 10) + (w[i + 1] - 0xDC00u); ++i; }
        else if (u >= 0xD800 && u < 0xE000) u = 0xFFFD;
        k += utf8_put(o + k, u);
    }
    o[k] = 0;
    free(w);
    *outn = k;
    return (char *)o;
}

/* the file a piece continues: the last file, when it is open (continued in this volume) */
static int continue_file(rarc *a, const char *name, size_t namen, uint32_t *fi)
{
    if (!a->nf) return -1;
    rfile *f = &a->f[a->nf - 1];
    if (!f->open || f->namen != namen || memcmp(f->name, name, namen) != 0) return -1;
    *fi = (uint32_t)(a->nf - 1);
    return 0;
}

/* ---- RAR4 ---------------------------------------------------------------------------------------------------------- */

/* walks one RAR4 volume from its marker at `at`; *next: where it ends; *more: its end block says another follows */
static int walk4(const vg_reader *c, rarc *a, uint64_t at, uint64_t *next, int *more, char *err, size_t errlen)
{
    unsigned char *h = malloc(HDR_MAX);
    if (!h) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    int rc = VG_ERR, seen_main = 0, hdr_enc = 0;
    *more = 0;
    if (add_piece(a, at, 7, UINT32_MAX)) goto oom;
    uint64_t p = at + 7;
    while (p < c->size) {
        if (c->size - p < 7) break;   /* a few bytes after the last block: no block's */
        unsigned type, flags, hs;
        uint64_t hl;                  /* the header's bytes in the container (version 7, encrypted: its salt and padding too) */
        if (hdr_enc) {
            /* (version 7) the salt, then the header encrypted and padded to 16 bytes */
            unsigned char salt[8];
            if (c->size - p < 24) break;
            if (sr_rd(c, p, salt, 8) != VG_OK) goto bad;
            int found = -1;
            for (int pw = a->hpw >= 0 ? a->hpw : 0; pw < (int)NPASSWORDS && found < 0; ++pw) {
                const rc3_key *k = key_for(a, pw, salt);
                if (!k) goto oom;
                if (sr_rd(c, p + 8, h, 16) != VG_OK) goto bad;
                rc3_decrypt(k, h, 16);
                hs = rd16(h + 5);
                uint64_t n = ((uint64_t)hs + 15) & ~(uint64_t)15;
                if (hs >= 7 && n <= HDR_MAX && n <= c->size - p - 8 && sr_rd(c, p + 8, h, (size_t)n) == VG_OK) {
                    rc3_decrypt(k, h, (size_t)n);
                    if ((crc32(0, h + 2, hs - 2) & 0xffff) == rd16(h)) { found = pw; hl = 8 + n; }
                }
                if (a->hpw >= 0) break;   /* (one password for an archive's headers) */
            }
            if (found < 0) {
                if (a->hpw >= 0) goto bad;
                sr_seterr(err, errlen, "rar: the headers are encrypted with a password this plugin does not know"); goto fail;
            }
            a->hpw = found;
            type = h[2]; flags = rd16(h + 3); hs = rd16(h + 5);
        } else {
            if (sr_rd(c, p, h, 7) != VG_OK) goto bad;
            type = h[2]; flags = rd16(h + 3); hs = rd16(h + 5);
            if (type == 0x72 && !memcmp(h, SIG4, 7)) break;   /* the next volume's marker */
            if (hs >= 7 && hs > c->size - p && a->cut && seen_main && type >= 0x74 && type <= 0x7B) {
                vg_cut_short(err, errlen, p + hs, c->size); goto fail;   /* (version 8) a block's header past the end */
            }
            if (hs < 7 || hs > c->size - p) goto bad;
            if (sr_rd(c, p, h, hs) != VG_OK) goto bad;
            hl = hs;
        }
        if (type < 0x73 || type > 0x7B) {
            if (!seen_main) goto bad;
            break;   /* not a block: what follows is no block's */
        }
        const int crc_ok = (crc32(0, h + 2, hs - 2) & 0xffff) == rd16(h);
        if (!crc_ok) {
            if (type == 0x73 || type == 0x74) { sr_seterr(err, errlen, "rar: a header's CRC does not hold at %llu", (unsigned long long)p); goto fail; }
        }
        uint64_t add = 0;
        if (type == 0x74 || type == 0x7A) {
            if (hs < 32) goto bad;
            add = rd32(h + 7);
            if (flags & 0x100) { if (hs < 40) goto bad; add |= (uint64_t)rd32(h + 32) << 32; }
        } else if (flags & 0x8000) {
            if (hs < 11) goto bad;
            add = rd32(h + 7);
        }
        if (add > c->size - p - hl) {
            /* (version 8) a block whose header reads whole, its CRC holding, and whose data runs past the end */
            if (a->cut && crc_ok && (seen_main || type == 0x73)) { vg_cut_short(err, errlen, p + hl + add, c->size); goto fail; }
            goto bad;
        }
        if (type == 0x73) {
            seen_main = 1;
            if (flags & 0x80) {
                if (!a->crypt) { sr_seterr(err, errlen, "rar: the headers are encrypted"); goto fail; }
                if (hdr_enc) goto bad;
                hdr_enc = 1;   /* (version 7) every block after this one */
            }
        }
        if (!seen_main) goto bad;
        if (type == 0x74) {
            uint64_t unp = rd32(h + 11);
            unsigned ver = h[24], method = h[25], nsz = rd16(h + 26);
            size_t q = 32;
            if (flags & 0x100) { unp |= (uint64_t)rd32(h + 36) << 32; q = 40; }
            if (nsz > hs - q) goto bad;
            int dir = (flags & 0xE0) == 0xE0;
            if ((flags & 0x04) && !a->crypt) { sr_seterr(err, errlen, "rar: an encrypted file"); goto fail; }
            if ((flags & 0x04) && (!(flags & 0x400) || (ver != 29 && ver != 36) || q + nsz + 8 > hs)) {
                sr_seterr(err, errlen, "rar: an encrypted file of a cipher before RAR 2.9's (version 7 reads RAR 2.9's AES)"); goto fail;
            }
            if (add_piece(a, p, hl, UINT32_MAX)) goto oom;
            if (!dir) {
                char *name;
                size_t namen;
                if (flags & 0x200) name = unicode_name(h + q, nsz, &namen);
                else if ((name = malloc(nsz + 1)) != NULL) { memcpy(name, h + q, nsz); name[nsz] = 0; namen = nsz; }
                if (!name) goto oom;
                uint32_t fi;
                if (flags & 0x01) {
                    if (continue_file(a, name, namen, &fi)) { free(name); sr_seterr(err, errlen, "rar: a piece of a file continues none (a volume missing?)"); goto fail; }
                    free(name);
                } else {
                    if (a->nf && a->f[a->nf - 1].open) { free(name); sr_seterr(err, errlen, "rar: a split file's next piece is missing"); goto fail; }
                    rfile f = { name, namen, unp, 0, method, ver, 64u << ((flags >> 5) & 7), 0, (uint8_t)(flags & 0x10 ? 1 : 0), 0, 0, 0, 0, { 0 } };
                    if (add_file(a, &f)) { free(name); goto oom; }
                    fi = (uint32_t)(a->nf - 1);
                }
                rfile *f = &a->f[fi];
                if (f->method != method) { sr_seterr(err, errlen, "rar: a split file's pieces differ in method"); goto fail; }
                if (flags & 0x04) { f->enc = 1; memcpy(f->salt, h + q + nsz, 8); }
                f->open = (flags & 0x02) ? 1 : 0;
                f->data += add;
                f->hascrc = 1;
                f->crc = rd32(h + 16);
                if (add_piece(a, p + hl, add, add ? fi : UINT32_MAX)) goto oom;
            } else if (add_piece(a, p + hl, add, UINT32_MAX)) goto oom;
        } else {
            if (add_piece(a, p, hl + add, UINT32_MAX)) goto oom;
            /* a RAR 3.x recovery record: "RR", then "Protect+", the parity sectors (32 bits), the sectors (64 bits) */
            unsigned nsz = type == 0x7A && hs >= 32 ? rd16(h + 26) : 0, q0 = (flags & 0x100) ? 40 : 32;
            if (!hdr_enc && type == 0x7A && nsz == 2 && hs >= q0 + 2 + 20 && !memcmp(h + q0, "RR", 2) && !memcmp(h + q0 + 2, "Protect+", 8)) {
                uint64_t rec = rd32(h + q0 + 10), tot = rd32(h + q0 + 14) | (uint64_t)rd32(h + q0 + 18) << 32, prot = p - at;
                if (rec && rec <= 0x100000 && tot == (prot + 511) / 512 && add == 2 * tot + 512 * rec) {
                    if (a->nrr == a->crr) {
                        size_t cc = a->crr ? a->crr * 2 : 4;
                        rrinfo *qq = realloc(a->rr, cc * sizeof *qq);
                        if (!qq) goto oom;
                        a->rr = qq; a->crr = cc;
                    }
                    a->rr[a->nrr++] = (rrinfo){ 4, p + hs, add, at, prot, rec, tot, 0 };
                }
            }
        }
        p += hl + add;
        if (type == 0x7B) { *more = flags & 0x01; break; }
    }
    if (!seen_main) goto bad;
    *next = p;
    rc = VG_OK;
    goto done;
oom:
    sr_seterr(err, errlen, "rar: out of memory"); goto fail;
bad:
    sr_seterr(err, errlen, "rar: a RAR4 header does not read at %llu", (unsigned long long)p);
fail:
done:
    free(h);
    return rc;
}

/* ---- RAR5 ---------------------------------------------------------------------------------------------------------- */

static int vint(const unsigned char *h, size_t n, size_t *i, uint64_t *v)
{
    uint64_t r = 0;
    for (unsigned s = 0; s < 70; s += 7) {
        if (*i >= n) return -1;
        unsigned b = h[(*i)++];
        if (s == 63 && (b & 0x7e)) return -1;
        r |= (uint64_t)(b & 0x7f) << s;
        if (!(b & 0x80)) { *v = r; return 0; }
    }
    return -1;
}

static int walk5(const vg_reader *c, rarc *a, uint64_t at, uint64_t *next, int *more, char *err, size_t errlen)
{
    unsigned char *h = malloc(HDR_MAX + 16);
    if (!h) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    int rc = VG_ERR, seen_main = 0;
    *more = 0;
    if (add_piece(a, at, 8, UINT32_MAX)) goto oom;
    uint64_t p = at + 8;
    while (p < c->size) {
        if (c->size - p < 7) break;
        size_t first = c->size - p < 16 ? (size_t)(c->size - p) : 16;
        if (sr_rd(c, p, h, first) != VG_OK) goto bad;
        if (first >= 8 && !memcmp(h, SIG5, 8)) break;   /* the next volume's signature */
        size_t i = 4;
        uint64_t hsz;
        if (vint(h, first, &i, &hsz) || hsz < 2 || hsz > HDR_MAX) { if (!seen_main) goto bad; break; }
        uint64_t total = i + hsz;
        if (total > c->size - p) {
            /* (version 8) a block after the main header whose header runs past the end, its type one RAR5 has */
            size_t j = i;
            uint64_t ty;
            if (a->cut && seen_main && !vint(h, first, &j, &ty) && ty >= 1 && ty <= 5) { vg_cut_short(err, errlen, p + total, c->size); goto fail; }
            goto bad;
        }
        if (sr_rd(c, p, h, (size_t)total) != VG_OK) goto bad;
        if (crc32(0, h + 4, (uInt)(total - 4)) != rd32(h)) {
            if (!seen_main) goto bad;
            sr_seterr(err, errlen, "rar: a RAR5 header's CRC does not hold at %llu", (unsigned long long)p); goto fail;
        }
        uint64_t type, hfl, exn = 0, dn = 0;
        if (vint(h, total, &i, &type) || vint(h, total, &i, &hfl)) goto bad;
        if ((hfl & 1) && vint(h, total, &i, &exn)) goto bad;
        if ((hfl & 2) && vint(h, total, &i, &dn)) goto bad;
        if (exn > total) goto bad;
        if (dn > c->size - p - total) {
            /* (version 8) a block whose header reads whole, its CRC holding, and whose data runs past the end */
            if (a->cut && (seen_main || type == 1)) { vg_cut_short(err, errlen, p + total + dn, c->size); goto fail; }
            goto bad;
        }
        if (type == 1) seen_main = 1;
        if (!seen_main) goto bad;
        if (type == 4) { sr_seterr(err, errlen, "rar: the headers are encrypted"); goto fail; }
        if (type == 2) {
            uint64_t ff, unp, attr, ci, hos, nl;
            if (vint(h, total, &i, &ff) || vint(h, total, &i, &unp) || vint(h, total, &i, &attr)) goto bad;
            uint32_t fcrc = 0;
            if (ff & 2) i += 4;
            if (ff & 4) { if (i + 4 > total) goto bad; fcrc = rd32(h + i); i += 4; }
            if (i > total || vint(h, total, &i, &ci) || vint(h, total, &i, &hos) || vint(h, total, &i, &nl) || nl > total - i) goto bad;
            const unsigned char *nm = h + i;
            i += (size_t)nl;
            /* the extra area: an encryption record (type 1) */
            size_t xe = (size_t)total, xi = (size_t)(total - exn);
            if (xi < i) goto bad;
            while (xi < xe) {
                uint64_t rs, rt;
                size_t r0;
                if (vint(h, xe, &xi, &rs)) goto bad;
                r0 = xi;
                if (rs > xe - xi || vint(h, xe, &xi, &rt)) goto bad;
                if (rt == 1) { sr_seterr(err, errlen, "rar: an encrypted file"); goto fail; }
                xi = r0 + (size_t)rs;
            }
            if (add_piece(a, p, total, UINT32_MAX)) goto oom;
            if (!(ff & 1)) {
                char *name = malloc((size_t)nl + 1);
                if (!name) goto oom;
                memcpy(name, nm, (size_t)nl); name[nl] = 0;
                uint32_t fi;
                if (hfl & 0x08) {
                    if (continue_file(a, name, (size_t)nl, &fi)) { free(name); sr_seterr(err, errlen, "rar: a piece of a file continues none (a volume missing?)"); goto fail; }
                    free(name);
                } else {
                    if (a->nf && a->f[a->nf - 1].open) { free(name); sr_seterr(err, errlen, "rar: a split file's next piece is missing"); goto fail; }
                    rfile f = { name, (size_t)nl, unp, 0, (uint32_t)(ci >> 7 & 7), (uint32_t)(ci & 63), 128u << (ci >> 10 & 15), 1, (uint8_t)(ci & 0x40 ? 1 : 0), 0, 0, 0, 0, { 0 } };
                    if (add_file(a, &f)) { free(name); goto oom; }
                    fi = (uint32_t)(a->nf - 1);
                }
                rfile *f = &a->f[fi];
                if (f->method != (ci >> 7 & 7)) { sr_seterr(err, errlen, "rar: a split file's pieces differ in method"); goto fail; }
                f->open = (hfl & 0x10) ? 1 : 0;
                f->data += dn;
                f->hascrc = (ff & 4) ? 1 : 0;
                f->crc = fcrc;
                if (add_piece(a, p + total, dn, dn ? fi : UINT32_MAX)) goto oom;
            } else if (add_piece(a, p + total, dn, UINT32_MAX)) goto oom;
        } else {
            if (add_piece(a, p, total + dn, UINT32_MAX)) goto oom;
            /* a RAR5 recovery record ("RR" service): blocks "{RB}" of its parity shards' 64 KiB lines (rar.c: K_RR5) */
            uint64_t sff, sunp, sattr, sci, shos, snl;
            size_t si = i;
            if (type == 3 && dn >= 64 && !vint(h, total, &si, &sff) && !vint(h, total, &si, &sunp) && !vint(h, total, &si, &sattr)) {
                if (sff & 2) si += 4;
                if (sff & 4) si += 4;
                if (si <= total && !vint(h, total, &si, &sci) && !vint(h, total, &si, &shos) && !vint(h, total, &si, &snl) && snl == 2 && si + 2 <= total &&
                    !memcmp(h + si, "RR", 2)) {
                    unsigned char bh[64];
                    if (sr_rd(c, p + total, bh, 64) == VG_OK && !memcmp(bh, "{RB}", 4)) {
                        uint64_t nd = rd16(bh + 58), nr = rd16(bh + 60), prot = p - at, hdr = rd32(bh + 16);
                        uint64_t S = nd ? (prot + nd - 1) / nd : 0;
                        S += S & 1;
                        uint64_t nb = (S + 65535) / 65536;
                        uint64_t got = (uint64_t)rd32(bh + 34) | (uint64_t)rd32(bh + 38) << 32;
                        if (nd && nr && nd + nr <= 65535 && hdr == 72 + 8 * nd && got == prot && dn == nr * (nb * hdr + S)) {
                            if (a->nrr == a->crr) {
                                size_t cc = a->crr ? a->crr * 2 : 4;
                                rrinfo *qq = realloc(a->rr, cc * sizeof *qq);
                                if (!qq) goto oom;
                                a->rr = qq; a->crr = cc;
                            }
                            a->rr[a->nrr++] = (rrinfo){ 5, p + total, dn, at, prot, nr, nd, S };
                        }
                    }
                }
            }
        }
        p += total + dn;
        if (type == 5) {
            uint64_t ef = 0;
            if (vint(h, total, &i, &ef)) goto bad;
            *more = (int)(ef & 1);
            break;
        }
    }
    if (!seen_main) goto bad;
    *next = p;
    rc = VG_OK;
    goto done;
oom:
    sr_seterr(err, errlen, "rar: out of memory"); goto fail;
bad:
    sr_seterr(err, errlen, "rar: a RAR5 header does not read at %llu", (unsigned long long)p);
fail:
done:
    free(h);
    return rc;
}

/* ---- the archive or set -------------------------------------------------------------------------------------------- */

static int parse(const vg_reader *c, rarc *a, int crypt, int cut, char *err, size_t errlen)
{
    memset(a, 0, sizeof *a);
    a->crypt = crypt;
    a->cut = cut;
    a->hpw = a->fpw = -1;
    uint64_t at = 0;
    int kind = sig_at(c, 0);
    if (!kind) { sr_seterr(err, errlen, "rar: not a RAR archive"); return VG_ERR; }
    for (;;) {
        uint64_t next;
        int more, k = sig_at(c, at);
        if (k != kind) { sr_seterr(err, errlen, "rar: the set's next volume is missing"); goto fail; }
        if ((kind == 4 ? walk4(c, a, at, &next, &more, err, errlen) : walk5(c, a, at, &next, &more, err, errlen)) != VG_OK) goto fail;
        a->vols++;
        at = next;
        if (at >= c->size) {
            if (more) { sr_seterr(err, errlen, "rar: the set's next volume is missing"); goto fail; }
            break;
        }
        if (!more && sig_at(c, at) != kind) {   /* bytes after the archive: no member's */
            if (add_piece(a, at, c->size - at, UINT32_MAX)) goto oom;
            break;
        }
    }
    for (size_t i = 0; i < a->nf; ++i)
        if (a->f[i].open) { sr_seterr(err, errlen, "rar: a split file's next piece is missing"); goto fail; }
    return VG_OK;
oom:
    sr_seterr(err, errlen, "rar: out of memory");
fail:
    rarc_free(a);
    return VG_ERR;
}

static int stored(const rfile *f) { return f->rar5 ? f->method == 0 : f->method == 0x30; }

/* version 1: every file stored, its data its unpacked size */
static int check_v1(const rarc *a, char *err, size_t errlen)
{
    for (size_t i = 0; i < a->nf; ++i) {
        if (!stored(&a->f[i])) { sr_seterr(err, errlen, "rar: a compressed file (version 1 reads stored files only)"); return VG_ERR; }
        if (a->f[i].data != a->f[i].unp) { sr_seterr(err, errlen, "rar: a stored file's data is not its stated size"); return VG_ERR; }
    }
    return VG_OK;
}

static int rar_recognise(const vg_reader *c)
{
    int k = sig_at(c, 0);
    if (!k) return 0;
    unsigned char h[64];
    if (k == 4) {
        if (c->size < 7 + 13 || sr_rd(c, 7, h, 13) != VG_OK || h[2] != 0x73) return 0;
        unsigned hs = rd16(h + 5);
        if (hs < 13 || hs > 64 || hs > c->size - 7 || sr_rd(c, 7, h, hs) != VG_OK) return 0;
        return (crc32(0, h + 2, hs - 2) & 0xffff) == rd16(h);
    }
    size_t n = c->size - 8 < sizeof h ? (size_t)(c->size - 8) : sizeof h, i = 4;
    uint64_t hsz, type;
    if (n < 7 || sr_rd(c, 8, h, n) != VG_OK || vint(h, n, &i, &hsz) || hsz > n - i) return 0;
    size_t j = i;
    if (vint(h, n, &j, &type) || type != 1) return 0;
    return crc32(0, h + 4, (uInt)(i - 4 + hsz)) == rd32(h);
}

static int check_vx(const rarc *a, int v6, char *err, size_t errlen);

static int list_v(const vg_reader *c, int v, vg_member_fn fn, void *user, char *err, size_t errlen)
{
    rarc a;
    if (parse(c, &a, v >= 7, v >= 8, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_list *l = NULL;
    if ((v == 1 ? check_v1(&a, err, errlen) : check_vx(&a, v >= 6, err, errlen)) != VG_OK) goto done;
    if (!(l = sr_list_new())) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    /* every file's data is in the content in piece order: a file's start is where its first piece's data lands */
    uint64_t *start = malloc((a.nf ? a.nf : 1) * sizeof *start);
    if (!start) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    for (size_t i = 0; i < a.nf; ++i) start[i] = UINT64_MAX;
    uint64_t cat = 0;
    for (size_t i = 0; i < a.np; ++i) {
        if (a.p[i].file == UINT32_MAX || start[a.p[i].file] != UINT64_MAX) continue;
        start[a.p[i].file] = cat;
        cat += a.f[a.p[i].file].unp;
    }
    for (size_t i = 0; i < a.nf; ++i)
        if (sr_list_add(l, (const unsigned char *)a.f[i].name, a.f[i].namen, start[i] == UINT64_MAX ? 0 : start[i], a.f[i].unp, err, errlen) != VG_OK) { free(start); goto done; }
    free(start);
    rc = sr_list_emit(l, fn, user, err, errlen);
done:
    sr_list_free(l);
    rarc_free(&a);
    return rc;
}

static int rar_list(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 1, fn, user, err, errlen); }
static int rar_list2(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 2, fn, user, err, errlen); }
static int rar_list6(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 6, fn, user, err, errlen); }
static int rar_list7(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 7, fn, user, err, errlen); }

static const sr_plugin SP1 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '1' }, 0, NULL, NULL, NULL, NULL };

static int rar_decode(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    rarc a;
    if (parse(c, &a, 0, 0, err, errlen) != VG_OK) return VG_ERR;
    int rc = VG_ERR;
    sr_build *b = NULL;
    if (check_v1(&a, err, errlen) != VG_OK) goto done;
    if (!(b = sr_build_new(&SP1, content, record, NULL, 0, err, errlen))) goto done;
    for (size_t i = 0; i < a.np; ++i) {
        const rpiece *p = &a.p[i];
        if ((p->file == UINT32_MAX ? sr_raw(b, c, p->at, p->n, err, errlen) : sr_stored(b, c, p->at, p->n, err, errlen)) != VG_OK) goto done;
    }
    rc = sr_finish(b, c->size, err, errlen);
done:
    sr_build_free(b);
    rarc_free(&a);
    return rc;
}

static uint64_t rar_encoded_size(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP1, ct, r, e, el); }
static void *rar_encoder_open(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP1, ct, r, e, el); }
static int rar_encode(void *enc, uint64_t at, void *buf, size_t n, char *e, size_t el) { return sr_enc_read(enc, at, buf, n, e, el); }
static void rar_encoder_close(void *enc) { sr_enc_close(enc); }

/* coded kinds: (versions 2 to 5) an LZ unit; a PPM block that starts a model (rar3.h's R3PPM/1); (versions 4 and 5) a
 * RAR 2.0 file (rar20.h's R20/1) */
enum { K_LZ = SR_CODED, K_PPM = SR_CODED + 1, K_R20 = SR_CODED + 2, K_PPMC = SR_CODED + 3, K_RR4 = SR_CODED + 4, K_RR5 = SR_CODED + 5,
       K_R5 = SR_CODED + 6,     /* K_R5 (version 6): a RAR 5.0-compressed file made from its R5LZ/2 record */
       K_AES = SR_CODED + 7 };  /* K_AES (version 7): an encrypted file, its units made again and encrypted (the top) */
/* K_RR5 (versions 4 and 5): blocks of a RAR5 recovery record, their parity computed. The record: the protected bytes cut
 * into ND data shards of S bytes (S the protected size over ND rounded up, then up to even; the last shard filled with
 * zeros), NR parity shards over GF(2^16) (x^16 + x^12 + x^3 + x + 1), 16-bit little-endian words, parity shard r's word t
 * the sum over d of D_d[t] / ((ND + r) XOR d) (a Cauchy code); each parity shard stored as ceil(S / 65536) BLOCKS, one per
 * 64 KiB line: a header of 72 + 8 ND bytes ("{RB}", ...: kept as it is) and the line. A segment's record bytes: varints
 * (where the protected bytes begin, how many, ND, NR, the first block and the block after the last, counting blocks over
 * every parity shard in order), then each of its blocks' headers */
/* K_RR4 (versions 4 and 5): a RAR 3.x recovery record's data, computed from the container bytes it protects: its record
 * bytes varints (where the protected bytes begin, how many, the parity sectors, the sectors), no content */
/* K_PPMC (versions 4 and 5): a PPM block that goes on with the model the PPM blocks before it left: its record bytes a
 * varint (how many segments back the PPM block before it is, itself K_PPM or K_PPMC) then its R3PPM/1 record */

/* ---- version 2: RAR 2.9 compressed files ---------------------------------------------------------------------------- */

static int coded29(const rfile *f) { return !f->rar5 && (f->ver == 29 || f->ver == 36) && f->method >= 0x31 && f->method <= 0x35; }
static int coded20(const rfile *f) { return !f->rar5 && (f->ver == 20 || f->ver == 26) && f->method >= 0x31 && f->method <= 0x35; }

static int coded50(const rfile *f) { return f->rar5 && f->method >= 1 && f->method <= 5; }

static int check_vx(const rarc *a, int v6, char *err, size_t errlen)
{
    for (size_t i = 0; i < a->nf; ++i) {
        const rfile *f = &a->f[i];
        if (stored(f)) {
            /* (an encrypted one: padded to 16 bytes) */
            if (f->data != (f->enc ? (f->unp + 15) & ~(uint64_t)15 : f->unp)) { sr_seterr(err, errlen, "rar: a stored file's data is not its stated size"); return VG_ERR; }
        } else if (v6 && coded50(f)) {
            if (f->ver != 0) { sr_seterr(err, errlen, "rar: a file compressed by RAR 5 format version %u (version 6 reads version 0)", f->ver); return VG_ERR; }
            if (f->solid) { sr_seterr(err, errlen, "rar: a solid file compressed by RAR 5.0 (version 6 reads files that are not solid)"); return VG_ERR; }
            if (f->data > SR_MAX_SEG || f->unp > SR_MAX_SEG) { sr_seterr(err, errlen, "rar: a RAR 5.0-compressed file larger than %u bytes", SR_MAX_SEG); return VG_ERR; }
        } else if (!coded29(f) && !coded20(f)) {
            if (f->rar5) sr_seterr(err, errlen, "rar: a file compressed by RAR 5.0 method %u (version %s)", f->method,
                                   v6 ? "6 reads RAR 2.9 and RAR 5.0 compression" : "2 reads RAR 2.9 compression; version 6 reads RAR 5.0's");
            else sr_seterr(err, errlen, "rar: a file compressed by RAR %u.%u method %u (version %s)", f->ver / 10, f->ver % 10, f->method - 0x30,
                           v6 ? "6 reads RAR 2.9 and RAR 5.0 compression" : "2 reads RAR 2.9 compression; version 6 reads RAR 5.0's");
            return VG_ERR;
        }
    }
    return VG_OK;
}

/* the generator of an R3LZ unit: rar3.h's rebuild (stateless: each unit is made from its own content and record) */
static int gen2(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    (void)state; (void)src; (void)i;
    if (s->kind == K_PPM) return r3_build_ppm(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen) == 0 ? VG_OK : VG_ERR;
    return r3_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen) == 0 ? VG_OK : VG_ERR;
}

static int check2(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_PPM && s->arg == 0 && s->r_n >= 7 && s->c_n <= SR_MAX_SEG) return VG_OK;
    if (s->kind != SR_CODED || s->arg != 0 || s->r_n < 3 || s->c_n > R3_MAX_UNIT) { sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP2 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '2' }, 2, gen2, NULL, NULL, check2 };

/* ---- version 3: R3LZ/2 units, the window before each named by its record ---------------------------------------- *
 * A version 3 coded segment's record bytes: its WINDOW SPEC (varints: the number of parts, then per part, oldest first,
 * how many segments back it is and how many bytes it gives: the last bytes of that segment's window bytes; a coded
 * segment's window bytes are its content with its transforms undone, rar3.h's r3_window; a kept one's its content), then
 * its R3LZ/2 record. */

typedef struct g3state {
    const unsigned char *dec_pw;   /* (decode) the window, as the plugin keeps it */
    size_t dec_pwn;
    uint64_t cache_i;              /* (encode) the window bytes of the last segment made, and its index */
    unsigned char *cache; size_t cache_n;
    unsigned char *pw; size_t pwcap;
    r3ppm *pm;                     /* (versions 4 and 5) the PPM model, as the PPM segment pm_at left it */
    uint64_t pm_at;
    unsigned char *rr5;            /* (versions 4 and 5) a RAR5 recovery record's parity shards, and what they were made for */
    uint64_t rr5_at, rr5_prot, rr5_nd, rr5_nr;
    int key_ok;                    /* (version 7) the last key derived, and the password and salt it is of */
    size_t key_pwn;
    char key_pw[32];
    unsigned char key_salt[8];
    rc3_key key;
    struct x29g *x29;              /* (version 9) the exact encoder a K_X29 segment goes on with */
    struct m3g *m3;                /* (version 10) the solid group a K_M3 segment belongs to, made whole */
} g3state;

static void *g3_new(const unsigned char *head, size_t n, char *err, size_t errlen)
{
    (void)head; (void)n;
    g3state *g = calloc(1, sizeof *g);
    if (!g) sr_seterr(err, errlen, "rar: out of memory");
    else { g->cache_i = UINT64_MAX; g->pm_at = UINT64_MAX; }
    return g;
}
static void x29g_free(struct x29g *x);
static void m3g_free(struct m3g *m);
static void g3_free(void *st) { g3state *g = st; if (g) { free(g->cache); free(g->pw); if (g->pm) r3ppm_free(g->pm); free(g->rr5); x29g_free(g->x29); m3g_free(g->m3); free(g); } }

static int spec_len(const unsigned char *rec, size_t rn, size_t *at, uint64_t *parts, uint64_t *back, uint64_t *nb, size_t maxp)
{
    size_t i = 0;
    uint64_t m;
    if (sr_get_v(rec, rn, &i, &m) != VG_OK || m > maxp) return -1;
    for (uint64_t k = 0; k < m; ++k)
        if (sr_get_v(rec, rn, &i, &back[k]) != VG_OK || sr_get_v(rec, rn, &i, &nb[k]) != VG_OK || !back[k] || nb[k] > (4u << 20)) return -1;
    *parts = m;
    *at = i;
    return 0;
}

#define MAXPARTS 4096

static int gen3(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                unsigned char *out, char *err, size_t errlen)
{
    g3state *g = state;
    if (s->kind == K_PPM) return gen2(NULL, src, i, s, content, rec, out, err, errlen);
    uint64_t m, *back = malloc(2 * MAXPARTS * sizeof *back), *nb;
    size_t at;
    if (!back) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    nb = back + MAXPARTS;
    int rc = VG_ERR;
    if (spec_len(rec, (size_t)s->r_n, &at, &m, back, nb, MAXPARTS)) { sr_seterr(err, errlen, "rar: a unit's window does not read"); goto done; }
    uint64_t total = 0;
    for (uint64_t k = 0; k < m; ++k) total += nb[k];
    if (total > (4u << 20)) { sr_seterr(err, errlen, "rar: a unit's window is too long"); goto done; }
    const unsigned char *pw;
    if (g->dec_pw) {
        if (g->dec_pwn != total) { sr_seterr(err, errlen, "rar: a unit's window is not the one kept"); goto done; }
        pw = g->dec_pw;
    } else {
        if (g->pwcap < total + 1) { unsigned char *q = realloc(g->pw, (size_t)total + 1); if (!q) { sr_seterr(err, errlen, "rar: out of memory"); goto done; } g->pw = q; g->pwcap = (size_t)total + 1; }
        size_t w = 0;
        for (uint64_t k = 0; k < m; ++k) {
            if (back[k] > i) { sr_seterr(err, errlen, "rar: a unit's window names no segment"); goto done; }
            uint64_t j = i - back[k];
            if (j == g->cache_i) {
                if (nb[k] > g->cache_n) goto bad;
                memcpy(g->pw + w, g->cache + g->cache_n - nb[k], (size_t)nb[k]);
            } else {
                const sr_seg *sj;
                const unsigned char *cj, *rj;
                if (sr_fetch(src, j, &sj, &cj, &rj, err, errlen) != VG_OK) goto done;
                if (nb[k] > sj->c_n) goto bad;
                if (sj->kind == SR_KEEP || sj->kind == K_PPM || sj->kind == K_PPMC) memcpy(g->pw + w, cj + sj->c_n - nb[k], (size_t)nb[k]);
                else {
                    uint64_t m2, b2[1], n2[1];
                    size_t at2 = 0;
                    unsigned char *wj = malloc(sj->c_n ? (size_t)sj->c_n : 1);
                    uint64_t *bb = malloc(2 * MAXPARTS * sizeof *bb);
                    (void)b2; (void)n2;
                    if (!wj || !bb) { free(wj); free(bb); sr_seterr(err, errlen, "rar: out of memory"); goto done; }
                    int r = spec_len(rj, (size_t)sj->r_n, &at2, &m2, bb, bb + MAXPARTS, MAXPARTS) ? -1
                          : r3_window(rj + at2, (size_t)sj->r_n - at2, cj, (size_t)sj->c_n, wj, err, errlen);
                    free(bb);
                    if (r) { free(wj); goto bad; }
                    memcpy(g->pw + w, wj + sj->c_n - nb[k], (size_t)nb[k]);
                    free(wj);
                }
            }
            w += (size_t)nb[k];
        }
        pw = g->pw;
    }
    if (r3_build2(rec + at, (size_t)s->r_n - at, content, (size_t)s->c_n, pw, (size_t)total, out, (size_t)s->n, err, errlen)) goto done;
    if (!g->dec_pw) {   /* this unit's window bytes, for the next */
        unsigned char *q = realloc(g->cache, s->c_n ? (size_t)s->c_n : 1);
        if (q) {
            g->cache = q;
            if (r3_window(rec + at, (size_t)s->r_n - at, content, (size_t)s->c_n, g->cache, err, errlen) == 0) { g->cache_i = i; g->cache_n = (size_t)s->c_n; }
            else g->cache_i = UINT64_MAX;
        }
    }
    rc = VG_OK;
    goto done;
bad:
    sr_seterr(err, errlen, "rar: a unit's window does not read");
done:
    free(back);
    return rc;
}

static int check3(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_PPM && s->arg == 0 && s->r_n >= 7 && s->c_n <= SR_MAX_SEG) return VG_OK;
    if (s->kind != SR_CODED || s->arg != 0 || s->r_n < 4 || s->c_n > R3_MAX_UNIT) { sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind"); return VG_ERR; }
    return VG_OK;
}

static const sr_plugin SP3 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '3' }, 2, gen3, g3_new, g3_free, check3 };

/* ---- versions 4 and 5: versions 2 and 3 with more coded kinds ------------------------------------------------------- */

/* a RAR 3.x recovery record's data: per 512-byte sector of the protected bytes (the last padded with zeros) the low half
 * of its CRC-32 before the final inversion, then the parity sectors, each the XOR of the sectors congruent to it */
static int gen_rr4(sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *rec, unsigned char *out, char *err, size_t errlen)
{
    size_t k = 0;
    uint64_t at, n, rec_n, tot;
    if (sr_get_v(rec, (size_t)s->r_n, &k, &at) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &n) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &rec_n) != VG_OK ||
        sr_get_v(rec, (size_t)s->r_n, &k, &tot) != VG_OK || !rec_n || rec_n > 0x100000 || tot != (n + 511) / 512 || s->n != 2 * tot + 512 * rec_n) {
        sr_seterr(err, errlen, "rar: a recovery record's segment does not read"); return VG_ERR;
    }
    unsigned char *par = out + 2 * tot, *buf = malloc((1u << 20) + 512);
    if (!buf) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    memset(par, 0, (size_t)(512 * rec_n));
    uint64_t sec = 0;
    for (uint64_t done = 0; done < n;) {
        size_t m = n - done < (1u << 20) ? (size_t)(n - done) : (1u << 20);
        if (sr_container(src, i, at + done, buf, m, err, errlen) != VG_OK) { free(buf); return VG_ERR; }
        if (m & 511) memset(buf + m, 0, 512 - (m & 511));
        for (size_t o = 0; o < m; o += 512, ++sec) {
            uint32_t c = ~(uint32_t)crc32(0, buf + o, 512);
            out[2 * sec] = (unsigned char)c; out[2 * sec + 1] = (unsigned char)(c >> 8);
            unsigned char *pp = par + 512 * (sec % rec_n);
            for (int bb = 0; bb < 512; ++bb) pp[bb] ^= buf[o + (size_t)bb];
        }
        done += m;
    }
    free(buf);
    return VG_OK;
}

/* the parity shards of a RAR5 recovery record, computed over the protected bytes (kept in the state for its segments) */
static int rr5_parity(g3state *g, sr_src *src, uint64_t i, uint64_t at, uint64_t prot, uint64_t nd, uint64_t nr, uint64_t S, char *err, size_t errlen)
{
    if (g->rr5 && g->rr5_at == at && g->rr5_prot == prot && g->rr5_nd == nd && g->rr5_nr == nr) return VG_OK;
    free(g->rr5);
    g->rr5 = NULL;
    if (nr * S > ((uint64_t)1 << 32)) { sr_seterr(err, errlen, "rar: a recovery record too large to compute"); return VG_ERR; }
    uint16_t *gexp = malloc(2 * 65536 * sizeof *gexp), *glog = malloc(65536 * sizeof *glog), *tab = malloc(nr * 512 * sizeof *tab);
    uint16_t *par = calloc((size_t)(nr * S / 2) + 1, sizeof *par);
    unsigned char *buf = malloc((1u << 20) + 2);
    int rc = VG_ERR;
    if (!gexp || !glog || !tab || !par || !buf) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    uint32_t x = 1;
    for (uint32_t k = 0; k < 65535; ++k) { gexp[k] = (uint16_t)x; glog[x] = (uint16_t)k; x <<= 1; if (x & 0x10000) x ^= 0x1100B; }
    for (uint32_t k = 65535; k < 2 * 65536; ++k) gexp[k] = gexp[k - 65535];
#define GMUL(a, b) ((a) && (b) ? gexp[(uint32_t)glog[a] + glog[b]] : 0)
    for (uint64_t d = 0; d < nd; ++d) {
        for (uint64_t r = 0; r < nr; ++r) {
            uint32_t xv = (uint32_t)((nd + r) ^ d);
            uint16_t c = gexp[65535 - glog[xv]];   /* 1 / x */
            for (uint32_t v = 0; v < 256; ++v) { tab[r * 512 + v] = GMUL(c, v); tab[r * 512 + 256 + v] = GMUL(c, (uint16_t)(v << 8)); }
        }
        uint64_t d0 = d * S, have = d0 < prot ? (prot - d0 < S ? prot - d0 : S) : 0;
        for (uint64_t t = 0; t < have;) {
            size_t m = have - t < (1u << 20) ? (size_t)(have - t) : (1u << 20);
            if (sr_container(src, i, at + d0 + t, buf, m, err, errlen) != VG_OK) goto done;
            buf[m] = 0;
            size_t words = (m + 1) / 2;
            for (uint64_t r = 0; r < nr; ++r) {
                const uint16_t *lo = tab + r * 512, *hi = lo + 256;
                uint16_t *pp = par + (r * S + t) / 2;
                for (size_t w = 0; w < words; ++w) pp[w] ^= lo[buf[2 * w]] ^ hi[buf[2 * w + 1]];
            }
            t += m;
        }
    }
#undef GMUL
    g->rr5 = (unsigned char *)par;
    par = NULL;
    g->rr5_at = at; g->rr5_prot = prot; g->rr5_nd = nd; g->rr5_nr = nr;
    rc = VG_OK;
done:
    free(gexp); free(glog); free(tab); free(par); free(buf);
    return rc;
}

static int gen_rr5(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *rec, unsigned char *out, char *err, size_t errlen)
{
    g3state *g = state;
    size_t k = 0;
    uint64_t at, prot, nd, nr, b0, b1;
    if (sr_get_v(rec, (size_t)s->r_n, &k, &at) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &prot) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &nd) != VG_OK ||
        sr_get_v(rec, (size_t)s->r_n, &k, &nr) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &b0) != VG_OK || sr_get_v(rec, (size_t)s->r_n, &k, &b1) != VG_OK ||
        !nd || !nr || nd + nr > 65535 || prot > ((uint64_t)1 << 48)) goto bad;
    uint64_t S = (prot + nd - 1) / nd;
    S += S & 1;
    uint64_t nb = (S + 65535) / 65536, hdr = 72 + 8 * nd;
    if (b0 >= b1 || b1 > nr * nb || (b1 - b0) * hdr != s->r_n - k) goto bad;
    uint64_t n = 0;
    for (uint64_t b = b0; b < b1; ++b) { uint64_t line = b % nb; n += hdr + (line + 1 < nb ? 65536 : S - line * 65536); }
    if (n != s->n) goto bad;
    if (rr5_parity(g, src, i, at, prot, nd, nr, S, err, errlen) != VG_OK) return VG_ERR;
    unsigned char *o = out;
    for (uint64_t b = b0; b < b1; ++b) {
        uint64_t r = b / nb, line = b % nb, len = line + 1 < nb ? 65536 : S - line * 65536;
        memcpy(o, rec + k + (b - b0) * hdr, (size_t)hdr);
        o += hdr;
        memcpy(o, g->rr5 + r * S + line * 65536, (size_t)len);
        o += len;
    }
    return VG_OK;
bad:
    sr_seterr(err, errlen, "rar: a RAR5 recovery record's segment does not read");
    return VG_ERR;
}

/* a PPM segment's R3PPM record (after a K_PPMC's link) and its link (0: none) */
static int ppm_rec(const sr_seg *s, const unsigned char *rec, const unsigned char **r, size_t *rn, uint64_t *back)
{
    size_t at = 0;
    *back = 0;
    if (s->kind == K_PPMC && (sr_get_v(rec, (size_t)s->r_n, &at, back) != VG_OK || !*back)) return -1;
    *r = rec + at;
    *rn = (size_t)s->r_n - at;
    return 0;
}

/* a PPM segment over the state's model: the blocks before it in its chain run first when the model is not where it ends */
static int gen_ppm(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                   unsigned char *out, char *err, size_t errlen)
{
    g3state *g = state;
    const unsigned char *r;
    size_t rn;
    uint64_t back;
    if (ppm_rec(s, rec, &r, &rn, &back)) { sr_seterr(err, errlen, "rar: a PPM segment's link does not read"); return VG_ERR; }
    if (!g->pm && !(g->pm = r3ppm_new())) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    if (s->kind == K_PPMC && (back > i || g->pm_at != i - back)) {
        /* replay: the chain back to the block that started the model, then forward */
        if (g->dec_pw || src == NULL) { g->pm_at = UINT64_MAX; sr_seterr(err, errlen, "rar: a PPM block's model is not at hand"); return VG_ERR; }
        uint64_t *chain = NULL, j = i - back;
        size_t nch = 0, cap = 0;
        int rc = VG_ERR;
        for (;;) {
            const sr_seg *sj;
            const unsigned char *cj, *rj;
            if (sr_fetch(src, j, &sj, &cj, &rj, err, errlen) != VG_OK) goto out;
            if (sj->kind != K_PPM && sj->kind != K_PPMC) { sr_seterr(err, errlen, "rar: a PPM chain names a segment that is not one"); goto out; }
            if (nch == cap) { cap = cap ? cap * 2 : 64; uint64_t *q = realloc(chain, cap * sizeof *q); if (!q) { sr_seterr(err, errlen, "rar: out of memory"); goto out; } chain = q; }
            chain[nch++] = j;
            if (sj->kind == K_PPM) break;
            const unsigned char *x;
            size_t xn;
            uint64_t b2;
            if (ppm_rec(sj, rj, &x, &xn, &b2) || b2 > j) { sr_seterr(err, errlen, "rar: a PPM chain does not read"); goto out; }
            j -= b2;
        }
        for (size_t k = nch; k-- > 0;) {
            const sr_seg *sj;
            const unsigned char *cj, *rj, *x;
            size_t xn;
            uint64_t b2;
            if (sr_fetch(src, chain[k], &sj, &cj, &rj, err, errlen) != VG_OK || ppm_rec(sj, rj, &x, &xn, &b2)) goto out;
            if (r3_build_ppm_with(g->pm, x, xn, cj, (size_t)sj->c_n, NULL, (size_t)sj->n, err, errlen)) { g->pm_at = UINT64_MAX; goto out; }
        }
        g->pm_at = i - back;
        rc = VG_OK;
out:
        free(chain);
        if (rc != VG_OK) return rc;
    }
    if (r3_build_ppm_with(g->pm, r, rn, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen)) { g->pm_at = UINT64_MAX; return VG_ERR; }
    g->pm_at = i;
    return VG_OK;
}

static int gen_ext(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                   unsigned char *out, char *err, size_t errlen, int v3)
{
    if (s->kind == K_R20) return r20_build(rec, (size_t)s->r_n, content, (size_t)s->c_n, out, (size_t)s->n, err, errlen) == 0 ? VG_OK : VG_ERR;
    if (s->kind == K_PPM || s->kind == K_PPMC) return gen_ppm(state, src, i, s, content, rec, out, err, errlen);
    if (s->kind == K_RR4) return gen_rr4(src, i, s, rec, out, err, errlen);
    if (s->kind == K_RR5) return gen_rr5(state, src, i, s, rec, out, err, errlen);
    return v3 ? gen3(state, src, i, s, content, rec, out, err, errlen) : gen2(state, src, i, s, content, rec, out, err, errlen);
}
static int gen4(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el) { return gen_ext(st, src, i, s, c, r, o, e, el, 0); }
static int gen5(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el) { return gen_ext(st, src, i, s, c, r, o, e, el, 1); }
static int check_ext(const sr_seg *s, char *err, size_t errlen, int v3)
{
    if (s->kind == K_R20 && s->arg == 0 && s->r_n >= 4 && s->c_n <= SR_MAX_SEG) return VG_OK;
    if (s->kind == K_PPMC && s->arg == 0 && s->r_n >= 8 && s->c_n <= SR_MAX_SEG) return VG_OK;
    if (s->kind == K_RR4 && s->arg == 0 && s->r_n >= 4 && s->c_n == 0) return VG_OK;
    if (s->kind == K_RR5 && s->arg == 0 && s->r_n >= 6 && s->c_n == 0) return VG_OK;
    return v3 ? check3(s, err, errlen) : check2(s, err, errlen);
}
static int check4(const sr_seg *s, char *err, size_t errlen) { return check_ext(s, err, errlen, 0); }
static int check5(const sr_seg *s, char *err, size_t errlen) { return check_ext(s, err, errlen, 1); }
static const sr_plugin SP4 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '4' }, 6, gen4, g3_new, g3_free, check4 };
static const sr_plugin SP5 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '5' }, 6, gen5, g3_new, g3_free, check5 };
/* version 6: version 5's kinds, and K_R5 */
static int gen6(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el)
{
    if (s->kind == K_R5) return r5lz_build(r, (size_t)s->r_n, c, (size_t)s->c_n, o, (size_t)s->n, e, el) == 0 ? VG_OK : VG_ERR;
    return gen5(st, src, i, s, c, r, o, e, el);
}
static int check6(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_R5) {
        if (s->arg == 0 && s->r_n >= 6 && s->c_n <= SR_MAX_SEG && s->n <= SR_MAX_SEG) return VG_OK;
        sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return check5(s, err, errlen);
}
static const sr_plugin SP6 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '6' }, 7, gen6, g3_new, g3_free, check6 };

/* (version 7) a K_AES segment's record bytes read: the password, the salt, and where its units begin; -1: they do not read */
typedef struct aesrec { const unsigned char *pw; size_t pwn; const unsigned char *salt; uint64_t dict, nu; size_t at; } aesrec;
/* (version 7) the window of an encrypted file's units: the last `dict` window bytes of the units made so far */
typedef struct ewin { unsigned char *b; size_t n; uint64_t dict; } ewin;
static int ew_add(ewin *w, const unsigned char *p, size_t n)
{
    if (!w->b && !(w->b = malloc(w->dict ? (size_t)w->dict : 1))) return -1;
    if (n >= w->dict) { memcpy(w->b, p + n - w->dict, (size_t)w->dict); w->n = (size_t)w->dict; return 0; }
    if (w->n + n > w->dict) { size_t drop = w->n + n - (size_t)w->dict; memmove(w->b, w->b + drop, w->n - drop); w->n -= drop; }
    memcpy(w->b + w->n, p, n);
    w->n += n;
    return 0;
}
static int aes_rec(const unsigned char *r, size_t rn, aesrec *A)
{
    size_t i = 0;
    uint64_t pwn;
    if (sr_get_v(r, rn, &i, &pwn) || pwn == 0 || pwn >= 28 || pwn > rn - i || rn - i - pwn < 8) return -1;
    A->pw = r + i; A->pwn = (size_t)pwn; i += (size_t)pwn;
    A->salt = r + i; i += 8;
    if (sr_get_v(r, rn, &i, &A->dict) || A->dict < 65536 || A->dict > (4u << 20) || sr_get_v(r, rn, &i, &A->nu) || A->nu > rn) return -1;
    A->at = i;
    return 0;
}
/* (version 7) a K_AES segment: its units' packed bytes made again, then encrypted */
static int gen_aes(g3state *g, const sr_seg *s, const unsigned char *content, const unsigned char *rec, unsigned char *out, char *err, size_t errlen)
{
    aesrec A;
    const size_t rn = (size_t)s->r_n;
    if (aes_rec(rec, rn, &A)) { sr_seterr(err, errlen, "rar: an encrypted file's record does not read"); return VG_ERR; }
    if (!g->key_ok || g->key_pwn != A.pwn || memcmp(g->key_pw, A.pw, A.pwn) || memcmp(g->key_salt, A.salt, 8)) {
        g->key_ok = 0;
        if (rc3_derive(&g->key, (const char *)A.pw, A.pwn, A.salt)) { sr_seterr(err, errlen, "rar: an encrypted file's password is not one the cipher takes"); return VG_ERR; }
        memcpy(g->key_pw, A.pw, A.pwn); g->key_pwn = A.pwn; memcpy(g->key_salt, A.salt, 8); g->key_ok = 1;
    }
    size_t i = A.at;
    uint64_t po = 0, co = 0;
    ewin W = { NULL, 0, A.dict };
    unsigned char *wb = NULL;
    int rc = VG_ERR;
    for (uint64_t u = 0; u < A.nu; ++u) {
        uint64_t kind, in, outn, n2 = 0;
        if (sr_get_v(rec, rn, &i, &kind) || sr_get_v(rec, rn, &i, &in) || sr_get_v(rec, rn, &i, &outn) || kind > 4 ||
            in > s->n - po || outn > s->c_n - co || (kind == 3 && in != outn)) { sr_seterr(err, errlen, "rar: an encrypted file's units do not fit it"); goto done; }
        if (kind != 2 && kind != 3 && (sr_get_v(rec, rn, &i, &n2) || n2 > rn - i)) { sr_seterr(err, errlen, "rar: an encrypted file's units do not fit it"); goto done; }
        int ok = 1;
        if (kind == 0) ok = r3_build(rec + i, (size_t)n2, content + co, (size_t)outn, out + po, (size_t)in, err, errlen) == 0;
        else if (kind == 4) ok = r3_build2(rec + i, (size_t)n2, content + co, (size_t)outn, W.b ? W.b : (const unsigned char *)"", W.n, out + po, (size_t)in, err, errlen) == 0;
        else if (kind == 1) ok = r3_build_ppm(rec + i, (size_t)n2, content + co, (size_t)outn, out + po, (size_t)in, err, errlen) == 0;
        else if (kind == 2) { if (in > rn - i) { sr_seterr(err, errlen, "rar: an encrypted file's units do not fit it"); goto done; } memcpy(out + po, rec + i, (size_t)in); n2 = in; }
        else memcpy(out + po, content + co, (size_t)in);
        if (!ok) goto done;
        /* the unit's window bytes, for the units after it */
        if (u + 1 < A.nu) {
            const unsigned char *wsrc = content + co;
            if (kind == 0 || kind == 4) {
                unsigned char *q = realloc(wb, outn ? (size_t)outn : 1);
                if (!q) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
                wb = q;
                if (r3_window(rec + i, (size_t)n2, content + co, (size_t)outn, wb, err, errlen)) goto done;
                wsrc = wb;
            }
            if (ew_add(&W, wsrc, (size_t)outn)) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
        }
        i += (size_t)n2;
        po += in;
        co += outn;
    }
    if (po != s->n || co != s->c_n || i != rn) { sr_seterr(err, errlen, "rar: an encrypted file's units do not cover it"); goto done; }
    rc3_encrypt(&g->key, out, (size_t)s->n);
    rc = VG_OK;
done:
    free(W.b); free(wb);
    return rc;
}
static int gen7(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el)
{
    if (s->kind == K_AES) return gen_aes(st, s, c, r, o, e, el);
    return gen6(st, src, i, s, c, r, o, e, el);
}
static int check7(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_AES) {
        if (s->arg == 0 && s->r_n >= 11 && s->n % 16 == 0 && s->c_n <= SR_MAX_SEG && s->n <= SR_MAX_SEG) return VG_OK;
        sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return check6(s, err, errlen);
}
static const sr_plugin SP7 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '7' }, 8, gen7, g3_new, g3_free, check7 };

/* a RAR5 recovery record's blocks as segments of at most RR5_SEG bytes, each computed when its generator gives it back */
#define RR5_SEG (32u << 20)
static int emit_rr5(sr_build *b, const vg_reader *c, const rrinfo *r, char *err, size_t errlen)
{
    uint64_t nd = r->tot, nr = r->rec, S = r->shard, nb = (S + 65535) / 65536, hdr = 72 + 8 * nd, nblocks = nr * nb, at = r->data_at;
    unsigned char *orig = malloc(RR5_SEG + 65536 + hdr), *rec = malloc(64 + (RR5_SEG / 65536 + 2) * hdr);
    if (!orig || !rec) { free(orig); free(rec); sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    int rc = VG_ERR;
    for (uint64_t b0 = 0; b0 < nblocks;) {
        uint64_t b1 = b0, n = 0;
        while (b1 < nblocks) {
            uint64_t line = b1 % nb, len = hdr + (line + 1 < nb ? 65536 : S - line * 65536);
            if (n && n + len > RR5_SEG) break;
            n += len;
            b1++;
        }
        if (sr_rd(c, at, orig, (size_t)n) != VG_OK) { sr_seterr(err, errlen, "rar: a recovery record does not read"); goto done; }
        size_t k = 0;
        k += sr_put_v(rec + k, r->prot_at); k += sr_put_v(rec + k, r->prot_n); k += sr_put_v(rec + k, nd); k += sr_put_v(rec + k, nr);
        k += sr_put_v(rec + k, b0); k += sr_put_v(rec + k, b1);
        uint64_t o = 0;
        for (uint64_t bb = b0; bb < b1; ++bb) {
            uint64_t line = bb % nb, len = line + 1 < nb ? 65536 : S - line * 65536;
            memcpy(rec + k, orig + o, (size_t)hdr);
            k += (size_t)hdr;
            o += hdr + len;
        }
        int ck = sr_check(b, sr_build_count(b), K_RR5, 0, orig, n, NULL, 0, rec, k, err, errlen);
        if (ck < 0) goto done;
        if (ck ? sr_put(b, K_RR5, 0, n, NULL, 0, rec, k, err, errlen) != VG_OK : sr_raw(b, c, at, n, err, errlen) != VG_OK) goto done;
        at += n;
        b0 = b1;
    }
    rc = VG_OK;
done:
    free(orig); free(rec);
    return rc;
}

/* bytes [at, at + n) of the container that are no file's: raw, but (versions 4 and 5) a recovery record's data inside
 * them computed when its generator gives it back */
static int emit_raw(sr_build *b, const vg_reader *c, const rarc *a, int ext, uint64_t at, uint64_t n, char *err, size_t errlen)
{
    for (size_t k = 0; ext && k < a->nrr && n; ++k) {
        const rrinfo *r = &a->rr[k];
        if (r->data_at < at || r->data_at + r->data_n > at + n || (r->kind == 4 && r->data_n > SR_MAX_SEG)) continue;
        if (r->kind == 5) {
            if (r->data_at > at && sr_raw(b, c, at, r->data_at - at, err, errlen) != VG_OK) return VG_ERR;
            if (emit_rr5(b, c, r, err, errlen) != VG_OK) return VG_ERR;
            n -= r->data_at + r->data_n - at;
            at = r->data_at + r->data_n;
            continue;
        }
        if (r->data_at > at && sr_raw(b, c, at, r->data_at - at, err, errlen) != VG_OK) return VG_ERR;
        n -= r->data_at - at;
        at = r->data_at;
        unsigned char rb[40], *orig = malloc(r->data_n ? (size_t)r->data_n : 1);
        size_t rn = 0;
        if (!orig) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
        rn += sr_put_v(rb + rn, r->prot_at); rn += sr_put_v(rb + rn, r->prot_n); rn += sr_put_v(rb + rn, r->rec); rn += sr_put_v(rb + rn, r->tot);
        int ok = sr_rd(c, r->data_at, orig, (size_t)r->data_n) == VG_OK;
        int rr = ok ? sr_check(b, sr_build_count(b), K_RR4, 0, orig, r->data_n, NULL, 0, rb, rn, err, errlen) : -1;
        free(orig);
        if (rr < 0) return VG_ERR;
        if (rr) { if (sr_put(b, K_RR4, 0, r->data_n, NULL, 0, rb, rn, err, errlen) != VG_OK) return VG_ERR; }
        else if (sr_raw(b, c, r->data_at, r->data_n, err, errlen) != VG_OK) return VG_ERR;
        at += r->data_n;
        n -= r->data_n;
    }
    return n ? sr_raw(b, c, at, n, err, errlen) : VG_OK;
}

/* (version 3, decode) the window of the group being decoded: its last bytes, and which segments gave them */
typedef struct gwin {
    unsigned char *b; size_t n, cap;
    uint64_t *seg, *cnt; size_t np, cp;
    uint32_t dict;
} gwin;

static void gw_reset(gwin *g, uint32_t dict) { g->n = 0; g->np = 0; g->dict = dict; }
static void gw_free(gwin *g) { free(g->b); free(g->seg); free(g->cnt); memset(g, 0, sizeof *g); }
static int gw_add(gwin *g, uint64_t seg, const unsigned char *w, size_t n)
{
    if (!n) return 0;
    if (n > g->dict) { w += n - g->dict; n = g->dict; }
    if (g->n + n > g->dict) {   /* drop from the front */
        size_t drop = g->n + n - g->dict;
        memmove(g->b, g->b + drop, g->n - drop);
        g->n -= drop;
        while (drop && g->np) {
            if (g->cnt[0] <= drop) { drop -= (size_t)g->cnt[0]; memmove(g->seg, g->seg + 1, (g->np - 1) * sizeof *g->seg); memmove(g->cnt, g->cnt + 1, (g->np - 1) * sizeof *g->cnt); g->np--; }
            else { g->cnt[0] -= drop; drop = 0; }
        }
    }
    if (g->cap < g->n + n) { size_t c = g->cap ? g->cap : 65536; while (c < g->n + n) c *= 2; unsigned char *q = realloc(g->b, c); if (!q) return -1; g->b = q; g->cap = c; }
    memcpy(g->b + g->n, w, n);
    g->n += n;
    if (g->np == g->cp) {
        size_t c = g->cp ? g->cp * 2 : 64;
        uint64_t *a = realloc(g->seg, c * sizeof *a);
        if (a) g->seg = a;
        uint64_t *b2 = a ? realloc(g->cnt, c * sizeof *b2) : NULL;
        if (!a || !b2) return -1;
        g->cnt = b2; g->cp = c;
    }
    g->seg[g->np] = seg; g->cnt[g->np] = n; g->np++;
    return 0;
}

/* one compressed file being decoded: its pieces (container ranges) and where the decode stands */
typedef struct cfile {
    const vg_reader *c;
    const rarc *a;
    sr_build *b;
    size_t p0, p1;            /* its pieces: a->p[p0, p1) (RAW pieces between its data pieces included) */
    size_t next;              /* the next piece not yet put into the record */
    uint64_t *off;            /* per data piece (in p0..p1 order): its first packed offset */
    size_t rd_piece; uint64_t rd_at;   /* the input's place */
    unsigned char *cb; size_t cbn, cbcap; uint64_t cb_at;   /* decoded bytes not yet in a segment (file offsets) */
    r3_unit *q; unsigned char **qrec, **qrec2; size_t nq, cq;   /* units waiting for their content */
    unsigned char *pk, *chk; size_t pkcap;
    uint32_t crc;
    int v3;                   /* version 3: units are R3LZ/2, the window kept in gw */
    int ext;                  /* versions 4 and 5 */
    uint64_t *ppm_last;       /* (versions 4 and 5) the last PPM segment, and whether it is coded (the archive's) */
    int *ppm_ok;
    gwin *gw;
    unsigned char *wbuf; size_t wcap;
    uint64_t kept_units, coded_units;
    char *err; size_t errlen;
    int failed;
} cfile;

static int cf_read(void *ctx, uint8_t *buf, size_t n)
{
    cfile *F = ctx;
    while (n) {
        while (F->rd_piece < F->p1 && (F->a->p[F->rd_piece].file == UINT32_MAX || F->rd_at >= F->a->p[F->rd_piece].n)) { F->rd_piece++; F->rd_at = 0; }
        if (F->rd_piece >= F->p1) return -1;
        const rpiece *p = &F->a->p[F->rd_piece];
        uint64_t k = p->n - F->rd_at;
        if (k > n) k = n;
        if (sr_rd(F->c, p->at + F->rd_at, buf, (size_t)k) != VG_OK) return -1;
        buf += k; n -= (size_t)k; F->rd_at += k;
    }
    return 0;
}

static int cf_out(void *ctx, const uint8_t *p, size_t n)
{
    cfile *F = ctx;
    if (F->cbcap - F->cbn < n) {
        size_t c = F->cbcap ? F->cbcap : (1u << 20);
        while (c - F->cbn < n) c *= 2;
        unsigned char *q = realloc(F->cb, c);
        if (!q) return -1;
        F->cb = q; F->cbcap = c;
    }
    memcpy(F->cb + F->cbn, p, n);
    F->cbn += n;
    F->crc = (uint32_t)crc32(F->crc, p, (uInt)n);
    return 0;
}

static uint64_t cf_piece_off(cfile *F, size_t pi)
{
    size_t k = 0;
    for (size_t i = F->p0; i < pi; ++i) if (F->a->p[i].file != UINT32_MAX) ++k;
    return F->off[k];
}

/* the RAW pieces before piece pi go into the record */
static int cf_upto(cfile *F, size_t pi)
{
    while (F->next < pi) {
        const rpiece *p = &F->a->p[F->next];
        if (p->file != UINT32_MAX) return -1;   /* a data piece no unit covered */
        if (emit_raw(F->b, F->c, F->a, F->ext, p->at, p->n, F->err, F->errlen) != VG_OK) return -1;
        F->next++;
    }
    return 0;
}

/* a unit whose content is here: into the record (coded when the rebuild makes it, else kept) */
static int cf_put(cfile *F, const r3_unit *u, const unsigned char *rec, const unsigned char *rec2)
{
    if (u->out_at < F->cb_at || u->out_at + u->out_n > F->cb_at + F->cbn) return -1;
    const unsigned char *content = F->cb + (u->out_at - F->cb_at);
    uint64_t left = u->in_n, at = u->in_at, cleft = u->out_n;
    int first = 1;
    while (left || first) {
        size_t pi;
        if (!left) break;
        /* a PPM unit may run over volumes: one kept segment per piece, the content with the first */
        uint64_t o, n;
        size_t k = 0;
        pi = F->p1;
        for (size_t i = F->p0; i < F->p1; ++i) {
            if (F->a->p[i].file == UINT32_MAX) continue;
            o = F->off[k++];
            if (at >= o && at < o + F->a->p[i].n) { pi = i; break; }
        }
        if (pi == F->p1) return -1;
        o = cf_piece_off(F, pi);
        n = o + F->a->p[pi].n - at;
        if (n > left) n = left;
        if (u->kind == R3_UNIT_LZ && n != left) return -1;
        if (cf_upto(F, pi)) return -1;
        if (n > F->pkcap) {
            unsigned char *q1 = realloc(F->pk, (size_t)n), *q2 = realloc(F->chk, (size_t)n);
            if (q1) F->pk = q1;
            if (q2) F->chk = q2;
            if (!q1 || !q2) return -1;
            F->pkcap = (size_t)n;
        }
        uint64_t cat = F->a->p[pi].at + (at - o);
        if (sr_rd(F->c, cat, F->pk, (size_t)n) != VG_OK) return -1;
        int done = 0;
        uint64_t segi = sr_build_count(F->b);
        if (u->kind == R3_UNIT_PPM && rec2 && n == left && F->ext) {
            /* (versions 4 and 5) a block that starts a model, or goes on from the PPM segment before it when that one is
             * coded: its R3PPM/2 record */
            int reset = u->rec2_n > 3 && (rec2[3] & 0x20);
            g3state *gs = sr_build_state(F->b);
            unsigned kind = reset ? K_PPM : K_PPMC;
            unsigned char *pr = NULL;
            size_t prn = 0;
            if (reset || (*F->ppm_ok && gs->pm_at == *F->ppm_last)) {
                prn = u->rec2_n + 10;
                pr = malloc(prn);
                if (!pr) return -1;
                size_t k2 = reset ? 0 : sr_put_v(pr, segi - *F->ppm_last);
                memcpy(pr + k2, rec2, u->rec2_n);
                prn = k2 + u->rec2_n;
                int r = sr_check(F->b, segi, kind, 0, F->pk, n, content, u->out_n, pr, prn, F->err, F->errlen);
                if (r < 0) { free(pr); return -1; }
                if (r) {
                    if (sr_put(F->b, kind, 0, n, content, u->out_n, pr, prn, F->err, F->errlen) != VG_OK) { free(pr); return -1; }
                    done = 1;
                    F->coded_units++;
                    if (F->v3 && gw_add(F->gw, segi, content, (size_t)cleft)) { free(pr); return -1; }
                }
                free(pr);
            }
            *F->ppm_ok = done;
            *F->ppm_last = segi;
            if (!done) gs->pm_at = UINT64_MAX;
        } else if (u->kind == R3_UNIT_PPM && F->ext) {
            *F->ppm_ok = 0;
            g3state *gs = sr_build_state(F->b);
            gs->pm_at = UINT64_MAX;
        } else if (u->kind == R3_UNIT_PPM && rec && n == left && u->rec_n > 3 && (rec[3] & 0x20)) {
            int r = sr_check(F->b, segi, K_PPM, 0, F->pk, n, content, u->out_n, rec, u->rec_n, F->err, F->errlen);
            if (r < 0) return -1;
            if (r) {
                if (sr_put(F->b, K_PPM, 0, n, content, u->out_n, rec, u->rec_n, F->err, F->errlen) != VG_OK) return -1;
                done = 1;
                F->coded_units++;
                if (F->v3 && gw_add(F->gw, segi, content, (size_t)cleft)) return -1;
            }
        } else if (u->kind == R3_UNIT_LZ && rec && !F->v3) {
            int r = sr_check(F->b, segi, SR_CODED, 0, F->pk, n, content, u->out_n, rec, u->rec_n, F->err, F->errlen);
            if (r < 0) return -1;
            if (r) {
                if (sr_put(F->b, SR_CODED, 0, n, content, u->out_n, rec, u->rec_n, F->err, F->errlen) != VG_OK) return -1;
                done = 1;
                F->coded_units++;
            }
        } else if (u->kind == R3_UNIT_LZ && rec) {
            /* the window spec, then the unit as R3LZ/2 over the window kept */
            gwin *g = F->gw;
            unsigned char *r2 = NULL;
            size_t r2n = 0;
            char e2[256];
            if ((F->ext ? r3_convert3 : r3_convert2)(rec, u->rec_n, content, (size_t)u->out_n, g->b, g->n, g->dict, &r2, &r2n, e2, sizeof e2) == 0) {
                size_t specmax = 10 + 20 * g->np;
                unsigned char *sr = malloc(specmax + r2n);
                if (!sr) { free(r2); return -1; }
                size_t k2 = sr_put_v(sr, g->np);
                for (size_t q = 0; q < g->np; ++q) { k2 += sr_put_v(sr + k2, segi - g->seg[q]); k2 += sr_put_v(sr + k2, g->cnt[q]); }
                memcpy(sr + k2, r2, r2n);
                free(r2);
                g3state *gs = sr_build_state(F->b);
                gs->dec_pw = g->b ? g->b : (const unsigned char *)"";
                gs->dec_pwn = g->n;
                int r = sr_check(F->b, segi, SR_CODED, 0, F->pk, n, content, u->out_n, sr, k2 + r2n, F->err, F->errlen);
                gs->dec_pw = NULL;
                if (r < 0) { free(sr); return -1; }
                if (r) {
                    if (sr_put(F->b, SR_CODED, 0, n, content, u->out_n, sr, k2 + r2n, F->err, F->errlen) != VG_OK) { free(sr); return -1; }
                    done = 1;
                    F->coded_units++;
                    /* its window bytes */
                    if (F->wcap < u->out_n + 1) { unsigned char *q = realloc(F->wbuf, (size_t)u->out_n + 1); if (!q) { free(sr); return -1; } F->wbuf = q; F->wcap = (size_t)u->out_n + 1; }
                    if (r3_window(rec, u->rec_n, content, (size_t)u->out_n, F->wbuf, e2, sizeof e2) || gw_add(g, segi, F->wbuf, (size_t)u->out_n)) { free(sr); return -1; }
                }
                free(sr);
            }
        }
        if (!done) {
            if (sr_keep(F->b, F->pk, n, content, cleft, F->err, F->errlen) != VG_OK) return -1;
            F->kept_units++;
            if (F->v3 && gw_add(F->gw, segi, content, (size_t)cleft)) return -1;
        }
        content += cleft;
        cleft = 0;
        at += n; left -= n;
        first = 0;
        /* the piece is used up when the unit reaches its end */
        if (at == o + F->a->p[pi].n) F->next = pi + 1;
        else F->next = pi;
    }
    /* the content before the unit's end is in the record now */
    uint64_t drop = u->out_at + u->out_n - F->cb_at;
    if (F->cbn > drop) memmove(F->cb, F->cb + drop, F->cbn - (size_t)drop);
    F->cbn -= (size_t)drop;
    F->cb_at += drop;
    return 0;
}

static int cf_unit(void *ctx, const r3_unit *u)
{
    cfile *F = ctx;
    int empty = !u->in_n && !u->out_n;   /* (an empty unit is not put, but the units waiting may be now) */
    if (!empty && F->nq == F->cq) {
        size_t c = F->cq ? F->cq * 2 : 16;
        r3_unit *q = realloc(F->q, c * sizeof *q);
        unsigned char **qr = q ? realloc(F->qrec, c * sizeof *qr) : NULL;
        if (q) F->q = q;
        if (qr) F->qrec = qr;
        unsigned char **qr2 = qr ? realloc(F->qrec2, c * sizeof *qr2) : NULL;
        if (!q || !qr || !qr2) return -1;
        F->qrec2 = qr2; F->cq = c;
    }
    if (!empty) {
        unsigned char *r = NULL, *r2 = NULL;
        if (u->rec_n) { r = malloc(u->rec_n); if (!r) return -1; memcpy(r, u->rec, u->rec_n); }
        if (u->rec2_n) { r2 = malloc(u->rec2_n); if (!r2) { free(r); return -1; } memcpy(r2, u->rec2, u->rec2_n); }
        F->q[F->nq] = *u;
        F->qrec[F->nq] = r;
        F->qrec2[F->nq] = r2;
        F->nq++;
    }
    /* the units whose content is all here */
    size_t k = 0;
    while (k < F->nq && F->q[k].out_at + F->q[k].out_n <= F->cb_at + F->cbn) {
        if (cf_put(F, &F->q[k], F->qrec[k], F->qrec2[k])) { F->failed = 1; return -1; }
        free(F->qrec[k]);
        free(F->qrec2[k]);
        ++k;
    }
    if (k && F->nq > k) {
        memmove(F->q, F->q + k, (F->nq - k) * sizeof *F->q);
        memmove(F->qrec, F->qrec + k, (F->nq - k) * sizeof *F->qrec);
        memmove(F->qrec2, F->qrec2 + k, (F->nq - k) * sizeof *F->qrec2);
    }
    F->nq -= k;
    return 0;
}

/* (version 7) an encrypted file being decoded: its decoded bytes and its units, as rar3.h gives them */
typedef struct eunit { int kind; uint64_t in_at, in_n, out_at, out_n; unsigned char *rec; size_t rn; } eunit;
typedef struct ecoll {
    unsigned char *dec; uint64_t cap, n;
    eunit *u; size_t nu, cu;
} ecoll;
static void ec_reset(ecoll *E) { for (size_t i = 0; i < E->nu; ++i) free(E->u[i].rec); E->nu = 0; E->n = 0; }
static int ec_out(void *ctx, const uint8_t *p, size_t n)
{
    ecoll *E = ctx;
    if (n > E->cap - E->n) return -1;
    memcpy(E->dec + E->n, p, n);
    E->n += n;
    return 0;
}
static int ec_unit(void *ctx, const r3_unit *u)
{
    ecoll *E = ctx;
    if (!u->in_n && !u->out_n) return 0;
    if (E->nu == E->cu) {
        size_t c = E->cu ? E->cu * 2 : 16;
        eunit *q = realloc(E->u, c * sizeof *q);
        if (!q) return -1;
        E->u = q; E->cu = c;
    }
    eunit *e = &E->u[E->nu];
    e->kind = u->kind; e->in_at = u->in_at; e->in_n = u->in_n; e->out_at = u->out_at; e->out_n = u->out_n; e->rec = NULL; e->rn = 0;
    if (u->rec_n) { if (!(e->rec = malloc(u->rec_n))) return -1; memcpy(e->rec, u->rec, u->rec_n); e->rn = u->rec_n; }
    E->nu++;
    return 0;
}
typedef struct memin { const unsigned char *p; uint64_t n, at; } memin;
static int memin_read(void *ctx, uint8_t *buf, size_t n)
{
    memin *m = ctx;
    if (n > m->n - m->at) return -1;
    memcpy(buf, m->p + m->at, n);
    m->at += n;
    return 0;
}

/* (version 7) an encrypted file (its one data piece p): decrypted under the password that decodes it to its CRC-32, then
 * one K_AES segment (or kept) */
static int enc_file(sr_build *b, const vg_reader *c, rarc *a, const rfile *f, const rpiece *p, r3_dec **d, int *decoded_before,
                    char *err, size_t errlen)
{
    const int coded = !stored(f);
    if (f->data % 16 || !f->data || f->data > SR_MAX_SEG || f->unp > SR_MAX_SEG || (coded && !coded29(f))) {
        sr_seterr(err, errlen, "rar: an encrypted file larger than %u bytes, not whole cipher blocks, or compressed otherwise than by RAR 2.9", SR_MAX_SEG);
        return VG_ERR;
    }
    const int solid = coded && f->solid && *decoded_before;
    const size_t n = (size_t)f->data, un = (size_t)f->unp;
    unsigned char *E = malloc(n), *P = malloc(n), *rec = NULL, *tmp = NULL;
    ecoll U = { malloc(un ? un : 1), un, 0, NULL, 0, 0 };
    int rc = VG_ERR, found = -1;
    if (!E || !P || !U.dec) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    if (sr_rd(c, p->at, E, n) != VG_OK) { sr_seterr(err, errlen, "rar: the container does not read"); goto done; }
    /* the passwords in turn: the last one that worked and the headers' first; a solid file only the one before it had */
    int order[NPASSWORDS + 2], no = 0;
    if (a->fpw >= 0) order[no++] = a->fpw;
    if (!solid) {
        if (a->hpw >= 0) order[no++] = a->hpw;
        for (int k = 0; k < (int)NPASSWORDS; ++k) order[no++] = k;
    }
    for (int t = 0; t < no && found < 0; ++t) {
        int pw = order[t], dup = 0;
        for (int q = 0; q < t; ++q) dup |= order[q] == pw;
        if (dup) continue;
        const rc3_key *k = key_for(a, pw, f->salt);
        if (!k) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
        memcpy(P, E, n);
        rc3_decrypt(k, P, n);
        ec_reset(&U);
        int ok;
        if (!coded) {
            memcpy(U.dec, P, un);
            U.n = un;
            ok = !f->hascrc || (uint32_t)crc32(0, P, (uInt)un) == f->crc;
        } else {
            if (!*d && !(*d = r3_new(4u << 20, 1, 0))) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
            memin m = { P, n, 0 };
            r3_input in = { &m, memin_read };
            r3_sink sink = { &U, ec_out, ec_unit };
            char e2[256];
            ok = r3_file(*d, &in, n, un, solid, NULL, 0, &sink, e2, sizeof e2) == 0 && U.n == un &&
                 (!f->hascrc || (uint32_t)crc32(0, U.dec, (uInt)un) == f->crc);
        }
        if (ok) found = pw;
    }
    if (found < 0) { sr_seterr(err, errlen, "rar: an encrypted file whose password is not one this plugin knows"); goto done; }
    a->fpw = found;
    if (coded) *decoded_before = 1;
    /* the units: each made again from its record where rar3.h does, else kept; whatever no unit covers kept at the end */
    {
        const char *pw = RAR_PASSWORDS[found];
        const size_t pwn = strlen(pw);
        size_t cap = 40 + pwn + n, rn = 0;
        for (size_t q = 0; q < U.nu; ++q) cap += 40 + U.u[q].rn;
        if (!(rec = malloc(cap)) || !(tmp = malloc(n))) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
        rn += sr_put_v(rec + rn, pwn);
        memcpy(rec + rn, pw, pwn); rn += pwn;
        memcpy(rec + rn, f->salt, 8); rn += 8;
        const uint64_t dict = f->dict >= 4096 ? (4u << 20) : (uint64_t)f->dict << 10;
        rn += sr_put_v(rec + rn, dict);
        const size_t nu_at = rn;
        unsigned char nub[10];
        rn += 10;   /* (room for the count; moved down once it is known) */
        uint64_t nu = 0, in_at = 0, out_at = 0;
        int cover = 1;
        if (coded)
            for (size_t q = 0; q < U.nu && cover; ++q) cover = U.u[q].in_at == in_at && U.u[q].out_at == out_at && (in_at += U.u[q].in_n, out_at += U.u[q].out_n, 1);
        cover = cover && in_at <= n && (!coded || out_at == un);
        if (!coded) {
            rn += sr_put_v(rec + rn, 3); rn += sr_put_v(rec + rn, un); rn += sr_put_v(rec + rn, un);
            nu++;
            in_at = un;
        } else if (!cover) {
            in_at = 0;
            rn += sr_put_v(rec + rn, 2); rn += sr_put_v(rec + rn, n); rn += sr_put_v(rec + rn, un);
            memcpy(rec + rn, P, n); rn += n;
            nu++;
            in_at = n;
        } else {
            ewin W = { NULL, 0, dict };
            for (size_t q = 0; q < U.nu; ++q) {
                const eunit *e = &U.u[q];
                char e2[256];
                int kind = 2;
                unsigned char *r2 = NULL, *wbytes = NULL;
                size_t r2n = 0;
                const unsigned char *pw0 = W.b ? W.b : (const unsigned char *)"";
                /* R3LZ/3 over the file's window, else R3LZ/1, each only when it gives the unit's bytes back */
                if (e->kind == R3_UNIT_LZ && e->rec &&
                    r3_convert3(e->rec, e->rn, U.dec + e->out_at, (size_t)e->out_n, pw0, W.n, (uint32_t)dict, &r2, &r2n, e2, sizeof e2) == 0 &&
                    r3_build2(r2, r2n, U.dec + e->out_at, (size_t)e->out_n, pw0, W.n, tmp, (size_t)e->in_n, e2, sizeof e2) == 0 &&
                    !memcmp(tmp, P + e->in_at, (size_t)e->in_n))
                    kind = 4;
                else if (e->kind == R3_UNIT_LZ && e->rec && r3_build(e->rec, e->rn, U.dec + e->out_at, (size_t)e->out_n, tmp, (size_t)e->in_n, e2, sizeof e2) == 0 &&
                    !memcmp(tmp, P + e->in_at, (size_t)e->in_n))
                    kind = 0;
                else if (e->kind == R3_UNIT_PPM && e->rec && e->rn > 3 && (e->rec[3] & 0x20) &&
                         r3_build_ppm(e->rec, e->rn, U.dec + e->out_at, (size_t)e->out_n, tmp, (size_t)e->in_n, e2, sizeof e2) == 0 &&
                         !memcmp(tmp, P + e->in_at, (size_t)e->in_n))
                    kind = 1;
                /* its window bytes (a coded LZ unit's from its record; if they do not come, it is kept) */
                if (q + 1 < U.nu && (kind == 0 || kind == 4)) {
                    if (!(wbytes = malloc(e->out_n ? (size_t)e->out_n : 1))) { free(r2); free(W.b); sr_seterr(err, errlen, "rar: out of memory"); goto done; }
                    if (r3_window(kind == 4 ? r2 : e->rec, kind == 4 ? r2n : e->rn, U.dec + e->out_at, (size_t)e->out_n, wbytes, e2, sizeof e2)) { free(wbytes); wbytes = NULL; kind = 2; }
                }
                if (kind == 4 && r2n + 10 > 10 + e->rn) {   /* (room: the record's bound counted R3LZ/1's length) */
                    unsigned char *q2 = realloc(rec, cap + r2n);
                    if (!q2) { free(r2); free(wbytes); free(W.b); sr_seterr(err, errlen, "rar: out of memory"); goto done; }
                    rec = q2; cap += r2n;
                }
                rn += sr_put_v(rec + rn, (uint64_t)kind); rn += sr_put_v(rec + rn, e->in_n); rn += sr_put_v(rec + rn, e->out_n);
                if (kind == 4) { rn += sr_put_v(rec + rn, r2n); memcpy(rec + rn, r2, r2n); rn += r2n; }
                else if (kind <= 1) { rn += sr_put_v(rec + rn, e->rn); memcpy(rec + rn, e->rec, e->rn); rn += e->rn; }
                else { memcpy(rec + rn, P + e->in_at, (size_t)e->in_n); rn += (size_t)e->in_n; }
                nu++;
                if (q + 1 < U.nu && ew_add(&W, wbytes ? wbytes : U.dec + e->out_at, (size_t)e->out_n)) { free(r2); free(wbytes); free(W.b); sr_seterr(err, errlen, "rar: out of memory"); goto done; }
                free(r2); free(wbytes);
            }
            free(W.b);
        }
        if (in_at < n && a->nofb) {
            /* (version 8: no fallback) the cipher's padding would be kept as it is */
            sr_seterr(err, errlen, "rar: a file's cipher padding (%llu bytes) would be kept: version 8 keeps no bytes", (unsigned long long)(n - in_at));
            goto done;
        }
        if (in_at < n) {   /* (the padding, or packed bytes after the last unit) */
            rn += sr_put_v(rec + rn, 2); rn += sr_put_v(rec + rn, n - in_at); rn += sr_put_v(rec + rn, 0);
            memcpy(rec + rn, P + in_at, (size_t)(n - in_at)); rn += (size_t)(n - in_at);
            nu++;
        }
        const size_t k = sr_put_v(nub, nu);
        memmove(rec + nu_at + k, rec + nu_at + 10, rn - nu_at - 10);
        memcpy(rec + nu_at, nub, k);
        rn -= 10 - k;
        int r = sr_check(b, sr_build_count(b), K_AES, 0, E, n, U.dec, un, rec, rn, err, errlen);
        if (r < 0) goto done;
        if (r) { if (sr_put(b, K_AES, 0, n, U.dec, un, rec, rn, err, errlen) != VG_OK) goto done; }
        else if (a->nofb) { sr_seterr(err, errlen, "rar: a file under a known password is not made again exactly: version 8 keeps no bytes"); goto done; }
        else if (sr_keep(b, E, n, U.dec, un, err, errlen) != VG_OK) goto done;
    }
    rc = VG_OK;
done:
    ec_reset(&U);
    free(U.u); free(U.dec);
    free(E); free(P); free(rec); free(tmp);
    return rc;
}

/* ==== version 9 (arc-rarexact): files compressed by a WinRAR that rar29x.h makes again exactly =================== */

enum { K_X29 = SR_CODED + 8 };     /* a run of a file's packed stream made by an exact encoder (layout X29/1) */
#define X29_PSEG (56u << 20)       /* a K_X29 segment's packed bytes at most (cut at a block's end past this) */
#define X29_CSEG (56u << 20)       /* the content a K_X29 segment starts at most, the same way */
#define X29_LOOK 276u              /* the content past a block's end its last token reads (rar29x's look-ahead) */

/* the exact profile that makes a file, 0: none (rar29x_supported decides the dictionary) */
static int x29_profile(const rfile *f, int solid)
{
    if (f->rar5 || f->enc || f->ver != 29 || solid) return 0;
    uint32_t dict = f->dict >= 4096 ? (4u << 20) : f->dict << 10;
    if (f->method == 0x31 && r29x_supported(R29X_M1, dict)) return R29X_M1;
    return 0;
}

/* X29/1, a K_X29 segment's record bytes: varints 1 (the layout), the profile, the dictionary in bytes, the file's
 * unpacked size, X (the segment's first packed byte, counted in the file's packed stream), A (its content's first byte,
 * counted in the file), BACK (how many segments back the file's previous K_X29 segment is; 0: none, the first), FIRST
 * (how many segments back the file's first K_X29 segment is; 0: this one), then the RESTART POINT: rar29x's state at
 * the start of the block that holds packed byte X (empty when X is 0: the stream's start). Only parameters and the
 * encoder's own state, never a byte of the stream: record_kept counts it 0. */
typedef struct x29rec {
    uint64_t profile, dict, size, x, a, back, first;
    const unsigned char *st; size_t stn;
} x29rec;

static int x29_rec(const unsigned char *r, size_t n, x29rec *R)
{
    size_t i = 0;
    uint64_t lay;
    if (sr_get_v(r, n, &i, &lay) || lay != 1 || sr_get_v(r, n, &i, &R->profile) || sr_get_v(r, n, &i, &R->dict) ||
        sr_get_v(r, n, &i, &R->size) || sr_get_v(r, n, &i, &R->x) || sr_get_v(r, n, &i, &R->a) || sr_get_v(r, n, &i, &R->back) ||
        sr_get_v(r, n, &i, &R->first)) return -1;
    if (R->profile > 0xFF || R->dict > (4u << 20) || !r29x_supported((int)R->profile, (uint32_t)R->dict) || R->a > R->size) return -1;
    R->st = r + i; R->stn = n - i;
    if (R->stn > R29X_STATE_MAX || (R->x == 0) != (R->stn == 0) || (R->first == 0) != (R->back == 0)) return -1;
    if (R->stn && r29x_state_pos(R->st, R->stn) > R->a) return -1;
    return 0;
}

/* the generator's state: the encoder running on from the last K_X29 segment made */
typedef struct x29g {
    r29x *e;
    uint64_t first_i;              /* the file's first K_X29 segment */
    uint64_t in;                   /* the file's content given to e so far */
    int ended;
    unsigned char *pk; size_t pkn, pkcap; uint64_t pk_at;   /* packed bytes e made and no segment took yet */
} x29g;

static void x29g_free(x29g *x) { if (x) { r29x_free(x->e); free(x->pk); free(x); } }

static int x29_take(void *ctx, const uint8_t *p, size_t n)
{
    x29g *x = ctx;
    if (x->pkcap - x->pkn < n) {
        size_t c = x->pkcap ? x->pkcap : (1u << 20);
        while (c - x->pkn < n) c *= 2;
        unsigned char *q = realloc(x->pk, c);
        if (!q) return 1;
        x->pk = q; x->pkcap = c;
    }
    memcpy(x->pk + x->pkn, p, n);
    x->pkn += n;
    return 0;
}

/* gives e the file's content [x->in, x->in + n) */
static int x29_feed(x29g *x, const unsigned char *p, size_t n, uint64_t size)
{
    if (n && r29x_put(x->e, p, n, x29_take, x) != 0) return -1;
    x->in += n;
    if (x->in == size && !x->ended) { if (r29x_end(x->e, x29_take, x)) return -1; x->ended = 1; }
    return 0;
}

/* (encode, out of order) the encoder resumed at the record's restart point: the content before A it needs (the window
 * before the restart and the bytes from it to A) from the file's earlier K_X29 segments, through the BACK links */
static int x29_resume(x29g *x, sr_src *src, uint64_t i, const x29rec *R, char *err, size_t errlen)
{
    const uint64_t pos = r29x_state_pos(R->st, R->stn), from = r29x_state_from(R->st, R->stn);
    if (pos == UINT64_MAX || from == UINT64_MAX || pos > R->a) { sr_seterr(err, errlen, "rar: a K_X29 restart point does not read"); return VG_ERR; }
    const size_t need = (size_t)(R->a - from);
    unsigned char *w = malloc(need ? need : 1);
    if (!w) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    uint64_t have_from = R->a, back = R->back, j = i;
    while (have_from > from) {
        if (!back || back > j) { free(w); sr_seterr(err, errlen, "rar: a K_X29 segment's earlier content is missing"); return VG_ERR; }
        j -= back;
        const sr_seg *s2; const unsigned char *c2, *r2;
        x29rec R2;
        if (sr_fetch(src, j, &s2, &c2, &r2, err, errlen) != VG_OK) { free(w); return VG_ERR; }
        if (s2->kind != K_X29 || x29_rec(r2, (size_t)s2->r_n, &R2) || R2.size != R->size || R2.a + s2->c_n != have_from) {
            free(w); sr_seterr(err, errlen, "rar: a K_X29 segment's chain does not read"); return VG_ERR;
        }
        uint64_t lo = R2.a > from ? R2.a : from;
        memcpy(w + (lo - from), c2 + (lo - R2.a), (size_t)(have_from - lo));
        have_from = lo;
        back = R2.back;
    }
    const uint64_t extra = R->size - pos < 3 ? R->size - pos : 3;
    if (pos + extra > R->a) { free(w); sr_seterr(err, errlen, "rar: a K_X29 restart point does not read"); return VG_ERR; }
    r29x_free(x->e);
    x->e = r29x_resume((int)R->profile, (uint32_t)R->dict, R->size, R->st, R->stn, w, (size_t)(pos - from + extra));
    x->pkn = 0;
    x->pk_at = r29x_state_out(R->st, R->stn);
    x->in = pos;
    x->ended = 0;
    int rc = x->e ? x29_feed(x, w + (pos - from), (size_t)(R->a - pos), R->size) : -1;
    free(w);
    if (rc) { sr_seterr(err, errlen, "rar: a K_X29 restart point does not read"); return VG_ERR; }
    return VG_OK;
}

static int gen_x29(g3state *g, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content, const unsigned char *rec,
                   unsigned char *out, char *err, size_t errlen)
{
    x29rec R;
    if (x29_rec(rec, (size_t)s->r_n, &R)) { sr_seterr(err, errlen, "rar: a K_X29 record does not read"); return VG_ERR; }
    if (!g->x29 && !(g->x29 = calloc(1, sizeof *g->x29))) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
    x29g *x = g->x29;
    const int goes_on = x->e && R.first && x->first_i == i - R.first && x->in == R.a && x->pk_at <= R.x && R.x <= x->pk_at + x->pkn;
    if (!goes_on) {
        if (R.first > i) { sr_seterr(err, errlen, "rar: a K_X29 record does not read"); return VG_ERR; }
        if (R.x == 0) {
            r29x_free(x->e);
            if (!(x->e = r29x_new((int)R.profile, (uint32_t)R.dict, R.size))) { sr_seterr(err, errlen, "rar: out of memory"); return VG_ERR; }
            x->pkn = 0; x->pk_at = 0; x->in = 0; x->ended = 0;
            if (R.a) { sr_seterr(err, errlen, "rar: a K_X29 record does not read"); return VG_ERR; }
        } else if (x29_resume(x, src, i, &R, err, errlen) != VG_OK) return VG_ERR;
        x->first_i = i - R.first;
    }
    if (x29_feed(x, content, (size_t)s->c_n, R.size)) { sr_seterr(err, errlen, "rar: the exact encoder failed"); return VG_ERR; }
    if (R.x < x->pk_at || R.x + s->n > x->pk_at + x->pkn) { sr_seterr(err, errlen, "rar: the exact encoder does not reach the segment's bytes"); return VG_ERR; }
    const size_t skip = (size_t)(R.x - x->pk_at);
    memcpy(out, x->pk + skip, (size_t)s->n);
    const size_t used = skip + (size_t)s->n;
    memmove(x->pk, x->pk + used, x->pkn - used);
    x->pkn -= used;
    x->pk_at += used;
    return VG_OK;
}

static int gen9(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el)
{
    if (s->kind == K_X29) return gen_x29(st, src, i, s, c, r, o, e, el);
    return gen7(st, src, i, s, c, r, o, e, el);
}
static int check9(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_X29) {
        if (s->arg == 0 && s->r_n >= 8 && s->n && s->n <= SR_MAX_SEG && s->c_n <= SR_MAX_SEG) return VG_OK;
        sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return check7(s, err, errlen);
}
static const sr_plugin SP9 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '0', '9' }, 9, gen9, g3_new, g3_free, check9 };

/* ---- version 9's decode of one such file: decoded by rar3.h, made again by rar29x.h as it goes, cut into segments ---- */

typedef struct x29blk { uint64_t ps, pe, cs, ce; unsigned char *st; size_t stn; } x29blk;

typedef struct x29p {
    sr_build *b; const vg_reader *c; const rarc *a; const rfile *f;
    int ext;
    size_t p0, p1;                 /* the file's pieces a->p[p0, p1) (RAW pieces between them included) */
    size_t rd_piece; uint64_t rd_at;
    size_t next_piece;             /* the next piece of p0..p1 not yet in the record */
    uint64_t *poff; size_t npo;    /* per data piece: its first packed offset in the file's stream; [npo]: the end */
    size_t *pidx;                  /* per data piece: its index in a->p */
    int profile; uint32_t dict;
    r29x *e;                       /* the planning encoder (its output only counted) */
    uint64_t pout;
    unsigned char *cur_st; size_t cur_stn;   /* the state at the start of the block in progress (R29X_STATE_MAX bytes) */
    uint64_t cur_ps, cur_cs;
    x29blk last;                   /* the last block finished */
    int have_last;
    /* the segment being built */
    uint64_t sx, sa;
    unsigned char *sst; size_t sstn;
    int cut;                       /* its end is decided: */
    uint64_t cx, ca;               /*   its packed end and content end */
    unsigned char *nst; size_t nstn;   /*   the next segment's restart point */
    unsigned char *rec;
    unsigned char *cb; size_t cbn, cbcap;   /* content from sa on */
    unsigned char *orig; size_t origcap;
    uint64_t nseg, first_seg, prev_seg;
    uint32_t crc;
    char *err; size_t errlen;
    int failed;
} x29p;

static int x29p_read(void *ctx, uint8_t *buf, size_t n)
{
    x29p *P = ctx;
    while (n) {
        while (P->rd_piece < P->p1 && (P->a->p[P->rd_piece].file == UINT32_MAX || P->rd_at >= P->a->p[P->rd_piece].n)) { P->rd_piece++; P->rd_at = 0; }
        if (P->rd_piece >= P->p1) return -1;
        const rpiece *p = &P->a->p[P->rd_piece];
        uint64_t k = p->n - P->rd_at;
        if (k > n) k = n;
        if (sr_rd(P->c, p->at + P->rd_at, buf, (size_t)k) != VG_OK) return -1;
        buf += k; n -= (size_t)k; P->rd_at += k;
    }
    return 0;
}

static int x29p_count(void *ctx, const uint8_t *p, size_t n) { (void)p; ((x29p *)ctx)->pout += n; return 0; }

/* the next boundary a segment may not cross: the end of the data piece holding packed byte x */
static uint64_t x29_piece_end(const x29p *P, uint64_t x)
{
    for (size_t k = 0; k < P->npo; ++k) if (x < P->poff[k + 1]) return P->poff[k + 1];
    return P->poff[P->npo];
}

/* decides the current segment's end when the last block finished allows it (1: decided) */
static void x29_decide(x29p *P)
{
    if (P->cut || !P->have_last || P->sx >= P->poff[P->npo]) return;
    const x29blk *k = &P->last;
    const uint64_t V = x29_piece_end(P, P->sx);
    if (V <= k->pe) {
        /* the piece ends inside (or at the end of) this block: the segment ends there */
        P->cut = 1; P->cx = V;
        P->ca = k->ce + X29_LOOK < P->f->unp ? k->ce + X29_LOOK : P->f->unp;
        if (V < k->pe) { memcpy(P->nst, k->st, k->stn); P->nstn = k->stn; }
        else { memcpy(P->nst, P->cur_st, P->cur_stn); P->nstn = P->cur_stn; }
        return;
    }
    if (k->pe <= P->sx) return;   /* (the segment starts past this block: the next one decides) */
    if (k->pe - P->sx >= X29_PSEG || (k->ce > P->sa && k->ce - P->sa >= X29_CSEG)) {
        P->cut = 1; P->cx = k->pe;
        P->ca = k->ce + X29_LOOK < P->f->unp ? k->ce + X29_LOOK : P->f->unp;
        memcpy(P->nst, P->cur_st, P->cur_stn); P->nstn = P->cur_stn;
    }
}

/* the RAW pieces before data piece index pi go into the record */
static int x29_upto(x29p *P, size_t pi)
{
    while (P->next_piece < pi) {
        const rpiece *p = &P->a->p[P->next_piece];
        if (p->file != UINT32_MAX) return -1;
        if (emit_raw(P->b, P->c, P->a, P->ext, p->at, p->n, P->err, P->errlen) != VG_OK) return -1;
        P->next_piece++;
    }
    return 0;
}

/* puts the decided segment when its content is all here */
static int x29_emit(x29p *P)
{
    while (P->cut && P->sa + P->cbn >= P->ca) {
        /* the data piece it lies in, and the RAW pieces before it */
        size_t k = 0;
        while (k < P->npo && P->sx >= P->poff[k + 1]) ++k;
        if (k >= P->npo || P->cx > P->poff[k + 1]) { sr_seterr(P->err, P->errlen, "rar: a K_X29 segment runs over a piece"); return -1; }
        if (x29_upto(P, P->pidx[k])) return -1;
        const rpiece *pc = &P->a->p[P->pidx[k]];
        const size_t n = (size_t)(P->cx - P->sx), cn = (size_t)(P->ca - P->sa);
        if (P->origcap < n) { unsigned char *q = realloc(P->orig, n); if (!q) { sr_seterr(P->err, P->errlen, "rar: out of memory"); return -1; } P->orig = q; P->origcap = n; }
        if (sr_rd(P->c, pc->at + (P->sx - P->poff[k]), P->orig, n) != VG_OK) { sr_seterr(P->err, P->errlen, "rar: the container does not read"); return -1; }
        unsigned char *rec = P->rec;
        size_t rn = 0;
        const uint64_t idx = sr_build_count(P->b);
        if (P->nseg == 0) P->first_seg = idx;
        rn += sr_put_v(rec + rn, 1);
        rn += sr_put_v(rec + rn, (uint64_t)P->profile);
        rn += sr_put_v(rec + rn, P->dict);
        rn += sr_put_v(rec + rn, P->f->unp);
        rn += sr_put_v(rec + rn, P->sx);
        rn += sr_put_v(rec + rn, P->sa);
        rn += sr_put_v(rec + rn, P->nseg ? idx - P->prev_seg : 0);
        rn += sr_put_v(rec + rn, idx - P->first_seg);
        if (P->sx) { memcpy(rec + rn, P->sst, P->sstn); rn += P->sstn; }
        int r = sr_check(P->b, idx, K_X29, 0, P->orig, n, P->cb, cn, rec, rn, P->err, P->errlen);
        if (r < 0) return -1;
        if (!r) {
            sr_seterr(P->err, P->errlen, "rar: a file compressed by WinRAR -m%u is not made again exactly by the encoder version 9 found for it "
                      "(packed bytes %llu to %llu): version 9 keeps no parse or packed bytes", P->f->method - 0x30,
                      (unsigned long long)P->sx, (unsigned long long)P->cx);
            return -1;
        }
        if (sr_put(P->b, K_X29, 0, n, P->cb, cn, rec, rn, P->err, P->errlen) != VG_OK) return -1;
        P->prev_seg = idx;
        P->nseg++;
        memmove(P->cb, P->cb + cn, P->cbn - cn);
        P->cbn -= cn;
        P->sx = P->cx; P->sa = P->ca;
        memcpy(P->sst, P->nst, P->nstn); P->sstn = P->nstn;
        P->cut = 0;
        if (P->sx == P->poff[k + 1]) P->next_piece = P->pidx[k] + 1;
        x29_decide(P);
    }
    return 0;
}

/* after each block of the planning encoder */
static int x29_block(x29p *P)
{
    x29blk *k = &P->last;
    k->ps = P->cur_ps; k->cs = P->cur_cs;
    memcpy(k->st, P->cur_st, P->cur_stn); k->stn = P->cur_stn;
    k->pe = r29x_outn(P->e);
    P->cur_stn = r29x_state(P->e, P->cur_st);
    if (!P->cur_stn) { sr_seterr(P->err, P->errlen, "rar: the exact encoder gives no restart point"); return -1; }
    k->ce = r29x_state_pos(P->cur_st, P->cur_stn);
    P->cur_ps = r29x_state_out(P->cur_st, P->cur_stn);
    P->cur_cs = k->ce;
    P->have_last = 1;
    x29_decide(P);
    return 0;
}

static int x29p_out(void *ctx, const uint8_t *p, size_t n)
{
    x29p *P = ctx;
    if (P->failed) return -1;
    P->crc = (uint32_t)crc32(P->crc, p, (uInt)n);
    if (P->cbcap - P->cbn < n) {
        size_t c = P->cbcap ? P->cbcap : (1u << 20);
        while (c - P->cbn < n) c *= 2;
        unsigned char *q = realloc(P->cb, c);
        if (!q) { P->failed = 1; sr_seterr(P->err, P->errlen, "rar: out of memory"); return -1; }
        P->cb = q; P->cbcap = c;
    }
    memcpy(P->cb + P->cbn, p, n);
    P->cbn += n;
    size_t used = 0;
    while (used < n) {
        int r = r29x_put(P->e, p + used, n - used, x29p_count, P);
        if (r < 0) { P->failed = 1; sr_seterr(P->err, P->errlen, "rar: the exact encoder failed"); return -1; }
        used += r29x_used(P->e);
        if (r == 1 && x29_block(P)) { P->failed = 1; return -1; }
        if (r == 0) break;
    }
    if (x29_emit(P)) { P->failed = 1; return -1; }
    return 0;
}

/* a file version 9 makes with an exact encoder: pieces a->p[i0, i1) (its last data piece at i1 - 1) */
static int x29_file(sr_build *b, const vg_reader *c, const rarc *a, size_t i0, size_t i1, int ext, int profile, r3_dec **dd,
                    char *err, size_t errlen)
{
    (void)dd;
    r3_dec *dx = NULL, **d = &dx;   /* a decoder of its own (no record, not solid) */
    const rfile *f = &a->f[a->p[i0].file];
    x29p P;
    memset(&P, 0, sizeof P);
    P.b = b; P.c = c; P.a = a; P.f = f; P.ext = ext; P.p0 = i0; P.p1 = i1; P.rd_piece = i0; P.next_piece = i0;
    P.profile = profile; P.dict = f->dict >= 4096 ? (4u << 20) : f->dict << 10;
    P.err = err; P.errlen = errlen;
    int rc = VG_ERR;
    size_t nd = 0;
    for (size_t q = i0; q < i1; ++q) if (a->p[q].file != UINT32_MAX) nd++;
    P.poff = malloc((nd + 1) * sizeof *P.poff);
    P.pidx = malloc((nd ? nd : 1) * sizeof *P.pidx);
    P.cur_st = malloc(R29X_STATE_MAX); P.sst = malloc(R29X_STATE_MAX); P.nst = malloc(R29X_STATE_MAX);
    P.last.st = malloc(R29X_STATE_MAX); P.rec = malloc(80 + R29X_STATE_MAX);
    if (!P.poff || !P.pidx || !P.cur_st || !P.sst || !P.nst || !P.last.st || !P.rec) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    {
        uint64_t o = 0;
        for (size_t q = i0; q < i1; ++q) if (a->p[q].file != UINT32_MAX) { P.poff[P.npo] = o; P.pidx[P.npo++] = q; o += a->p[q].n; }
        P.poff[P.npo] = o;
        if (o != f->data) { sr_seterr(err, errlen, "rar: a file's pieces are not its packed size"); goto done; }
    }
    if (!(P.e = r29x_new(profile, P.dict, f->unp))) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    r29x_stop_at_blocks(P.e, 1);
    P.cur_ps = 0; P.cur_cs = 0;
    P.cur_stn = r29x_state(P.e, P.cur_st);   /* the first block's restart point: the stream's start */
    if (!P.cur_stn) { sr_seterr(err, errlen, "rar: the exact encoder gives no restart point"); goto done; }
    if (!*d && !(*d = r3_new(4u << 20, 0, 0))) { sr_seterr(err, errlen, "rar: out of memory"); goto done; }
    {
        r3_input in = { &P, x29p_read };
        r3_sink sink = { &P, x29p_out, NULL };
        char e2[256] = "";
        if (r3_file(*d, &in, f->data, f->unp, 0, NULL, 0, &sink, e2, sizeof e2) != 0) {
            if (!P.failed) sr_seterr(err, errlen, "%s", e2[0] ? e2 : "rar: the file does not decode");
            goto done;
        }
    }
    if (f->hascrc && P.crc != f->crc) { sr_seterr(err, errlen, "rar: a decoded file's CRC-32 does not hold (%08x, its header %08x)", P.crc, f->crc); goto done; }
    /* the planning encoder's last block and end */
    for (;;) {
        int r = r29x_put(P.e, NULL, 0, x29p_count, &P);
        if (r < 0) { sr_seterr(err, errlen, "rar: the exact encoder failed"); goto done; }
        if (r == 1) { if (x29_block(&P)) goto done; if (x29_emit(&P)) goto done; continue; }
        break;
    }
    r29x_stop_at_blocks(P.e, 0);
    if (r29x_end(P.e, x29p_count, &P)) { sr_seterr(err, errlen, "rar: the exact encoder failed"); goto done; }
    if (P.pout != f->data) {
        sr_seterr(err, errlen, "rar: the exact encoder makes %llu packed bytes, the file has %llu: version 9 keeps no parse or packed bytes",
                  (unsigned long long)P.pout, (unsigned long long)f->data);
        goto done;
    }
    /* the last block: from the restart point in progress to the stream's end */
    P.last.ps = P.cur_ps; P.last.cs = P.cur_cs; memcpy(P.last.st, P.cur_st, P.cur_stn); P.last.stn = P.cur_stn;
    P.last.pe = P.pout; P.last.ce = f->unp; P.have_last = 1;
    while (P.sx < f->data) {
        if (!P.cut) {
            const uint64_t V = x29_piece_end(&P, P.sx);
            P.cut = 1; P.cx = V; P.ca = f->unp;
            memcpy(P.nst, P.last.st, P.last.stn); P.nstn = P.last.stn;
        }
        if (x29_emit(&P)) goto done;
    }
    if (x29_upto(&P, i1)) goto done;
    rc = VG_OK;
done:
    r29x_free(P.e);
    r3_free(dx);
    free(P.poff); free(P.pidx); free(P.cb); free(P.orig);
    free(P.cur_st); free(P.sst); free(P.nst); free(P.last.st); free(P.rec);
    return rc;
}


/* ==== version 10 (arc-rarm3): solid groups compressed by WinRAR 3.x's -m3 to -m5 that rar29m3.h makes again ======== */

enum { K_M3 = SR_CODED + 9 };      /* a file's packed data in a group made whole by rar29m3.h (layout M3/1) */

/* M3/1, a K_M3 segment's record bytes: varints 1 (the layout), the method (3 to 5), the dictionary in bytes, K (the
 * file's place in its group, from 0), NF (the group's files), the file's MODE (rar29m3.h: 0 LZ, 1 PPM) and FIRST (how many
 * segments back the group's first file's segment is; 0 for that one). Only parameters: record_kept counts it 0. The
 * generator gathers the group's segments (from FIRST on, the K_M3 segments whose FIRST names the same one), makes the
 * whole group with rar29m3.h and gives each file's packed bytes; it keeps the last group made. */
typedef struct m3rec { uint64_t method, dict, k, nf, mode, first; } m3rec;

static int m3_rec(const unsigned char *r, size_t n, m3rec *R)
{
    size_t i = 0;
    uint64_t lay;
    if (sr_get_v(r, n, &i, &lay) || lay != 1 || sr_get_v(r, n, &i, &R->method) || sr_get_v(r, n, &i, &R->dict) ||
        sr_get_v(r, n, &i, &R->k) || sr_get_v(r, n, &i, &R->nf) || sr_get_v(r, n, &i, &R->mode) || sr_get_v(r, n, &i, &R->first) || i != n) return -1;
    if (R->method < 3 || R->method > 5 || R->dict < (64u << 10) || R->dict > (4u << 20) || (R->dict & (R->dict - 1)) ||
        !R->nf || R->nf > VG_MAX_MEMBERS || R->k >= R->nf || R->mode > 1 || (R->k == 0) != (R->first == 0)) return -1;
    return 0;
}

static size_t m3_rec_put(unsigned char *p, const m3rec *R)
{
    size_t n = 0;
    n += sr_put_v(p + n, 1); n += sr_put_v(p + n, R->method); n += sr_put_v(p + n, R->dict); n += sr_put_v(p + n, R->k);
    n += sr_put_v(p + n, R->nf); n += sr_put_v(p + n, R->mode); n += sr_put_v(p + n, R->first);
    return n;
}

/* a group made: each file's packed bytes */
typedef struct m3g {
    uint64_t first;                /* the segment of the group's first file */
    size_t nf;
    unsigned char **pk; size_t *pkn;
} m3g;

static void m3g_free(m3g *m)
{
    if (!m) return;
    for (size_t i = 0; i < m->nf; ++i) free(m->pk[i]);
    free(m->pk); free(m->pkn); free(m);
}

static int m3g_put(void *ctx, size_t file, const uint8_t *p, size_t n)
{
    m3g *m = ctx;
    if (file >= m->nf || m->pk[file]) return -1;
    if (!(m->pk[file] = malloc(n ? n : 1))) return -1;
    memcpy(m->pk[file], p, n);
    m->pkn[file] = n;
    return 0;
}

/* makes a group: nf files' decoded bytes and modes; NULL when rar29m3.h does not make it (or out of memory) */
static m3g *m3g_make(int method, uint32_t dict, size_t nf, const uint8_t *const *data, const size_t *n, const int *mode)
{
    m3g *m = calloc(1, sizeof *m);
    if (!m) return NULL;
    m->nf = nf;
    m->pk = calloc(nf, sizeof *m->pk); m->pkn = calloc(nf, sizeof *m->pkn);
    if (!m->pk || !m->pkn || m3e_group(method, dict, nf, data, n, mode, m3g_put, m) != 0) { m3g_free(m); return NULL; }
    for (size_t i = 0; i < nf; ++i) if (!m->pk[i]) { m3g_free(m); return NULL; }
    return m;
}

static int gen_m3(g3state *g, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *rec, unsigned char *out, char *err, size_t errlen)
{
    m3rec R;
    if (m3_rec(rec, (size_t)s->r_n, &R) || R.first > i) { sr_seterr(err, errlen, "rar: a K_M3 record does not read"); return VG_ERR; }
    const uint64_t first = i - R.first;
    if (!g->m3 || g->m3->first != first || g->m3->nf != R.nf) {
        /* gather the group's files from its first segment on */
        m3g_free(g->m3); g->m3 = NULL;
        size_t nf = (size_t)R.nf, got = 0;
        uint8_t **data = calloc(nf, sizeof *data);
        size_t *n = calloc(nf, sizeof *n);
        int *mode = calloc(nf, sizeof *mode);
        int bad = !data || !n || !mode;
        uint64_t total = 0;
        for (uint64_t j = first; !bad && got < nf && j < sr_count(src); ++j) {
            const sr_seg *s2; const unsigned char *c2, *r2;
            m3rec R2;
            if (sr_fetch(src, j, &s2, &c2, &r2, err, errlen) != VG_OK) { if (err && errlen) err[0] = 0; continue; }   /* a RAW or stored segment */
            if (s2->kind != K_M3) continue;
            if (m3_rec(r2, (size_t)s2->r_n, &R2) || R2.first > j) { bad = 1; break; }
            if (j - R2.first != first) continue;
            if (R2.k != got || R2.nf != R.nf || R2.method != R.method || R2.dict != R.dict || (total += s2->c_n) > M3E_MAX_GROUP) { bad = 1; break; }
            if (!(data[got] = malloc(s2->c_n ? (size_t)s2->c_n : 1))) { bad = 1; break; }
            memcpy(data[got], c2, (size_t)s2->c_n);
            n[got] = (size_t)s2->c_n; mode[got] = (int)R2.mode;
            got++;
        }
        if (!bad && got == nf) g->m3 = m3g_make((int)R.method, (uint32_t)R.dict, nf, (const uint8_t *const *)data, n, mode);
        if (data) for (size_t k = 0; k < nf; ++k) free(data[k]);
        free(data); free(n); free(mode);
        if (!g->m3) { if (!bad || !err[0]) sr_seterr(err, errlen, "rar: a K_M3 group is not made again"); return VG_ERR; }
        g->m3->first = first;
    }
    if (g->m3->pkn[R.k] != s->n) { sr_seterr(err, errlen, "rar: a K_M3 group's file is not its segment's size"); return VG_ERR; }
    memcpy(out, g->m3->pk[R.k], (size_t)s->n);
    return VG_OK;
}

static int gen10(void *st, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *c, const unsigned char *r, unsigned char *o, char *e, size_t el)
{
    if (s->kind == K_M3) return gen_m3(st, src, i, s, r, o, e, el);
    return gen9(st, src, i, s, c, r, o, e, el);
}
static int check10(const sr_seg *s, char *err, size_t errlen)
{
    if (s->kind == K_M3) {
        if (s->arg == 0 && s->r_n >= 7 && s->r_n <= 64 && s->n && s->n <= SR_MAX_SEG && s->c_n <= M3E_MAX_GROUP) return VG_OK;
        sr_seterr(err, errlen, "rar: a segment's sizes do not fit its kind");
        return VG_ERR;
    }
    return check9(s, err, errlen);
}
static const sr_plugin SP10 = { "rar", { 'V', 'G', 'R', 'A', 'R', '0', '1', '0' }, 10, gen10, g3_new, g3_free, check10 };

static int m3_method(const rfile *f) { return !f->rar5 && !f->enc && f->ver == 29 && f->method >= 0x33 && f->method <= 0x35; }

/* the decode of a group, done when its first file is reached: decoded by rar3.h, each file's mode found, made again by
   rar29m3.h and compared; then each file is put as its own K_M3 segment as the walk reaches it */
typedef struct m3dec {
    size_t f0, nf;                 /* the group's files a->f[f0 .. f0 + nf) */
    size_t done;                   /* its files put so far */
    uint64_t first_seg;
    int method; uint32_t dict;
    uint8_t **dec; size_t *decn; int *mode;
    m3g *g;
} m3dec;

static void m3dec_clear(m3dec *M)
{
    if (M->dec) for (size_t i = 0; i < M->nf; ++i) free(M->dec[i]);
    free(M->dec); free(M->decn); free(M->mode);
    m3g_free(M->g);
    memset(M, 0, sizeof *M);
}

typedef struct m3rd { const vg_reader *c; uint64_t at, left; } m3rd;
static int m3_read(void *ctx, uint8_t *buf, size_t n)
{
    m3rd *R = ctx;
    if (n > R->left || sr_rd(R->c, R->at, buf, n) != VG_OK) return -1;
    R->at += n; R->left -= n;
    return 0;
}
typedef struct m3out { uint8_t *p; size_t n, cap; int fail; } m3out;
static int m3_out(void *ctx, const uint8_t *p, size_t n)
{
    m3out *O = ctx;
    if (n > O->cap - O->n) { O->fail = 1; return -1; }
    memcpy(O->p + O->n, p, n);
    O->n += n;
    return 0;
}

/* the group whose first file is a->f[fi]: every file's data one piece, all -m3 to -m5 with one dictionary, the later
   ones solid. VG_OK with M filled, or VG_ERR with err set (the group is refused) */
static int m3_group(const vg_reader *c, const rarc *a, size_t fi, m3dec *M, char *err, size_t errlen)
{
    memset(M, 0, sizeof *M);
    const rfile *f0 = &a->f[fi];
    size_t nf = 1;
    while (fi + nf < a->nf && a->f[fi + nf].solid && m3_method(&a->f[fi + nf]) && a->f[fi + nf].dict == f0->dict) nf++;
    if (fi + nf < a->nf && a->f[fi + nf].solid && !stored(&a->f[fi + nf])) {
        sr_seterr(err, errlen, "rar: a solid group's file compressed otherwise than the group (method %u, dictionary %u KiB)",
                  a->f[fi + nf].method - 0x30, a->f[fi + nf].dict);
        return VG_ERR;
    }
    M->f0 = fi; M->nf = nf; M->method = (int)f0->method - 0x30; M->dict = f0->dict << 10;
    M->dec = calloc(nf, sizeof *M->dec); M->decn = calloc(nf, sizeof *M->decn); M->mode = calloc(nf, sizeof *M->mode);
    if (!M->dec || !M->decn || !M->mode) { sr_seterr(err, errlen, "rar: out of memory"); m3dec_clear(M); return VG_ERR; }
    uint64_t total = 0;
    r3_dec *d = r3_new(M->dict, 0, 0);
    if (!d) { sr_seterr(err, errlen, "rar: out of memory"); m3dec_clear(M); return VG_ERR; }
    for (size_t k = 0; k < nf; ++k) {
        const size_t fk = fi + k;
        const rfile *f = &a->f[fk];
        size_t np = 0, pi = 0;
        for (size_t q = 0; q < a->np; ++q) if (a->p[q].file == fk) { np++; pi = q; }
        if (np != 1) { sr_seterr(err, errlen, "rar: a file of a -m3 to -m5 group split over volumes (version 10 makes one-piece files)"); goto bad; }
        if (f->unp > M3E_MAX_GROUP || (total += f->unp) > M3E_MAX_GROUP) { sr_seterr(err, errlen, "rar: a -m3 to -m5 group larger than %u bytes", M3E_MAX_GROUP); goto bad; }
        if (!(M->dec[k] = malloc(f->unp ? (size_t)f->unp : 1))) { sr_seterr(err, errlen, "rar: out of memory"); goto bad; }
        m3rd R = { c, a->p[pi].at, a->p[pi].n };
        m3out O = { M->dec[k], 0, (size_t)f->unp, 0 };
        r3_input in = { &R, m3_read };
        r3_sink sink = { &O, m3_out, NULL };
        const r3_stats st0 = *r3_stats_of(d);
        char e2[200] = "";
        if (r3_file(d, &in, a->p[pi].n, f->unp, k > 0, NULL, 0, &sink, e2, sizeof e2) != 0 || O.n != f->unp) {
            sr_seterr(err, errlen, "rar: a file of a -m3 to -m5 group does not decode (%s)", e2); goto bad;
        }
        if (f->hascrc && (uint32_t)crc32(0, M->dec[k], (uInt)f->unp) != f->crc) { sr_seterr(err, errlen, "rar: a file does not decode to its CRC-32"); goto bad; }
        M->decn[k] = (size_t)f->unp;
        const r3_stats *st = r3_stats_of(d);
        if (st->filters != st0.filters) { sr_seterr(err, errlen, "rar: a -m3 to -m5 file with filters (version 10 makes none)"); goto bad; }
        if (st->ppm_blocks == st0.ppm_blocks) M->mode[k] = M3_LZ;
        else if (st->ppm_blocks == st0.ppm_blocks + 1 && st->literals == st0.literals) M->mode[k] = M3_PPM;
        else { sr_seterr(err, errlen, "rar: a -m3 to -m5 file with both PPM and LZ blocks (version 10 makes one kind per file)"); goto bad; }
    }
    r3_free(d); d = NULL;
    M->g = m3g_make(M->method, M->dict, nf, (const uint8_t *const *)M->dec, M->decn, M->mode);
    int same = M->g != NULL;
    for (size_t k = 0; same && k < nf; ++k) {
        size_t pi = 0;
        for (size_t q = 0; q < a->np; ++q) if (a->p[q].file == fi + k) pi = q;
        if (M->g->pkn[k] != a->p[pi].n) { same = 0; break; }
        unsigned char buf[65536];
        for (uint64_t o = 0; same && o < a->p[pi].n;) {
            size_t t = a->p[pi].n - o > sizeof buf ? sizeof buf : (size_t)(a->p[pi].n - o);
            if (sr_rd(c, a->p[pi].at + o, buf, t) != VG_OK || memcmp(buf, M->g->pk[k] + o, t)) same = 0;
            o += t;
        }
    }
    if (!same) {
        sr_seterr(err, errlen, "rar: a group compressed by WinRAR method %d (dictionary %u KiB, %zu files) is not made again exactly by "
                  "version 10's model of WinRAR 3.x (its price model, table changes, filters and threads are not made): no parse or packed "
                  "bytes are kept", M->method, M->dict >> 10, nf);
        goto bad;
    }
    return VG_OK;
bad:
    r3_free(d);
    m3dec_clear(M);
    return VG_ERR;
}

/* puts file M->f0 + M->done (its one data piece a->p[pi]) as a K_M3 segment */
static int m3_put_file(sr_build *b, const vg_reader *c, const rarc *a, m3dec *M, size_t pi, char *err, size_t errlen)
{
    const size_t k = M->done;
    if (k == 0) M->first_seg = sr_build_count(b);
    m3rec R = { (uint64_t)M->method, M->dict, k, M->nf, (uint64_t)M->mode[k], sr_build_count(b) - M->first_seg };
    unsigned char rec[80];
    size_t rn = m3_rec_put(rec, &R);
    unsigned char *orig = malloc(a->p[pi].n ? (size_t)a->p[pi].n : 1);
    if (!orig || sr_rd(c, a->p[pi].at, orig, (size_t)a->p[pi].n) != VG_OK) { free(orig); sr_seterr(err, errlen, "rar: out of memory or a read error"); return VG_ERR; }
    /* the decode's generator gives the group it made (it cannot fetch the files after this one) */
    g3state *g = sr_build_state(b);
    if (k == 0) { m3g_free(g->m3); g->m3 = M->g; M->g = NULL; g->m3->first = M->first_seg; }
    int r = sr_check(b, sr_build_count(b), K_M3, 0, orig, a->p[pi].n, M->dec[k], M->decn[k], rec, rn, err, errlen);
    if (r == 1) r = sr_put(b, K_M3, 0, a->p[pi].n, M->dec[k], M->decn[k], rec, rn, err, errlen) == VG_OK ? 1 : -1;
    else if (r == 0) sr_seterr(err, errlen, "rar: a K_M3 segment is not made again");
    free(orig);
    M->done++;
    return r == 1 ? VG_OK : VG_ERR;
}

static int decode_vn(const vg_reader *c, int v, vg_writer *content, vg_writer *record, char *err, size_t errlen)
{
    int v3 = v == 3 || v >= 5, ext = v >= 4;   /* v3: R3LZ/2 units over a kept window; ext: versions 4 to 6's kinds */
    gwin gw;
    memset(&gw, 0, sizeof gw);
    r20 *d20 = NULL;
    rarc a;
    m3dec M3;
    memset(&M3, 0, sizeof M3);
    if (parse(c, &a, v >= 7, v >= 8, err, errlen) != VG_OK) return VG_ERR;
    a.nofb = v >= 8;
    int rc = VG_ERR;
    sr_build *b = NULL;
    r3_dec *d = NULL;
    cfile F;
    memset(&F, 0, sizeof F);
    uint64_t *cuts = NULL;
    if (check_vx(&a, v >= 6, err, errlen) != VG_OK) goto done;
    if (a.nofb)
        for (size_t i = 0; i < a.nf; ++i) {
            if (v >= 10 && m3_method(&a.f[i])) continue;   /* (version 10) made by rar29m3.h, or refused at its group */
            if (!stored(&a.f[i]) && v >= 9 && !a.f[i].enc && coded29(&a.f[i]) && !x29_profile(&a.f[i], a.f[i].solid)) {
                /* (version 9) a RAR 2.9 stream no exact encoder here makes */
                sr_seterr(err, errlen, "rar: a file compressed by WinRAR method %u, dictionary %u KiB%s: version 9 makes WinRAR 3.50-4.11's -m1 "
                          "with the 64 KiB dictionary again exactly and no other, and keeps no parse or packed bytes",
                          a.f[i].method - 0x30, a.f[i].dict, a.f[i].solid ? ", solid" : "");
                goto done;
            } else if (!stored(&a.f[i]) && !(v >= 9 && !a.f[i].enc && coded29(&a.f[i]))) {
                /* (version 8: no fallback) every compressed file's record would keep its parse or its packed bytes */
                sr_seterr(err, errlen, "rar: a compressed file (%s, method %u): no encoder here makes RAR's compression again exactly, "
                          "and version %d keeps no parse or packed bytes", a.f[i].rar5 ? "RAR5" : "RAR4", a.f[i].method, v);
                goto done;
            }
        }
    if (!(b = sr_build_new(v == 2 ? &SP2 : v == 3 ? &SP3 : v == 4 ? &SP4 : v == 5 ? &SP5 : v == 6 ? &SP6 : v >= 10 ? &SP10 : v >= 9 ? &SP9 : &SP7, content, record, NULL, 0, err, errlen))) goto done;
    sr_build_container(b, c);
    int decoded_before = 0, decoded20 = 0, ppm_ok = 0;
    uint64_t ppm_last = 0;
    for (size_t i = 0; i < a.np;) {
        const rpiece *p = &a.p[i];
        if (p->file == UINT32_MAX) { if (emit_raw(b, c, &a, ext, p->at, p->n, err, errlen) != VG_OK) goto done; ++i; continue; }
        const rfile *f = &a.f[p->file];
        if (f->enc) {
            /* (version 7) an encrypted file: its data one piece */
            for (size_t j = i + 1; j < a.np; ++j)
                if (a.p[j].file == p->file) { sr_seterr(err, errlen, "rar: an encrypted file split over volumes"); goto done; }
            if (enc_file(b, c, &a, f, p, &d, &decoded_before, err, errlen) != VG_OK) goto done;
            /* (what follows starts a window and a PPM model of its own: an encrypted file's units are inside its segment) */
            if (v3) gw_reset(&gw, 4u << 20);
            ppm_ok = 0;
            ((g3state *)sr_build_state(b))->pm_at = UINT64_MAX;
            ++i;
            continue;
        }
        if (stored(f)) { if (sr_stored(b, c, p->at, p->n, err, errlen) != VG_OK) goto done; ++i; continue; }
        /* a compressed file: its pieces up to its last data piece */
        size_t j = i, last = i, ndata = 0;
        for (; j < a.np; ++j) {
            if (a.p[j].file == p->file) { last = j; ndata++; }
            else if (a.p[j].file != UINT32_MAX) break;
        }
        if (v >= 10 && m3_method(f)) {
            /* (version 10) a file of a solid group made whole by rar29m3.h, or refused */
            const size_t fi = p->file;
            if (!M3.nf || fi < M3.f0 || fi >= M3.f0 + M3.nf) {
                if (f->solid && decoded_before) { sr_seterr(err, errlen, "rar: a solid -m3 to -m5 file whose group begins with a file version 10 does not make"); goto done; }
                m3dec_clear(&M3);
                if (m3_group(c, &a, fi, &M3, err, errlen) != VG_OK) goto done;
            }
            if (fi != M3.f0 + M3.done || last != i) { sr_seterr(err, errlen, "rar: a -m3 to -m5 group's files out of order"); goto done; }
            if (m3_put_file(b, c, &a, &M3, i, err, errlen) != VG_OK) goto done;
            decoded_before = 1;
            i = last + 1;
            continue;
        }
        if (v >= 9) {
            /* (version 9) made again by an exact encoder, or refused */
            if (x29_file(b, c, &a, i, last + 1, ext, x29_profile(f, f->solid), &d, err, errlen) != VG_OK) goto done;
            decoded_before = 1;
            i = last + 1;
            continue;
        }
        memset(&F, 0, sizeof F);
        F.c = c; F.a = &a; F.b = b; F.p0 = i; F.p1 = last + 1; F.next = i; F.rd_piece = i;
        F.err = err; F.errlen = errlen;
        F.v3 = v3; F.gw = &gw; F.ext = ext; F.ppm_last = &ppm_last; F.ppm_ok = &ppm_ok;
        F.off = malloc(ndata * sizeof *F.off);
        free(cuts);
        cuts = malloc(ndata * sizeof *cuts);
        if (!F.off || !cuts) { sr_seterr(err, errlen, "rar: out of memory"); goto fail_file; }
        uint64_t o = 0;
        size_t k = 0;
        for (size_t q = i; q <= last; ++q) if (a.p[q].file != UINT32_MAX) { F.off[k] = o; o += a.p[q].n; if (k) cuts[k - 1] = F.off[k]; ++k; }
        if (coded50(f)) {
            /* (version 6) RAR 5.0 compression: decoded whole, made again from its R5LZ/2 record when its data is one piece */
            unsigned char *pk = malloc(f->data ? (size_t)f->data : 1), *dec = malloc(f->unp ? (size_t)f->unp : 1), *r5rec = NULL;
            size_t r5n = 0;
            char e2[256] = "";
            if (!pk || !dec || cf_read(&F, pk, (size_t)f->data)) { free(pk); free(dec); sr_seterr(err, errlen, "rar: out of memory or a read error"); goto fail_file; }
            if (r5lz_decode(pk, (size_t)f->data, dec, (size_t)f->unp, 2, ndata == 1 ? &r5rec : NULL, &r5n, e2, sizeof e2) != 0) {
                free(pk); free(dec); sr_seterr(err, errlen, "rar: a RAR 5.0-compressed file does not decode (%s)", e2); goto fail_file;
            }
            if (f->hascrc && (uint32_t)crc32(0, dec, (uInt)f->unp) != f->crc) { free(pk); free(dec); free(r5rec); sr_seterr(err, errlen, "rar: a RAR 5.0-compressed file does not decode to its CRC-32"); goto fail_file; }
            uint64_t at = 0, cgive = f->unp;
            int bad = 0;
            for (size_t q = i; q <= last && !bad; ++q) {
                const rpiece *pq = &a.p[q];
                if (pq->file == UINT32_MAX) { bad = emit_raw(b, c, &a, ext, pq->at, pq->n, err, errlen) != VG_OK; continue; }
                int r = r5rec ? sr_check(b, sr_build_count(b), K_R5, 0, pk, pq->n, dec, f->unp, r5rec, r5n, err, errlen) : 0;
                if (r < 0) bad = 1;
                else if (r) bad = sr_put(b, K_R5, 0, pq->n, dec, f->unp, r5rec, r5n, err, errlen) != VG_OK;
                else bad = sr_keep(b, pk + at, pq->n, dec, cgive, err, errlen) != VG_OK;
                at += pq->n;
                cgive = 0;
            }
            free(pk); free(dec); free(r5rec);
            if (bad) goto fail_file;
            free(F.off);
            i = last + 1;
            continue;
        }
        if (coded20(f)) {
            /* RAR 2.0 compression: decoded whole, its packed bytes kept (one kept segment per volume piece) */
            if (f->data > SR_MAX_SEG || f->unp > SR_MAX_SEG) { sr_seterr(err, errlen, "rar: a RAR 2.0 file larger than %u bytes", SR_MAX_SEG); goto fail_file; }
            unsigned char *pk = malloc(f->data ? (size_t)f->data : 1), *dec = malloc(f->unp ? (size_t)f->unp : 1);
            if (!pk || !dec || cf_read(&F, pk, (size_t)f->data)) { free(pk); free(dec); sr_seterr(err, errlen, "rar: out of memory or a read error"); goto fail_file; }
            if (!d20 && !(d20 = r20_new())) { free(pk); free(dec); sr_seterr(err, errlen, "rar: out of memory"); goto fail_file; }
            unsigned char *r20rec = NULL;
            size_t r20n = 0;
            int ok = r20_file(d20, pk, (size_t)f->data, f->unp, f->solid && decoded20, dec, ext ? &r20rec : NULL, &r20n) == 0 &&
                     (!f->hascrc || (uint32_t)crc32(0, dec, (uInt)f->unp) == f->crc);
            decoded20 = 1;
            if (!ok) { free(pk); free(dec); free(r20rec); sr_seterr(err, errlen, "rar: a RAR 2.0 file does not decode to its CRC-32"); goto fail_file; }
            uint64_t at = 0, cgive = f->unp;
            int bad = 0, coded = 0, one = ext && r20rec && ndata == 1;
            if (one) {
                /* (versions 4 and 5) one piece: made again from its R20/1 record when the rebuild gives its bytes */
                for (size_t q = i; q <= last && !bad; ++q) {
                    const rpiece *pq = &a.p[q];
                    if (pq->file == UINT32_MAX) { bad = emit_raw(b, c, &a, ext, pq->at, pq->n, err, errlen) != VG_OK; continue; }
                    int r = sr_check(b, sr_build_count(b), K_R20, 0, pk, pq->n, dec, f->unp, r20rec, r20n, err, errlen);
                    if (r < 0) bad = 1;
                    else if (r) { bad = sr_put(b, K_R20, 0, pq->n, dec, f->unp, r20rec, r20n, err, errlen) != VG_OK; coded = 1; }
                    else bad = sr_keep(b, pk, pq->n, dec, f->unp, err, errlen) != VG_OK;
                }
                (void)coded;
                at = f->data; cgive = 0;
            }
            free(r20rec);
            for (size_t q = i; q <= last && !bad && !one; ++q) {
                const rpiece *pq = &a.p[q];
                if (pq->file == UINT32_MAX) { bad = emit_raw(b, c, &a, ext, pq->at, pq->n, err, errlen) != VG_OK; continue; }
                bad = sr_keep(b, pk + at, pq->n, dec, cgive, err, errlen) != VG_OK;
                at += pq->n;
                cgive = 0;
            }
            if (v3 && !bad) gw_reset(&gw, 4u << 20);
            (void)at;   /* (a RAR 2.9 file after it starts a window of its own) */
            free(pk); free(dec);
            if (bad) goto fail_file;
            free(F.off);
            i = last + 1;
            continue;
        }
        if (!d && !(d = r3_new(4u << 20, 1, 0))) { sr_seterr(err, errlen, "rar: out of memory"); goto fail_file; }
        r3_input in = { &F, cf_read };
        r3_sink sink = { &F, cf_out, cf_unit };
        int solid = f->solid && decoded_before;
        if (!solid) gw_reset(&gw, f->dict >= 4096 ? (4u << 20) : f->dict << 10);
        if (r3_file(d, &in, f->data, f->unp, solid, cuts, ndata - 1, &sink, err, errlen) != 0) {
            if (!F.failed || !err[0]) {}
            goto fail_file;
        }
        decoded_before = 1;
        if (f->hascrc && F.crc != f->crc) { sr_seterr(err, errlen, "rar: a decoded file's CRC-32 does not hold (%08x, its header %08x)", F.crc, f->crc); goto fail_file; }
        if (F.nq || F.cbn || F.next != F.p1) { sr_seterr(err, errlen, "rar: a compressed file's units do not cover it"); goto fail_file; }
        free(F.off); free(F.cb); free(F.q); free(F.qrec); free(F.qrec2); free(F.pk); free(F.chk); free(F.wbuf);
        i = last + 1;
        continue;
fail_file:
        for (size_t q = 0; q < F.nq; ++q) { free(F.qrec[q]); free(F.qrec2[q]); }
        free(F.off); free(F.cb); free(F.q); free(F.qrec); free(F.qrec2); free(F.pk); free(F.chk); free(F.wbuf);
        goto done;
    }
    if (M3.nf && M3.done != M3.nf) { sr_seterr(err, errlen, "rar: a -m3 to -m5 group's files not all reached"); goto done; }
    rc = sr_finish(b, c->size, err, errlen);
done:
    m3dec_clear(&M3);
    gw_free(&gw);
    free(cuts);
    r3_free(d);
    r20_free(d20);
    sr_build_free(b);
    rarc_free(&a);
    return rc;
}

static int decode_v2(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 2, content, record, err, errlen); }
static int decode_v3(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 3, content, record, err, errlen); }
static int decode_v4(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 4, content, record, err, errlen); }
static int decode_v5(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 5, content, record, err, errlen); }
static uint64_t rar_encoded_size4(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP4, ct, r, e, el); }
static void *rar_encoder_open4(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP4, ct, r, e, el); }
static uint64_t rar_encoded_size5(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP5, ct, r, e, el); }
static int decode_v6(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 6, content, record, err, errlen); }
static uint64_t rar_encoded_size6(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP6, ct, r, e, el); }
static uint64_t rar_encoded_size7(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP7, ct, r, e, el); }
static void *rar_encoder_open7(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP7, ct, r, e, el); }
static int decode_v7(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 7, content, record, err, errlen); }
static void *rar_encoder_open6(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP6, ct, r, e, el); }
static void *rar_encoder_open5(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP5, ct, r, e, el); }
static uint64_t rar_encoded_size3(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP3, ct, r, e, el); }
static void *rar_encoder_open3(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP3, ct, r, e, el); }
static uint64_t rar_encoded_size2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_encoded_size(&SP2, ct, r, e, el); }
static void *rar_encoder_open2(const vg_reader *ct, const vg_reader *r, char *e, size_t el) { return sr_enc_open(&SP2, ct, r, e, el); }

/* record_kept (vgplugin.h): defined at the end of this file */
static uint64_t rar1_record_kept(const vg_reader *record);
static uint64_t rar2_record_kept(const vg_reader *record);
static uint64_t rar3_record_kept(const vg_reader *record);
static uint64_t rar4_record_kept(const vg_reader *record);
static uint64_t rar5_record_kept(const vg_reader *record);
static uint64_t rar6_record_kept(const vg_reader *record);
static uint64_t rar7_record_kept(const vg_reader *record);

const vg_plugin vg_plugin_rar = {
    VG_PLUGIN_ABI,
    "RAR",
    1,
    "RAR archive (RAR4 and RAR5 headers) or volume set (its volumes back to back) whose files are stored: headers kept",
    rar_recognise,
    rar_list,
    rar_decode,
    rar_encoded_size,
    rar_encoder_open,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar1_record_kept
};

const vg_plugin vg_plugin_rar2 = {
    VG_PLUGIN_ABI,
    "RAR",
    2,
    "RAR archive or volume set as version 1, and files compressed by RAR 2.9 to 4.x (LZ and PPMd blocks, standard filters): "
    "LZ blocks made again from their kept parse",
    rar_recognise,
    rar_list2,
    decode_v2,
    rar_encoded_size2,
    rar_encoder_open2,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar2_record_kept
};

const vg_plugin vg_plugin_rar3 = {
    VG_PLUGIN_ABI,
    "RAR",
    3,
    "RAR archive or volume set as version 2, its LZ blocks' explicit distances found again by a model of the match "
    "finder (the nearest place that matches) rather than kept: smaller records, slower to make again",
    rar_recognise,
    rar_list2,
    decode_v3,
    rar_encoded_size3,
    rar_encoder_open3,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar3_record_kept
};

const vg_plugin vg_plugin_rar4 = {
    VG_PLUGIN_ABI,
    "RAR",
    4,
    "RAR archive or volume set as version 2 (the fast layout: LZ units' parse kept), and RAR 2.0 files made again exactly",
    rar_recognise,
    rar_list2,
    decode_v4,
    rar_encoded_size4,
    rar_encoder_open4,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar4_record_kept
};

const vg_plugin vg_plugin_rar5 = {
    VG_PLUGIN_ABI,
    "RAR",
    5,
    "RAR archive or volume set as version 3 (the small layout: LZ distances found again by a match finder model), and RAR "
    "2.0 files made again exactly",
    rar_recognise,
    rar_list2,
    decode_v5,
    rar_encoded_size5,
    rar_encoder_open5,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar5_record_kept
};

const vg_plugin vg_plugin_rar6 = {
    VG_PLUGIN_ABI,
    "RAR",
    6,
    "RAR archive or volume set as version 5, and RAR5 files compressed by RAR 5.0's own method (LZ, Huffman and its "
    "filters) made again from their kept parse, the matches a model of WinRAR 5's finder gives predicted",
    rar_recognise,
    rar_list6,
    decode_v6,
    rar_encoded_size6,
    rar_encoder_open6,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar6_record_kept
};

const vg_plugin vg_plugin_rar7 = {
    VG_PLUGIN_ABI,
    "RAR",
    7,
    "RAR archive or volume set as version 6, and RAR4 archives encrypted (files, and headers too) under a password the "
    "program shipping them gives in the clear (DxWnd's): decrypted, decoded, and made again and encrypted exactly",
    rar_recognise,
    rar_list7,
    decode_v7,
    rar_encoded_size7,
    rar_encoder_open7,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar7_record_kept
};

/* ---- record_kept (vgplugin.h). Kept: an LZ unit's R3LZ record (K_LZ: the parse), a PPM block's R3PPM record (K_PPM,
 * K_PPMC: its escapes, matches and runs), a RAR 2.0 file's R20 record (K_R20) and a RAR 5.0 file's R5LZ record (K_R5),
 * and SR_KEEP's bytes. Exact: K_RR4 and K_RR5 (recovery data computed; the record its sizes and block headers). A K_AES
 * segment (version 7): its password, salt and window are parameters; its units' records (kinds 0, 1 and 4) and packed
 * bytes kept as they are (kind 2) are kept; stored units (kind 3) nothing. ---- */
static uint64_t rar_kept_seg(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n)
{
    (void)head; (void)head_n;
    if (s->kind != K_AES) return s->r_n;
    unsigned char *rec = sr_seg_bytes(s, record);
    if (!rec) return UINT64_MAX;
    aesrec A;
    size_t rn = (size_t)s->r_n, i;
    uint64_t kept = 0;
    if (aes_rec(rec, rn, &A)) goto bad;
    i = A.at;
    for (uint64_t u = 0; u < A.nu; ++u) {
        uint64_t kind, in, outn, n2 = 0;
        if (sr_get_v(rec, rn, &i, &kind) || sr_get_v(rec, rn, &i, &in) || sr_get_v(rec, rn, &i, &outn) || kind > 4) goto bad;
        if (kind == 2) n2 = in;
        else if (kind != 3 && sr_get_v(rec, rn, &i, &n2)) goto bad;
        if (n2 > rn - i) goto bad;
        kept += n2;
        i += (size_t)n2;
    }
    if (i != rn) goto bad;
    free(rec);
    return kept;
bad:
    free(rec);
    return UINT64_MAX;
}
#define RAR_RR (1u << (K_RR4 - SR_CODED) | 1u << (K_RR5 - SR_CODED))
static uint64_t rar1_record_kept(const vg_reader *record) { return sr_record_kept(&SP1, record, 0, NULL); }
static uint64_t rar2_record_kept(const vg_reader *record) { return sr_record_kept(&SP2, record, 0, NULL); }
static uint64_t rar3_record_kept(const vg_reader *record) { return sr_record_kept(&SP3, record, 0, NULL); }
static uint64_t rar4_record_kept(const vg_reader *record) { return sr_record_kept(&SP4, record, RAR_RR, NULL); }
static uint64_t rar5_record_kept(const vg_reader *record) { return sr_record_kept(&SP5, record, RAR_RR, NULL); }
static uint64_t rar6_record_kept(const vg_reader *record) { return sr_record_kept(&SP6, record, RAR_RR, NULL); }
static uint64_t rar7_record_kept(const vg_reader *record) { return sr_record_kept(&SP7, record, RAR_RR, rar_kept_seg); }

/* version 8 (arc-cutshort): see VERSION 8 at the top of this file */
static int rar_list8(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 8, fn, user, err, errlen); }
static int decode_v8(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 8, content, record, err, errlen); }
static void *rar_encoder_open8(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = rar7_record_kept(r);
    if (k != 0 && k != UINT64_MAX) { sr_seterr(e, el, "rar: the record keeps %llu bytes (a fallback): version 8 closes no fallback", (unsigned long long)k); return NULL; }
    return sr_enc_open(&SP7, ct, r, e, el);
}

const vg_plugin vg_plugin_rar8 = {
    VG_PLUGIN_ABI,
    "RAR",
    8,
    "RAR archive or volume set as version 7 with no fallback (stored files, recovery records and DxWnd's encrypted stored "
    "files made again exactly; a compressed file refused), and an archive cut short (a block running past its end) "
    "refused as \"cut short: the format says N bytes, the file has M\"",
    rar_recognise,
    rar_list8,
    decode_v8,
    rar_encoded_size7,
    rar_encoder_open8,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar7_record_kept
};

/* ==== version 9 (arc-rarexact): see VERSION 9 at the top of this file ============================================== */

static int rar_list9(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 9, fn, user, err, errlen); }
static int decode_v9(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 9, content, record, err, errlen); }

/* a record's layout by its trailer magic: 7 (RAR/7, what version 8 writes) or 9 (RAR/9); 0 otherwise */
static int rec_layout(const vg_reader *r)
{
    unsigned char m[8];
    if (r->size < SR_TRAILER || sr_rd(r, r->size - SR_TRAILER, m, 8) != VG_OK) return 0;
    if (!memcmp(m, SP7.magic, 8)) return 7;
    if (!memcmp(m, SP9.magic, 8)) return 9;
    return 0;
}

#define RAR_X29 (1u << (K_X29 - SR_CODED))
static uint64_t rar9_record_kept(const vg_reader *record)
{
    int l = rec_layout(record);
    if (l == 7) return rar7_record_kept(record);
    if (l == 9) return sr_record_kept(&SP9, record, RAR_RR | RAR_X29, rar_kept_seg);
    return UINT64_MAX;
}
static uint64_t rar_encoded_size9(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    return sr_encoded_size(rec_layout(r) == 7 ? &SP7 : &SP9, ct, r, e, el);
}
static void *rar_encoder_open9(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = rar9_record_kept(r);
    if (k != 0 && k != UINT64_MAX) { sr_seterr(e, el, "rar: the record keeps %llu bytes (a fallback): version 9 closes no fallback", (unsigned long long)k); return NULL; }
    return sr_enc_open(rec_layout(r) == 7 ? &SP7 : &SP9, ct, r, e, el);
}

const vg_plugin vg_plugin_rar9 = {
    VG_PLUGIN_ABI,
    "RAR",
    9,
    "RAR archive or volume set as version 8 (stored files, recovery records, DxWnd's encrypted stored files made again "
    "exactly; an archive cut short refused), and files compressed by WinRAR 3.50-4.11's -m1 with the 64 KiB dictionary "
    "made again by an exact encoder found by differential testing (FIFA 12's 70 volumes); any other compression refused",
    rar_recognise,
    rar_list9,
    decode_v9,
    rar_encoded_size9,
    rar_encoder_open9,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar9_record_kept
};

/* ---- version 10 (arc-rarm3) ------------------------------------------------------------------------------------------ */

static int rar_list10(const vg_reader *c, vg_member_fn fn, void *user, char *err, size_t errlen) { return list_v(c, 10, fn, user, err, errlen); }
static int decode_v10(const vg_reader *c, vg_writer *content, vg_writer *record, char *err, size_t errlen) { return decode_vn(c, 10, content, record, err, errlen); }

/* a record's layout: 7 (RAR/7), 9 (RAR/9) or 10 (RAR/10); 0 otherwise */
static int rec_layout10(const vg_reader *r)
{
    unsigned char m[8];
    if (r->size < SR_TRAILER || sr_rd(r, r->size - SR_TRAILER, m, 8) != VG_OK) return 0;
    if (!memcmp(m, SP10.magic, 8)) return 10;
    return rec_layout(r);
}
static const sr_plugin *sp_of10(int l) { return l == 10 ? &SP10 : l == 9 ? &SP9 : &SP7; }

#define RAR_M3 (1u << (K_M3 - SR_CODED))
static uint64_t rar10_record_kept(const vg_reader *record)
{
    int l = rec_layout10(record);
    if (l == 10) return sr_record_kept(&SP10, record, RAR_RR | RAR_X29 | RAR_M3, rar_kept_seg);
    return rar9_record_kept(record);
}
static uint64_t rar_encoded_size10(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    int l = rec_layout10(r);
    if (!l) { sr_seterr(e, el, "rar: not a RAR/7, RAR/9 or RAR/10 record"); return UINT64_MAX; }
    return sr_encoded_size(sp_of10(l), ct, r, e, el);
}
static void *rar_encoder_open10(const vg_reader *ct, const vg_reader *r, char *e, size_t el)
{
    const uint64_t k = rar10_record_kept(r);
    if (k != 0 && k != UINT64_MAX) { sr_seterr(e, el, "rar: the record keeps %llu bytes (a fallback): version 10 closes no fallback", (unsigned long long)k); return NULL; }
    int l = rec_layout10(r);
    if (!l) { sr_seterr(e, el, "rar: not a RAR/7, RAR/9 or RAR/10 record"); return NULL; }
    return sr_enc_open(sp_of10(l), ct, r, e, el);
}

const vg_plugin vg_plugin_rar10 = {
    VG_PLUGIN_ABI,
    "RAR",
    10,
    "RAR archive or volume set as version 9 (stored files, recovery records, DxWnd's encrypted stored files, WinRAR -m1 "
    "made again exactly; an archive cut short refused), and solid groups compressed by WinRAR 3.x's -m3 to -m5 that an "
    "exact model found by differential testing makes again bit for bit (LZ files of one table run, PPM text files); any "
    "other compression refused",
    rar_recognise,
    rar_list10,
    decode_v10,
    rar_encoded_size10,
    rar_encoder_open10,
    rar_encode,
    rar_encoder_close,
    0, NULL, NULL, NULL, NULL   /* no side inputs: a set's volumes are the container */,
    .record_kept = rar10_record_kept
};
