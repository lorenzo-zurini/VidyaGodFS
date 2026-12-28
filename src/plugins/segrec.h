/* segrec.h - a container as SEGMENTS: the record, the encoder and the member listing the PC archive plugins share
 * (VFS4A, RFA, FORGE, ARXPAK, MPQ: vgplugin.h).
 *
 * A container is cut into segments that cover it exactly, in order. A segment is n bytes of the container and is one of
 *   SR_RAW     its bytes are kept in the record (headers, directories, gaps, padding: what no encoder here makes again);
 *   SR_STORED  its bytes are the content's (a member kept as it is);
 *   SR_KEEP    its bytes are kept in the record, and its decoded bytes are in the content too (a coded piece no encoder
 *              here makes again: the per-member fallback, so the member is still whole in the content);
 *   a CODED kind (SR_CODED and up, the plugin's own): made by the plugin's generator from the segment's content bytes
 *              (c_n) and record bytes (r_n), and from the plugin's HEAD (settings for the whole container).
 * CONTENT: every segment's content bytes, in segment order. RECORD: every segment's record bytes in segment order (the
 * BLOBS), the TABLE, the HEAD, then a 64-byte TRAILER.
 * TABLE (unsigned LEB128 varints): per segment its kind, its arg (a small number its generator reads), n, and for the
 *   kinds that have them c_n (SR_KEEP and coded kinds) and r_n (coded kinds). SR_RAW has c_n 0 and r_n n; SR_STORED
 *   c_n n and r_n 0; SR_KEEP r_n n.
 * TRAILER: the plugin's 8-byte magic, then 64-bit little-endian: the container's size, the content's size, the number of
 *   segments, where the table begins in the record and its length, where the head begins and its length.
 *
 * A generator makes one whole segment (at most SR_MAX_SEG bytes) into a buffer; the encoder keeps the last one made, so a
 * reader going forward makes each once. A generator may keep state across calls (the plugin's own: a stream that runs on
 * from one segment to the next) and may fetch other segments' bytes (sr_fetch) to rebuild that state when it is asked
 * for a segment out of order.
 *
 * DECODE builds the record with an sr_build: the plugin adds segments in order; a coded segment is checked first
 * (sr_check runs the same generator over the bytes it would write and compares them with the container's), and only
 * checked segments are put. sr_finish writes the table, head and trailer and reads them back as an encoder does.
 *
 * Bounds: at most SR_MAX_SEGS segments, a coded or kept segment of at most SR_MAX_SEG bytes (container, content and
 * record each), a head of at most SR_MAX_HEAD bytes. Everything read from a record is checked before it is used.
 */
#ifndef VG_SEGREC_H
#define VG_SEGREC_H

#include "vgplugin.h"

#ifdef __cplusplus
extern "C" {
#endif

enum { SR_RAW = 0, SR_STORED = 1, SR_KEEP = 2, SR_CODED = 3 };
#define SR_MAX_SEGS (1u << 23)
#define SR_MAX_SEG (64u << 20)
#define SR_MAX_HEAD (64u << 20)
#define SR_TRAILER 64u

typedef struct sr_seg {
    uint64_t at, n;            /* its bytes of the container */
    uint64_t c_at, c_n;        /* of the content */
    uint64_t r_at, r_n;        /* of the record */
    uint32_t kind, arg;
} sr_seg;

typedef struct sr_src sr_src;  /* what a generator may fetch other segments through */

/* Makes segment i (s: its entry; content: its c_n bytes; rec: its r_n bytes) into out (s->n bytes). VG_OK, or VG_ERR
 * with err set (a segment the generator does not make: in decode, a mismatch is not an error, see sr_check). */
typedef int (*sr_gen_fn)(void *state, sr_src *src, uint64_t i, const sr_seg *s, const unsigned char *content,
                         const unsigned char *rec, unsigned char *out, char *err, size_t errlen);

typedef struct sr_plugin {
    const char *tag;                     /* for messages ("vfs4a") */
    unsigned char magic[8];              /* the trailer's */
    uint32_t kinds;                      /* coded kinds SR_CODED .. SR_CODED + kinds - 1 */
    sr_gen_fn gen;
    /* a generator's state over a head (NULL: none needed, or out of memory with err set when new_state is given) */
    void *(*new_state)(const unsigned char *head, size_t head_n, char *err, size_t errlen);
    void (*free_state)(void *state);
    /* checks an entry of a coded kind as read from a table (its arg, its sizes); VG_OK or VG_ERR with err set */
    int (*check_seg)(const sr_seg *s, char *err, size_t errlen);
} sr_plugin;

/* Segment i's entry, content and record bytes (valid until the next fetch through src). VG_OK or VG_ERR. */
int sr_fetch(sr_src *src, uint64_t i, const sr_seg **s, const unsigned char **content, const unsigned char **rec,
             char *err, size_t errlen);
/* Bytes [at, at + n) of the CONTAINER, all of them before segment i's start, for the generator of segment i (a part
 * computed over the bytes before it: a recovery record). Decode: read from the container sr_build_container gave (i must
 * be the segment being checked); encode: the segments before i made again (coded ones into buffers of their own, so the
 * segment being made is not disturbed; a generator they run may not itself call this). VG_OK or VG_ERR. */
int sr_container(sr_src *src, uint64_t i, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
/* the number of segments src holds (an encoder: all of them; a decode: those put so far) */
uint64_t sr_count(const sr_src *src);

/* ---- decode -------------------------------------------------------------------------------------------------------- */

typedef struct sr_build sr_build;

sr_build *sr_build_new(const sr_plugin *P, vg_writer *content, vg_writer *record, const unsigned char *head,
                       size_t head_n, char *err, size_t errlen);
void sr_build_free(sr_build *b);
/* the container being decoded, for generators that read the bytes before their segment (sr_container) */
void sr_build_container(sr_build *b, const vg_reader *c);
/* the source a generator sees during decode: decode checks segments in order, so a generator runs on from its state and
 * never fetches (sr_fetch through it is refused) */
sr_src *sr_build_src(sr_build *b);
uint64_t sr_build_count(const sr_build *b);
uint64_t sr_build_at(const sr_build *b);      /* the container bytes covered so far */
/* the generator's own state in decode (as new_state made it over the head given to sr_build_new) */
void *sr_build_state(sr_build *b);

/* SR_RAW / SR_STORED from the container's bytes [at, at + n), or SR_RAW from memory */
int sr_raw(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, char *err, size_t errlen);
int sr_raw_mem(sr_build *b, const void *p, uint64_t n, char *err, size_t errlen);
int sr_stored(sr_build *b, const vg_reader *c, uint64_t at, uint64_t n, char *err, size_t errlen);
/* SR_KEEP: the container's bytes orig[0, n) kept, its decoded bytes content[0, c_n) */
int sr_keep(sr_build *b, const void *orig, uint64_t n, const void *content, uint64_t c_n, char *err, size_t errlen);
/* Whether the generator makes orig[0, n) from (kind, arg, content, rec), as segment number index (sr_build_count() for
 * the next one, more for those after it in a group the plugin checks before putting). 1: it does; 0: it does not; -1: an
 * error decode must stop for (out of memory), err set. */
int sr_check(sr_build *b, uint64_t index, uint32_t kind, uint32_t arg, const void *orig, uint64_t n, const void *content,
             uint64_t c_n, const void *rec, uint64_t r_n, char *err, size_t errlen);
/* puts a coded segment (checked by the caller with sr_check) */
int sr_put(sr_build *b, uint32_t kind, uint32_t arg, uint64_t n, const void *content, uint64_t c_n, const void *rec,
           uint64_t r_n, char *err, size_t errlen);
/* writes the table, head and trailer; refused unless the segments cover exactly container_size bytes and the record reads
 * back as an encoder reads it */
int sr_finish(sr_build *b, uint64_t container_size, char *err, size_t errlen);

/* ---- encode -------------------------------------------------------------------------------------------------------- */

typedef struct sr_enc sr_enc;

/* the container's size from a record's trailer (UINT64_MAX: refused) */
uint64_t sr_encoded_size(const sr_plugin *P, const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
sr_enc *sr_enc_open(const sr_plugin *P, const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
int sr_enc_read(sr_enc *e, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
void sr_enc_close(sr_enc *e);
/* the head of an open encoder's record */
const unsigned char *sr_enc_head(const sr_enc *e, size_t *n);
/* the number of SR_KEEP segments in an open encoder's record (arc-lzoexact, 12-28: the layouts written under the no
 * fallback ruling keep no bytes, so their encoders refuse a record with any) */
uint64_t sr_enc_kept(const sr_enc *e);

/* ---- record_kept (vgplugin.h) ------------------------------------------------------------------------------------- */

/* How many record bytes of one coded segment are kept (a stream's ops, a model's body, corrections, a kept stream inside
 * the segment's record bytes) rather than parameters: the plugin's classifier, for coded kinds whose segments are not all
 * alike (a deflate unit's kind byte, a stored chunk's flag in arg). s: the segment (s->r_at, s->r_n: its record bytes,
 * from the record's first byte); head: the record's head. At most s->r_n, or UINT64_MAX when its bytes do not read. */
typedef uint64_t (*sr_kept_fn)(const sr_seg *s, const vg_reader *record, const unsigned char *head, size_t head_n);

/* A record's kept bytes by its segments: SR_RAW and SR_STORED are layout (0); SR_KEEP keeps its n bytes; a coded segment
 * of kind SR_CODED + k is EXACT (parameters only: 0) when bit k of exact is set, else fn's count when fn is given, else
 * all its record bytes (a kind that keeps ops, a model's body or corrections). The table, head and trailer are layout.
 * UINT64_MAX when the record is not this plugin's (P's trailer magic and kinds) or does not read as an encoder reads it. */
uint64_t sr_record_kept(const sr_plugin *P, const vg_reader *record, uint64_t exact, sr_kept_fn fn);
/* a deflate unit that fills a coded segment's record bytes after `skip` bytes and then `nv` varints of parameters
 * (zwrap.c's kind 3: the zlib header's 2 bytes and one varint; a unit alone: 0 and 0): its kept bytes by
 * vgu_record_kept (deflate.h), the parameters before it layout. For a plugin's own sr_kept_fn. */
uint64_t sr_unit_kept(const sr_seg *s, const vg_reader *record, uint64_t skip, unsigned nv);

/* a record's segments as an encoder reads them (*segs malloc'd, *ns of them; s->r_at from the record's first byte), for a
 * plugin's record_kept that needs more than one segment at a time. VG_OK, or VG_ERR when it is not P's or does not read. */
int sr_record_segs(const sr_plugin *P, const vg_reader *record, sr_seg **segs, uint64_t *ns);
/* a coded segment's record bytes (malloc'd, s->r_n of them; NULL when they do not read or memory runs out): for a
 * classifier that parses them (each is at most SR_MAX_SEG bytes) */
unsigned char *sr_seg_bytes(const sr_seg *s, const vg_reader *record);

/* ---- members ------------------------------------------------------------------------------------------------------- */

/* A listing: names in, members out in bytewise path order with their folders. A name is raw bytes: kept as they are when
 * they are valid UTF-8, else read as Windows-1252 (an undefined byte becomes %XX); '\' and '/' separate; empty and "."
 * parts are dropped, ".." becomes "%2E%2E", a control byte %XX; an empty path is "%2E". A path already taken gets "~2"
 * after it, or "~3", the first one free (in the order the names were added). */
typedef struct sr_list sr_list;

sr_list *sr_list_new(void);
void sr_list_free(sr_list *l);
/* a file of `size` bytes at content offset `at` (VG_IN_CONTENT; no extent when size is 0) */
int sr_list_add(sr_list *l, const unsigned char *name, size_t n, uint64_t at, uint64_t size, char *err, size_t errlen);
int sr_list_emit(sr_list *l, vg_member_fn fn, void *user, char *err, size_t errlen);

/* ---- small helpers ------------------------------------------------------------------------------------------------- */

void sr_seterr(char *err, size_t errlen, const char *fmt, ...);
int sr_rd(const vg_reader *r, uint64_t at, void *buf, size_t n);   /* bounds-checked read */
size_t sr_put_v(unsigned char *p, uint64_t v);                       /* a varint into p (at most 10 bytes) */
int sr_get_v(const unsigned char *p, size_t n, size_t *i, uint64_t *v);

#ifdef __cplusplus
}
#endif

#endif /* VG_SEGREC_H */
