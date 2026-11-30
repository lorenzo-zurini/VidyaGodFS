/* deflate.h - deflate streams (RFC 1951) as CONTENT + RECORD and back, for the format plugins that hold them.
 *
 * The ZIP plugin uses it for its DEFLATED members. It lives apart from zip.c because a cabinet's MSZIP blocks are deflate
 * streams too (each one's distances may reach into the block before it, which is what `history` is for), so the CAB
 * plugin can share the same decoder, record and encoder instead of keeping a second copy.
 *
 * What a stream becomes:
 *   - its inflated bytes, written to the content;
 *   - a record that holds everything else the original bits need, as bits, least significant first like deflate's own:
 *       each block's 3 header bits; a stored block's padding bits (exactly as sent) and its LEN (NLEN is always ~LEN,
 *       so it is not kept; the data is in the content); a dynamic block's header exactly as sent (HLIT, HDIST, HCLEN,
 *       the code-length code's lengths, then every code-length symbol with its extra bits, run-length codes included);
 *       then each token of a fixed or dynamic block: a 0 bit for a literal (the content holds its value, so a literal
 *       costs only that bit), or a 1 bit followed by the token's own bits as sent (its length code and extra bits, its
 *       distance code and extra bits, or the end-of-block code); and after the last block the padding bits to the byte;
 *   - checkpoints: places an encoder can start from without reading what came before. Each keeps the output bit
 *     position, the content offset, the record byte, the bits already in the output's partial byte, the block mode and,
 *     inside a dynamic block, where that block's header sits in the record (its tables are rebuilt from it). Encoding
 *     needs no history window: a match's bits are copied from the record, and the content just moves past its bytes.
 *
 * A stream's record bits run on across its checkpoints without a gap (a cursor that reads on past one must find the next
 * token there, not padding), so a checkpoint names a record bit; only a stream's end is padded to a byte.
 *
 * vgd_decode refuses a stream unless the encoder rebuilds it bit for bit: it re-encodes every run between checkpoints
 * from that run's own content and record bytes (all it keeps in memory: a few MiB at most) before it writes them out.
 */
#ifndef VG_DEFLATE_H
#define VG_DEFLATE_H

#include "vgplugin.h"

#ifdef __cplusplus
extern "C" {
#endif

enum vgd_mode {
    VGD_AT_BLOCK = 0,      /* a block's header comes next */
    VGD_IN_FIXED = 1,      /* between two tokens of a block with the fixed codes */
    VGD_IN_DYNAMIC = 2     /* between two tokens of a block with its own codes (their header: hbit) */
};

typedef struct vgd_checkpoint {
    uint64_t obit;         /* output bits from the stream's first byte */
    uint64_t cpos;         /* content bytes from the stream's first inflated byte */
    uint64_t rbit;         /* the record bit (counted from the record's start) where the bits from here on begin */
    uint64_t hbit;         /* VGD_IN_DYNAMIC: the record bit where the current block's header begins (after its 3
                              block bits); 0 otherwise */
    uint8_t mode;          /* vgd_mode */
    uint8_t final;         /* inside a block: it is the stream's last one */
    uint8_t partial;       /* the obit % 8 bits already sent in the byte at obit / 8 (low bits first) */
} vgd_checkpoint;

/* How often decode makes a checkpoint: at a block's start once this much output or content has passed since the last
 * one, and between two tokens once four times as much has. These numbers are part of what a record is: changing them
 * changes records, so they belong to a version of the plugin that uses them. */
#define VGD_CP_BITS (32768u * 8u)
#define VGD_CP_BYTES (1u << 20)

typedef int (*vgd_checkpoint_fn)(void *user, const vgd_checkpoint *cp);

typedef struct vgd_decode_args {
    const vg_reader *container;
    uint64_t at, n;                    /* the stream starts at byte `at` and may use up to n bytes (it may end before) */
    uint64_t max_out;                  /* refused when it inflates to more than this */
    const unsigned char *history;      /* the bytes just before the stream that its distances may reach (MSZIP), or NULL */
    size_t nhistory;
    vg_writer *content;                /* its inflated bytes */
    vg_writer *record;                 /* NULL: inflate only (no record, no checkpoints, no check) */
    uint64_t record_at;                /* record bytes already written before this stream */
    vgd_checkpoint_fn checkpoint;      /* every checkpoint (the first at the stream's start), or NULL */
    void *user;
} vgd_decode_args;

typedef struct vgd_decode_result {
    uint64_t used;                     /* bytes of the container the stream took, its last padding included */
    uint64_t produced;                 /* inflated bytes */
    uint64_t record_end;               /* record_at plus the record bytes written for it */
} vgd_decode_result;

int vgd_decode(const vgd_decode_args *a, vgd_decode_result *res, char *err, size_t errlen);

/* An encoder over one stream's content and record, started at a checkpoint and read forward. */
typedef struct vgd_cursor vgd_cursor;

vgd_cursor *vgd_cursor_new(void);
void vgd_cursor_free(vgd_cursor *c);
/* Starts at cp. The stream's inflated bytes are content [content_at, content_at + content_n); its record bits lie
 * below record_end; it is refused past out_max output bytes. */
int vgd_cursor_seek(vgd_cursor *c, const vg_reader *content, uint64_t content_at, uint64_t content_n,
                    const vg_reader *record, uint64_t record_end, uint64_t out_max, const vgd_checkpoint *cp,
                    char *err, size_t errlen);
/* The first output byte the cursor can still give (UINT64_MAX before a seek); reading before it needs a seek. */
uint64_t vgd_cursor_from(const vgd_cursor *c);
/* Output bytes [off, off + n) of the stream, off >= vgd_cursor_from. */
int vgd_cursor_read(vgd_cursor *c, uint64_t off, void *buf, size_t n, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_DEFLATE_H */
