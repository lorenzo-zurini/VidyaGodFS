/* vgplugin.h - the C ABI of a VidyaGod format plugin (MetaPackageFormat 26.4, generation 10).
 *
 * An archive or stream format (a zip, a CD's sectors, an ISO 9660 file system, a cabinet) is a PLUGIN: plain C11, built
 * into the application (never shipped in a package), named by its ENCODING ("ZIP", "CDSECTOR", "ISO9660", "CAB": the
 * name an address uses after '#', [A-Z0-9_]+) and versioned. A shipped version never changes what it lists, decodes or
 * encodes: a change is a new version beside the old (the old stays, so every record made with it keeps reading).
 *
 * What a plugin does, all over byte readers the host gives it (a plugin opens no file and allocates what it needs with
 * malloc/free; it keeps no global state; every call may run on any thread, two calls on one handle never at once):
 *
 *   recognise   whether a container is one of this format's (a look at its first bytes and its size).
 *   list        the container's members: path, size, kind, and where its bytes are - ranges of the CONTAINER (a stored
 *               member, an ISO 9660 file: the mount reads them as they are), or ranges of the CONTENT (a compressed or
 *               sector-wrapped format: see decode). Headers only: list never decodes a member's data.
 *   decode      (formats whose members are not plain ranges of the container) the container as CONTENT (the decoded
 *               bytes: its header and every member's data, laid out as the plugin defines, so that list's VG_IN_CONTENT
 *               extents are ranges of it) and a RECORD (what encoding needs beyond the content: an encoder's decisions,
 *               the bytes a CD's EDC/ECC does not regenerate, …). REFUSED unless encode gives the container back bit for
 *               bit: decode checks it itself before it succeeds.
 *   encode      bytes [at, at+n) of the container from content + record, at any offset (a record keeps what random
 *               access needs: checkpoints every so many bytes), through an encoder handle opened once per reader.
 *
 * A listed-only format (ISO 9660: its files are ranges of the image) sets decode and the encoder functions to NULL.
 * A format that needs files beside its container (side inputs) declares how many and gives the _sides forms (below).
 *
 * Bounds: a plugin reads containers from peers. It must refuse (return VG_ERR with a message), never crash, loop or
 * allocate without bound, on any bytes: every count, offset and size it reads is checked against the container's size
 * and against the limits below before it is used.
 */
#ifndef VGPLUGIN_H
#define VGPLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ABI 2 (28 December): record_kept, appended at the end of struct vg_plugin (below). Plugins initialise the struct
 * positionally, so one built without it has it NULL. */
#define VG_PLUGIN_ABI 2

#define VG_OK 0
#define VG_ERR (-1)        /* refused: err holds why (UTF-8, NUL-terminated, cut to errlen) */
#define VG_STOP 1          /* (from a member callback) stop listing; list then returns VG_OK */

/* limits every plugin keeps (a container may hold fewer, never more) */
#define VG_MAX_MEMBERS (1u << 22)
#define VG_MAX_PATH 4096u                 /* a member's path, in bytes */
#define VG_MAX_EXTENTS (1u << 24)         /* every member's extents together */

/* A reader: n bytes at `at`, all of them, into buf. Returns VG_OK, or VG_ERR when they do not all read. `size` is the
 * whole length. The host's readers are safe to call from any thread. */
typedef struct vg_reader {
    void *ctx;
    uint64_t size;
    int (*read)(void *ctx, uint64_t at, void *buf, size_t n);
} vg_reader;

/* A writer: appends n bytes. Returns VG_OK or VG_ERR (the host is out of room: the plugin stops and returns VG_ERR). */
typedef struct vg_writer {
    void *ctx;
    int (*write)(void *ctx, const void *buf, size_t n);
} vg_writer;

typedef struct vg_extent { uint64_t at, n; } vg_extent;

enum vg_kind { VG_FILE = 0, VG_DIR = 1, VG_LINK = 2 };
enum vg_where {
    VG_IN_CONTAINER = 0,   /* its extents are ranges of the container (served as they are) */
    VG_IN_CONTENT = 1      /* its extents are ranges of the content decode makes (the container is coded) */
};

typedef struct vg_member {
    const char *path;          /* UTF-8, parts between '/', none empty, "." or ".."; no NUL, '\\', tab, CR, LF */
    uint64_t size;             /* a file's bytes (the sum of its extents' n); 0 for a folder or a link */
    uint32_t kind;             /* vg_kind */
    uint32_t where;            /* vg_where */
    const char *link;          /* VG_LINK: its target (relative), else NULL */
    size_t nextents;
    const vg_extent *extents;  /* in order; a file of no bytes has none */
} vg_member;

/* Called once per member, in bytewise path order, every folder included (a member's folders before it). The member
 * and everything it points to live only during the call. Returns VG_OK to go on, VG_STOP to stop. */
typedef int (*vg_member_fn)(void *user, const vg_member *m);

typedef struct vg_plugin {
    uint32_t abi;              /* VG_PLUGIN_ABI */
    const char *name;          /* the encoding, [A-Z0-9_]+ */
    uint32_t version;          /* 1, 2, …: what it reads and builds never changes within a version */
    const char *summary;       /* one line: what it is ("ISO 9660 file system, with Joliet names") */

    /* 1: this format's; 0: not (never an error: an unknown container is simply not this format's) */
    int (*recognise)(const vg_reader *container);

    /* the members (vg_member_fn order), headers only. VG_OK, or VG_ERR with err set. */
    int (*list)(const vg_reader *container, vg_member_fn fn, void *user, char *err, size_t errlen);

    /* coded formats only (NULL otherwise): the container as content + record, refused unless encode rebuilds it bit
     * for bit (checked here). The content's layout is the one list's VG_IN_CONTENT extents describe. */
    int (*decode)(const vg_reader *container, vg_writer *content, vg_writer *record, char *err, size_t errlen);

    /* coded formats only: the container's size from content + record, without encoding it (UINT64_MAX: refused) */
    uint64_t (*encoded_size)(const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
    /* an encoder over content + record (both outlive it); NULL with err set when the record does not read */
    void *(*encoder_open)(const vg_reader *content, const vg_reader *record, char *err, size_t errlen);
    /* bytes [at, at+n) of the container; at+n never past encoded_size. VG_OK or VG_ERR */
    int (*encode)(void *encoder, uint64_t at, void *buf, size_t n, char *err, size_t errlen);
    void (*encoder_close)(void *encoder);

    /* SIDE INPUTS (an addition to ABI 1, at the end: a plugin without them leaves them 0 and NULL). Files a format reads
     * beside its container, in an order the format defines and its summary states: an InstallShield volume's data1.hdr,
     * the setup.exe of an Inno Setup installer's slices. nsides: how many it reads. When nsides > 0 the host calls the
     * _sides forms below (sides: an array of nsides readers) and never list, decode, encoded_size or encoder_open. A side
     * input is read only, never part of the content: the record may not copy it either (it is there when the container
     * is made). */
    uint32_t nsides;
    int (*list_sides)(const vg_reader *container, const vg_reader *sides, vg_member_fn fn, void *user, char *err, size_t errlen);
    int (*decode_sides)(const vg_reader *container, const vg_reader *sides, vg_writer *content, vg_writer *record, char *err, size_t errlen);
    uint64_t (*encoded_size_sides)(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen);
    void *(*encoder_open_sides)(const vg_reader *content, const vg_reader *record, const vg_reader *sides, char *err, size_t errlen);

    /* RECORD_KEPT (ABI 2, appended last; USER 12-28: a plugin keeps no fallback in a record). What a record of this
     * plugin holds besides layout: the number of its bytes that are a KEPT STREAM (compressed bytes kept as they are, a
     * stream no encoder here makes again), a PARSE, TOKENS or OPS (an LZ stream's instructions, a deflate stream's
     * token bits), a MODEL'S BODY (corrections against a predictor), or CORRECTIONS and EXCEPTIONS to an encoder. Every
     * other byte is LAYOUT AND PARAMETERS: headers, directories, tables, padding, sizes, an encoder's settings, the
     * record's own index and trailer. So:
     *   0            the record is layout and parameters only: the container is made again exactly by encoders here;
     *   n > 0        n of its bytes are kept (a fallback: the builder may hold the container as a plugin gap);
     *   UINT64_MAX   the record does not read as one of this plugin version's records (another plugin's, damaged).
     * It reads the record alone (no content; no side inputs), never the whole record into memory at once, and it is as
     * bounded as encoder_open on any bytes. A listed-only plugin writes no record and leaves it NULL; NULL also means
     * UNKNOWN for a plugin built without it (the builder then keeps its own rule for that plugin).
     * It REPORTS on a record and changes nothing a version lists, decodes or encodes, so a shipped version may gain it:
     * the "a shipped version never changes" rule above is about what a version reads and builds, which this is not. */
    uint64_t (*record_kept)(const vg_reader *record);
} vg_plugin;

/* The plugins built into this build (vgplugins.c): NULL-terminated, in name order. */
extern const vg_plugin *const vg_plugins[];

/* The plugin of an encoding and version, or NULL when this build has none. */
const vg_plugin *vg_plugin_find(const char *name, uint32_t version);

#ifdef __cplusplus
}
#endif

#endif /* VGPLUGIN_H */
