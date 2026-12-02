/* arcnames.h - members from an archive's own names, for the simple archive plugins (wad.c, grp.c, afs.c, dgo.c, rff.c).
 *
 * An archive's directory gives each file a name (raw bytes) and where its bytes are. vgarc_emit turns those names into
 * the ABI's paths and gives the members in bytewise path order, folders included (vgplugin.h), by one rule for all of
 * these formats:
 *
 *   - a name is read as UTF-8 when it is valid UTF-8, else as Windows-1252 (its undefined bytes 81 8D 8F 90 9D become
 *     %XX), as the BSA plugin reads its names;
 *   - with VGARC_FLAT the name is one path part: '/' becomes %2F and '\' %5C (a DOOM lump called "VILE\1" is a file,
 *     not a folder); without it, '/' and '\' separate folders, and empty and "." parts are dropped;
 *   - a part ".." becomes %2E%2E, a lone "." (flat) %2E, a control byte (below 0x20, or 0x7F) %XX; a path that would be
 *     empty is %2E;
 *   - duplicates: in directory order, a file whose path is already taken (by an earlier file, or by a folder another
 *     path implies) gets "~2" after it, or "~3", the first one free.
 *   - a folder the archive names (kind VG_DIR) is a folder like the ones paths imply (a name that leaves no path, the
 *     root, is no member); a link (VG_LINK) takes its path as a file does.
 *
 * The plugin keeps its own entries; the helper allocates only while it runs and frees everything before it returns.
 */
#ifndef VG_ARCNAMES_H
#define VG_ARCNAMES_H

#include "vgplugin.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vgarc_entry {
    const unsigned char *name;  /* the directory's bytes for its name (no NUL needed) */
    size_t name_n;
    uint64_t at, n;             /* its one extent (of the container or the content: `where`); n 0: a file of no bytes */
    /* (left zero by the plugins that list files only) */
    uint32_t kind;              /* VG_FILE; VG_DIR: a folder the archive names (listed even when empty; at, n unused);
                                   VG_LINK: a link to `link` (at, n unused) */
    const char *link;           /* VG_LINK: its target, NUL-terminated, relative and clean (the plugin checked it) */
} vgarc_entry;

#define VGARC_FLAT 1u

/* Gives every entry as a member (VG_FILE, `where`, one extent unless empty) and every folder its path implies, in path
 * order. `who` names the plugin in errors ("wad"). VG_OK, or VG_ERR with err set (too many members, a path too long,
 * out of memory, or the callback refused). */
int vgarc_emit(const vgarc_entry *e, size_t n, unsigned flags, uint32_t where, const char *who,
               vg_member_fn fn, void *user, char *err, size_t errlen);

#ifdef __cplusplus
}
#endif

#endif /* VG_ARCNAMES_H */
