#ifndef VIDYAGODFS_VFSOPS_H
#define VIDYAGODFS_VFSOPS_H

// ---------------------------------------------------------------------------
// VfsOps — the backend-neutral filesystem operations. This is the seam a mount backend
// (FUSE on Linux via fuse_backend.cpp, WinFsp on Windows via winfsp_backend.cpp) drives:
// each op takes a VfsState + a NORMALIZED virtual path (NormalizeVPath output) and neutral
// arguments, performs the union-overlay logic (Resolve/CopyUp/whiteout/…) plus the host
// I/O (through the HostIO shim), and returns neutral results. No fuse_* / FSP_* / struct
// stat types cross this boundary — the backend adapts to/from its own structs.
//
// These bodies were lifted verbatim (behavior-preserving) out of the old fuseops.cpp; the
// FUSE adapter is now a thin translation of fuse_operations ↔ these calls.
// ---------------------------------------------------------------------------

#include "overlay.h"     // VfsState, Resolve/CopyUp/… (neutral core)
#include "ziplayer.h"    // ZipReader
#include "hostio.h"      // HostIO::Fd / StatvfsInfo

#include <string>
#include <functional>
#include <cstdint>
#include <cstddef>
#include <sys/types.h>   // ssize_t

// A per-open handle: a host fd (dir-layer / writelayer / passthrough) OR a zip-entry reader
// (read-only). Neutral — the backend stashes the pointer in its own per-open slot
// (fuse_file_info::fh / a WinFsp file context).
struct OpenFile {
    HostIO::Fd fd  = -1;
    ZipReader *zip = nullptr;
    //Opened over a lower copy on a writable mount — to read, or to read and write with the copy-up waiting for the first
    //write or truncate: fd/zip read from below (never changed after the open) until the path is copied up, through
    //this handle or any other; from then on the copy, held by the path's marker (pending->upper). The lower handles
    //stay open until the release, so a read in flight never meets a closed descriptor. Null pending: an ordinary
    //handle.
    std::shared_ptr<VfsState::PendingCopy> pending;
    VfsState                *state = nullptr;
    std::string              vrel;
    int                      flags = 0;
    //The spec's patches for this file, laid over what fd/zip read (a lower copy); never over the copy-up (it has them).
    const PatchRuns         *patch = nullptr;
};

// Neutral file attributes (VfsGetattr output). The backend converts to struct stat (FUSE)
// or FSP_FSCTL_FILE_INFO (WinFsp). Type is carried as explicit flags so the neutral layer
// needs no POSIX S_IF* macros; `perms` is the 0777 permission bits.
struct VfsAttr {
    bool     isDir     = false;
    bool     isSymlink = false;
    uint32_t perms     = 0;
    uint64_t size      = 0;
    int64_t  mtime     = 0;   // seconds since epoch
    uint32_t nlink     = 1;
    uint32_t uid       = 0;
    uint32_t gid       = 0;
};

// How a file's bytes are made, as 32 hex digits (a 128-bit hash of its ByteSource's description): two files with the
// same recipe in one mount are the same bytes, so a reader that hashed one need not read the other (a catalogue walking
// every version of a delta chain reads only what a version changed). -ENODATA: it cannot say (a file with patches
// laid over it, a compressed zip member, bytes made in memory); read it.
int VfsRecipe(VfsState &S, const std::string &v, std::string &out);

// readdir sink: invoked once per merged child name (the backend fills its own dir buffer).
using DirFiller = std::function<void(const std::string &name)>;

// All paths are normalized vrel ("" == mount root). Return 0 or -errno unless noted.
int     VfsGetattr (VfsState &S, const std::string &vrel, VfsAttr &out);
int     VfsReaddir (VfsState &S, const std::string &vrel, const DirFiller &fill);
// Each child with its attributes (getattr's): a listing that says what each entry is (d_type). Programs walk a
// tree by the listing's type — Xenia took every folder of an untyped listing for a file.
using TypedDirFiller = std::function<void(const std::string &name, const VfsAttr &attr)>;
int     VfsReaddirTyped(VfsState &S, const std::string &vrel, const TypedDirFiller &fill);
int     VfsOpen    (VfsState &S, const std::string &vrel, int flags, OpenFile *&out);          // out=nullptr → dir (no handle), returns 0
int     VfsCreate  (VfsState &S, const std::string &vrel, uint32_t mode, int flags, OpenFile *&out);
// Where a read's bytes lie in a host file, when they lie in one as stored (a plain file; a STORED member of an archive
// read straight from its file): the backend hands the kernel that file and offset (splice) instead of copying them
// through a buffer. False otherwise (a delta's view, a compressed member): then VfsRead.
long long DebugLazyOpens();    // TEST ONLY: files opened for writing whose copy-up waits for a change
long long DebugLazyCopies();   // TEST ONLY: of those, copied up at their first change
bool    VfsReadFrom(OpenFile *of, size_t size, uint64_t off, int &fd, uint64_t &pos, size_t &len);
ssize_t VfsRead    (OpenFile *of, void *buf, size_t size, uint64_t off);                        // bytes read (>=0) or -errno
ssize_t VfsWrite   (VfsState &S, OpenFile *of, const void *buf, size_t size, uint64_t off);
void    VfsRelease (OpenFile *of);                                                              // closes fd / frees reader / deletes handle
int     VfsMkdir   (VfsState &S, const std::string &vrel, uint32_t mode);
int     VfsUnlink  (VfsState &S, const std::string &vrel);
int     VfsRmdir   (VfsState &S, const std::string &vrel);
int     VfsRename  (VfsState &S, const std::string &vfrom, const std::string &vto);
int     VfsTruncate(VfsState &S, const std::string &vrel, OpenFile *of, uint64_t size);         // of may be null (path form)
int     VfsChmod   (VfsState &S, const std::string &vrel, uint32_t mode);
int     VfsUtimens (VfsState &S, const std::string &vrel, HostIO::TimeSpec atime, HostIO::TimeSpec mtime);   // nsec may be TimeNow / TimeOmit
int     VfsReadlink(VfsState &S, const std::string &vrel, std::string &target);
int     VfsSymlink (VfsState &S, const std::string &target, const std::string &vrel);
int     VfsLink    (VfsState &S, const std::string &vexisting, const std::string &vnew);   // a hard link
int     VfsFsync   (OpenFile *of);
int     VfsStatfs  (VfsState &S, HostIO::StatvfsInfo &out);

#endif // VIDYAGODFS_VFSOPS_H
