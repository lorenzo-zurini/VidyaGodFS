#include "layerspec.h"
#include "vgdelta.h"     // ShareCachedBlockBudget
#include "overlay.h"
#include "mountsession.h"

#include <iostream>
#include <vector>
#include <cerrno>
#include <climits>
#include <cstdlib>
#include <string>
#ifdef __GLIBC__
#include <malloc.h>      // mallopt: a fixed mmap threshold
#endif

// vidyagodfs <spec.json> <mountpoint> [--watch-pid <pid>] [--uncached] [extra backend opts...]
//
// Backend-neutral entry point: parse the layer-spec, build the merged-filesystem state, and hand
// off to the platform mount backend (MountSession::Run — FUSE on Linux, WinFsp on Windows). All
// mount/serve/watchdog/unmount mechanics live in the backend; this file knows nothing about them.
//
// --uncached: the kernel keeps nothing it was told (lookups, attributes, misses, listings) — a view of a writelayer
// another mount of the same spec writes, read as it is now (VfsState::uncached).
//
// --watch-pid <pid>: auto-unmount the moment that pid dies, so a crash/kill of the VidyaGod app
// can't leave the mount dangling (the backend implements the watch).
int main(int argc, char **argv)
{
    if (argc < 3)
    {
        std::cerr << "usage: vidyagodfs <spec.json> <mountpoint> [--watch-pid <pid>] [--uncached] [backend opts...]\n";
        return 2;
    }

    std::string specPath   = argv[1];
    std::string mountpoint = argv[2];

    // Pull out --watch-pid <pid> and `-o keep-symlinks` (ours, not backend options); everything else
    // passes through to the backend. keep-symlinks restores pre-abolition behavior: data layers serve
    // symlink entries as symlinks instead of flattening them to their targets (default: flatten).
    long long watchPid = 0;
    bool keepSymlinks = false, uncached = false;
    std::vector<std::string> backendArgs;
    for (int i = 3; i < argc; ++i)
    {
        std::string a = argv[i];
        if (a == "--watch-pid" && i + 1 < argc)
        {
            //A pid, whole and positive — else no mount (one whose spawner is unknown would never be taken down).
            const std::string P = argv[++i];
            char *End = nullptr;
            errno = 0;
            watchPid = std::strtoll(P.c_str(), &End, 10);
            //Digits only, and a pid_t: a value cut down to one would watch another process (1: init, never gone).
            if (P.empty() || P[0] < '0' || P[0] > '9' || *End != '\0' || errno == ERANGE || watchPid <= 0 || watchPid > INT_MAX)
            { std::cerr << "[vidyagodfs] --watch-pid wants a process id, not '" << P << "'\n"; return 2; }
            continue;
        }
        if (a == "--uncached") { uncached = true; continue; }
        if (a == "-o" && i + 1 < argc && std::string(argv[i + 1]) == "keep-symlinks") { keepSymlinks = true; ++i; continue; }
        if (a == "keep-symlinks") { keepSymlinks = true; continue; }
        backendArgs.push_back(a);
    }

#ifdef __GLIBC__
    //The decompressed delta blocks (256 KiB each, a cache of up to 1 GiB) are mapped and unmapped one by one, never laid
    //in the heap among the small allocations that outlive them: glibc raises its threshold to the size of the first one
    //freed, and from then on every block went into a thread's heap, which kept its holes. Hashing a chain of 874 versions
    //through the mount held 2.8 GB with the threshold moving, 1.8 GB with it fixed here.
    mallopt(M_MMAP_THRESHOLD, 128 * 1024);
#endif
    Spec spec;
    std::string err;
    if (!ParseSpec(specPath, spec, err)) { std::cerr << "[vidyagodfs] " << err << "\n"; return 1; }
    if (spec.mountpoint.empty()) spec.mountpoint = mountpoint;
    vgdelta::ShareCachedBlockBudget(spec.launchMounts);

    static VfsState state;
    state.flattenSymlinks = !keepSymlinks;
    state.uncached = uncached;
    //A layer that cannot be read (a corrupt archive or delta) is said, not an abort: nothing it throws escapes.
    bool Inited = false;
    try { Inited = state.Init(spec, err); }
    catch (const std::exception &E) { err = std::string("a layer could not be read: ") + E.what(); }
    if (!Inited) { std::cerr << "[vidyagodfs] init: " << err << "\n"; return 1; }

    return MountSession::Run(state, mountpoint, watchPid, backendArgs);
}
