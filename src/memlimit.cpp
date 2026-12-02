#include "memlimit.h"
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <string>
#ifdef _WIN32
#include <windows.h>     // GlobalMemoryStatusEx
#else
#include <unistd.h>      // sysconf
#endif

namespace {
uint64_t MachineMemory()
{
    uint64_t Ram = 0;
#ifdef _WIN32
    MEMORYSTATUSEX M{}; M.dwLength = sizeof M;
    if (GlobalMemoryStatusEx(&M)) Ram = M.ullTotalPhys;
#else
    const long Pages = sysconf(_SC_PHYS_PAGES), Page = sysconf(_SC_PAGE_SIZE);
    if (Pages > 0 && Page > 0) Ram = (uint64_t)Pages * (uint64_t)Page;
#endif
    return Ram;
}
#ifdef __linux__
//The smallest limit of the process's cgroup v2 and its ancestors ("max": none), 0 when none is set
uint64_t CgroupLimit()
{
    std::ifstream C("/proc/self/cgroup");
    std::string L, Rel;
    while (std::getline(C, L)) if (L.rfind("0::", 0) == 0) { Rel = L.substr(3); break; }
    if (Rel.empty() || Rel[0] != '/') return 0;
    uint64_t Lim = 0;
    for (;;)
    {
        while (Rel.size() > 1 && Rel.back() == '/') Rel.pop_back();
        for (const char *F : { "/memory.max", "/memory.high" })
        {
            std::ifstream X("/sys/fs/cgroup" + (Rel == "/" ? std::string() : Rel) + F);
            std::string V;
            if (!(X >> V) || V == "max") continue;
            char *End = nullptr;
            const unsigned long long N = std::strtoull(V.c_str(), &End, 10);
            if (End && *End == 0 && N > 0) Lim = Lim ? std::min<uint64_t>(Lim, N) : N;
        }
        if (Rel == "/") break;
        const size_t S = Rel.rfind('/');
        Rel = S == 0 || S == std::string::npos ? std::string("/") : Rel.substr(0, S);
    }
    return Lim;
}
#endif
} // namespace

uint64_t UsableMemory()
{
    if (const char *E = std::getenv("VGFS_MEMORY_MB"); E && *E)
        if (const long long Mb = std::atoll(E); Mb > 0) return (uint64_t)Mb << 20;
    static const uint64_t M = [] {                    // (the machine's and the cgroups' limits: read once)
        uint64_t Ram = MachineMemory();
#ifdef __linux__
        if (const uint64_t C = CgroupLimit(); C && (!Ram || C < Ram)) Ram = C;
#endif
        return Ram;
    }();
    return M;
}
