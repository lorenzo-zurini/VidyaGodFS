#pragma once
#include <cstdint>

// The memory this process may use: the machine's, or less when a cgroup (v2) caps the process and every cgroup above it
// (memory.max, memory.high: the smallest). Every cache budget that scales with memory reads this, not the machine's
// memory: a storage job runs in an 8 GB systemd scope on a 32 GB machine, and the caches it sized by 32 GB (a 1 GiB
// block cache, 2 GiB of delta matcher indexes) filled the scope beside the converter (Subnautica, 12-02).
// VGFS_MEMORY_MB overrides (read each call); the limits are read once.
uint64_t UsableMemory();
