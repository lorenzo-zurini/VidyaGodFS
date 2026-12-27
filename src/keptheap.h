#pragma once
// What a thread builds to keep (a parsed record, a table of entries) is said to the program's heap, when it has one
// that wants to know (the builder's, src/cli/ssdheap.cpp, TABLES KEPT: such blocks are laid in spans of their own in
// the heap's file, written once). Weak: in a program without that heap nothing is said.
extern "C" void vg_heap_cold(int Kept) __attribute__((weak));
struct KeptHere
{
    KeptHere() { if (vg_heap_cold) vg_heap_cold(1); }
    ~KeptHere() { if (vg_heap_cold) vg_heap_cold(0); }
    KeptHere(const KeptHere &) = delete;
    KeptHere &operator=(const KeptHere &) = delete;
};
