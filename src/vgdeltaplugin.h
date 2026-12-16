// vgdeltaplugin.h - VGDELTA 1, the format plugin that keeps a gen 9 opaque delta as it is (see vgdeltaplugin.cpp).
#ifndef VIDYAGODFS_VGDELTAPLUGIN_H
#define VIDYAGODFS_VGDELTAPLUGIN_H

#include "plugins/vgplugin.h"

extern "C" const vg_plugin vg_plugin_vgdelta;

namespace vgdelta {
// Whether P is VGDELTA (the host makes its bytes with DeltaByteSource itself: a chain composed flat)
bool IsPlugin(const vg_plugin &P);
}

#endif
