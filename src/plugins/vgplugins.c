/* vgplugins.c - the format plugins built into this build (vgplugin.h). A plugin is added here, in name order. */
#include "vgplugin.h"

#include <string.h>

extern const vg_plugin vg_plugin_cdsector;

const vg_plugin *const vg_plugins[] = {
    &vg_plugin_cdsector,
    NULL
};

const vg_plugin *vg_plugin_find(const char *name, uint32_t version)
{
    for (const vg_plugin *const *p = vg_plugins; *p; ++p)
        if ((*p)->version == version && strcmp((*p)->name, name) == 0) return *p;
    return NULL;
}
