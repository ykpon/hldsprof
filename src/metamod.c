#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "vm_bridge.h"

#define EXPORT __attribute__((visibility("default")))

typedef struct {
    const char *api, *name, *version, *date, *author, *url, *tag;
    int load, unload;
} MetaInfo;

static MetaInfo info = {
    "5:13", "HLDS Profiler VM", "3.2", __DATE__, "HLDS Profiler",
    "https://amxprof.hmm.su", "HLDSPROF", 1, 0
};
static VmMeasure observer;
static VmExec jit, interpreter;
static unsigned seen;

EXPORT void GiveFnptrsToDll(void *engine, void *globals)
{
    (void)engine;
    (void)globals;
}

EXPORT int Meta_Query(const char *api, MetaInfo **out, void *utilities)
{
    (void)utilities;
    if (!api || !out || strncmp(api, "5:", 2))
        return 0;
    *out = &info;
    return 1;
}

EXPORT int Meta_Attach(int when, void *table, void *globals, void *dll)
{
    (void)when;
    (void)globals;
    (void)dll;
    if (!table)
        return 0;
    memset(table, 0, 8 * sizeof(void *));
    // Metamod loads libraries locally. Make the two VM entry points visible
    // during normal ELF symbol resolution when AMX Mod X is loaded next.
    Dl_info self;
    return dladdr((void *)Meta_Attach, &self) &&
           dlopen(self.dli_fname, RTLD_NOLOAD | RTLD_NOW | RTLD_GLOBAL) != NULL;
}

EXPORT int Meta_Detach(int when, int reason)
{
    (void)when;
    (void)reason;
    return 0;
}

EXPORT unsigned hldsprof_observe_v1(VmMeasure measure)
{
    observer = measure;
    return seen;
}

// Resolve the implementation from the calling AMXX library itself. Keep
// its handle for the lifetime of the startup-only Metamod plugin.
static VmExec original(void *caller, const char *symbol, VmExec wrapper)
{
    Dl_info origin;
    if (dladdr(caller, &origin)) {
        void *core = dlopen(origin.dli_fname, RTLD_NOW | RTLD_NOLOAD);
        VmExec fn = core ? (VmExec)dlsym(core, symbol) : NULL;
        if (fn && fn != wrapper)
            return fn;
    }
    fprintf(stderr, "[hldsprof] Cannot resolve AMXX entry %s\n", symbol);
    return NULL;
}

EXPORT int32_t amx_exec_jit(int32_t *regs, int32_t *result, int32_t stp, int32_t hea)
{
    if (!jit) {
        jit = original(__builtin_return_address(0), "amx_exec_jit", amx_exec_jit);
        if (!jit) return 22;
        seen |= VM_JIT;
    }
    return observer ? observer(jit, regs, result, stp, hea) : jit(regs, result, stp, hea);
}

EXPORT int32_t amx_exec_asm(int32_t *regs, int32_t *result, int32_t stp, int32_t hea)
{
    if (!interpreter) {
        interpreter = original(__builtin_return_address(0), "amx_exec_asm", amx_exec_asm);
        if (!interpreter) return 22;
        seen |= VM_ASM;
    }
    return observer ? observer(interpreter, regs, result, stp, hea) : interpreter(regs, result, stp, hea);
}
