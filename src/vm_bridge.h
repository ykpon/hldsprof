#ifndef HLDS_PROF_VM_BRIDGE_H
#define HLDS_PROF_VM_BRIDGE_H

#include <stdint.h>

typedef int32_t (*VmExec)(int32_t *, int32_t *, int32_t, int32_t);
typedef int32_t (*VmMeasure)(VmExec, int32_t *, int32_t *, int32_t, int32_t);
typedef unsigned (*BindObserver)(VmMeasure);

enum { VM_JIT = 1, VM_ASM = 2 };

#endif
