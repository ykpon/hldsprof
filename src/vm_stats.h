#include <dlfcn.h>
#include <sys/mman.h>
#include <pthread.h>
#include "vm_bridge.h"

typedef struct {
    uint64_t calls, cpu, wall, max_wall;
} Timing;

typedef struct {
    uintptr_t entry;
    char name[68];
    Timing time;
    unsigned next;
} PublicTiming;

typedef struct {
    Amx *amx;
    char file[128];
    uintptr_t base;
    unsigned mode, bytes, code, data, arena;
    int resident;
    unsigned first_public;
    unsigned native_start, native_count;
    uint64_t frame, frame_cpu;
    Timing time;
} Plugin;

typedef struct Run {
    uint64_t child_cpu, child_wall;
    struct Run *parent;
} Run;

static struct {
    Plugin plugins[SCRIPT_CAP];
    unsigned count, hash[2 * SCRIPT_CAP], seen;
    PublicTiming functions[4096];
    unsigned used, missed;
    Run *current;
    pthread_t thread;
    unsigned best;
    uint64_t best_cpu;
} vm;

static BindObserver bind_observer;

static int resident_bytes(const Plugin *p)
{
    // Only the AMXX JIT owns an isolated mmap. Interpreted bytecode may
    // share allocator pages with other plugins, so its RSS stays unknown.
    if (p->mode != VM_JIT)
        return -1;
    const unsigned page = (unsigned)getpagesize();
    if (p->base % page)
        return -1;
    unsigned char flags[256];
    unsigned total = 0;
    for (unsigned off = 0; off < p->bytes;) {
        unsigned length = p->bytes - off;
        if (length > sizeof(flags) * page)
            length = sizeof(flags) * page;
        if (mincore((void *)(p->base + off), length, flags) != 0)
            return -1;
        for (unsigned i = 0; i < (length + page - 1) / page; ++i)
            if (flags[i] & 1)
                total += page;
        off += length;
    }
    return (int)total;
}

static unsigned slot_for(Amx *amx)
{
    unsigned slot = ((uintptr_t)amx >> 4) % COUNT(vm.hash);
    while (vm.hash[slot] && vm.plugins[vm.hash[slot]-1].amx != amx)
        slot = (slot + 1) % COUNT(vm.hash);
    return slot;
}

static void remember_vm(Amx *amx, const AmxHeader *h, const char *filename)
{
    if (amx->hlw < 0 || amx->stp < amx->hlw || amx->stp > (128 << 20))
        return;
    Plugin *p = &vm.plugins[vm.count];
    p->amx = amx;
    p->base = (uintptr_t)amx->base;
    p->mode = (amx->flags & 0x2000) ? VM_JIT : VM_ASM;
    p->code = h->dat - h->cod;
    p->data = amx->hlw;
    p->arena = amx->stp + sizeof(cell) - amx->hlw;
    p->bytes = h->dat + p->data + p->arena;
    snprintf(p->file, sizeof(p->file), "%s", filename);
    vm.hash[slot_for(amx)] = ++vm.count;
}

static void public_name(Plugin *p, uintptr_t entry, char *out, size_t capacity)
{
    const AmxHeader *h = (const AmxHeader *)p->base;
    const unsigned char *base = (const unsigned char *)p->base;
    snprintf(out, capacity, "[entry +0x%x]", (unsigned)entry);
    if ((h->defsize != 8 && h->defsize != 24) || h->publics < (int)sizeof(*h) ||
        h->natives < h->publics || h->natives > h->cod)
        return;
    for (int i = h->publics; i + h->defsize <= h->natives; i += h->defsize) {
        uint32_t address, offset;
        memcpy(&address, base+i, 4);
        if (address != entry)
            continue;
        if (h->defsize == 8)
            memcpy(&offset, base+i+4, 4);
        else
            offset = i+4;
        if (offset >= (unsigned)h->cod)
            return;
        size_t length = strnlen((const char *)base+offset, (unsigned)h->cod-offset);
        if (length && length < capacity && length < (unsigned)h->cod-offset) {
            memcpy(out, base+offset, length);
            out[length] = 0;
        }
        return;
    }
}

static Timing *public_time(Plugin *p, uintptr_t entry)
{
    for (unsigned i = p->first_public; i; i = vm.functions[i-1].next) {
        if (vm.functions[i-1].entry == entry)
            return &vm.functions[i-1].time;
    }
    if (vm.used == COUNT(vm.functions)) {
        ++vm.missed;
        return NULL;
    }
    PublicTiming *row = &vm.functions[vm.used++];
    row->next = p->first_public;
    p->first_public = vm.used;
    row->entry = entry;
    public_name(p, entry, row->name, sizeof(row->name));
    return &row->time;
}

static void record_time(Timing *t, uint64_t cpu, uint64_t wall, uint64_t inclusive)
{
    ++t->calls;
    t->cpu += cpu;
    t->wall += wall;
    if (inclusive > t->max_wall)
        t->max_wall = inclusive;
}

static void print_timing(FILE *, const Timing *);
#include "library_stats.h"

static cell measure_exec(VmExec execute, cell *regs, cell *retval, cell stp, cell hea)
{
    if (!session.active || !pthread_equal(pthread_self(), vm.thread))
        return execute(regs, retval, stp, hea);
    Amx *amx = (Amx *)(uintptr_t)regs[6];
    unsigned index = vm.hash[slot_for(amx)];
    if (!index || vm.plugins[index-1].base != (uintptr_t)amx->base)
        return execute(regs, retval, stp, hea);
    Plugin *p = &vm.plugins[index-1];
    unsigned generation = session.sequence;
    Timing *fn = public_time(p, (uintptr_t)regs[2] - (uintptr_t)regs[7]);
    Run run = {0, 0, vm.current};
    vm.current = &run;
    // Keep the original callback on the stack, even if a nested command
    // stops the session and starts a new one before this invocation returns.
    NativeFrame frame = {amx, amx->callback, native_frame};
    if (frame.original == measure_native) {
        NativeFrame *prev = native_frame;
        while (prev && prev->amx != amx)
            prev = prev->parent;
        frame.original = prev ? prev->original : NULL;
    }
    Dispatch saved = amx->callback;
    native_frame = &frame;
    if (frame.original && p->native_count)
        amx->callback = measure_native;
    uint64_t wall_start = clock_ns(CLOCK_MONOTONIC);
    uint64_t cpu_start = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    cell result = execute(regs, retval, stp, hea);
    uint64_t cpu = since(clock_ns(CLOCK_THREAD_CPUTIME_ID), cpu_start);
    uint64_t wall = since(clock_ns(CLOCK_MONOTONIC), wall_start);
    if (amx->callback == measure_native)
        amx->callback = saved;
    native_frame = frame.parent;
    // A command inside Pawn can finish a session or start the next one.
    if (!session.active || generation != session.sequence)
        return result;
    vm.current = run.parent;
    if (run.parent) {
        run.parent->child_cpu += cpu;
        run.parent->child_wall += wall;
    }
    cpu = since(cpu, run.child_cpu);
    uint64_t own_wall = since(wall, run.child_wall);
    record_time(&p->time, cpu, own_wall, wall);
    if (fn)
        record_time(fn, cpu, own_wall, wall);
    if (p->frame != session.gaps) {
        p->frame = session.gaps;
        p->frame_cpu = 0;
    }
    p->frame_cpu += cpu;
    if (p->frame_cpu > vm.best_cpu) {
        vm.best_cpu = p->frame_cpu;
        vm.best = index;
    }
    return result;
}

static void print_timing(FILE *f, const Timing *t)
{
    fputs("\"calls\":", f);
    print_u64(f, t->calls);
    fputs(",\"cpu_ns\":", f);
    print_u64(f, t->cpu);
    fputs(",\"cpu_ms\":", f);
    print_ms(f, t->cpu);
    fputs(",\"wall_ms\":", f);
    print_ms(f, t->wall);
    fputs(",\"max_wall_ms\":", f);
    print_ms(f, t->max_wall);
}

static void write_vm(FILE *f)
{
    fprintf(f, "\"vm_modes\":%u,\"vm_omitted_calls\":%u,\"plugin_usage\":[", vm.seen, vm.missed);
    for (unsigned i = 0; i < vm.count; ++i) {
        Plugin *p = &vm.plugins[i];
        fprintf(f, "%s{", i ? "," : "");
        field(f, "file", p->file);
        fprintf(f, ",\"mode\":\"%s\",\"vm_bytes\":%u,\"code_bytes\":%u,"
                   "\"data_bytes\":%u,\"stack_heap_bytes\":%u,\"resident_bytes\":",
                p->mode == VM_JIT ? "jit" : "interpreter", p->bytes, p->code, p->data, p->arena);
        if (p->resident >= 0) fprintf(f, "%d", p->resident); else fputs("null", f);
        if (vm.seen & p->mode) {
            fputs(",\"measured\":true,", f);
            print_timing(f, &p->time);
        } else {
            fputs(",\"measured\":false,\"cpu_ms\":null,\"calls\":null", f);
        }
        fputs(",\"functions\":[", f);
        int comma = 0;
        for (unsigned j = p->first_public; j; j = vm.functions[j-1].next) {
            const PublicTiming *fn = &vm.functions[j-1];
            if (!fn->time.calls)
                continue;
            fprintf(f, "%s{", comma ? "," : "");
            field(f, "name", fn->name);
            fputc(',', f);
            print_timing(f, &fn->time);
            fputc('}', f);
            comma = 1;
        }
        fputs("]}", f);
    }
    fputs("],", f);
}
