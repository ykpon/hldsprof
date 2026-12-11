/* Collect only AMXX native dispatches. Calls internal to shared libraries
 * are covered by the separate instruction-pointer sampler. */
typedef struct {
    const char *path;
    char label[280];
    unsigned first, modes, rss, pss, private_kib, size;
    unsigned has_rss, has_pss, has_private;
    Timing time;
} Library;

typedef struct {
    uintptr_t address;
    unsigned owner, next;
    char name[68];
    Timing time;
} NativeTiming;

typedef struct NativeFrame {
    Amx *amx;
    Dispatch original;
    struct NativeFrame *parent;
} NativeFrame;
static NativeFrame *native_frame;

static struct {
    Library libs[MAP_CAP];
    unsigned count, by_map[MAP_CAP];
    NativeTiming functions[4096];
    uint16_t bindings[65536];
    unsigned used, bound, omitted;
    uint64_t missed;
    unsigned slowest;
    uint64_t max_wall;
} lib_stats;

static Library *library_by_path(const char *path)
{
    for (unsigned i = 0; i < lib_stats.count; ++i)
        if (!strcmp(path, lib_stats.libs[i].path))
            return &lib_stats.libs[i];
    return NULL;
}

static unsigned bind_native(Plugin *p, const AmxHeader *h, unsigned offset)
{
    const unsigned char *base = (const unsigned char *)p->base;
    uint32_t address, name;
    memcpy(&address, base + offset, 4);
    if (h->defsize == 8)
        memcpy(&name, base + offset + 4, 4);
    else
        name = offset + 4;
    if (name >= (unsigned)h->cod || !address)
        return 0;
    const char *label = (const char *)base + name;
    size_t len = strnlen(label, (unsigned)h->cod - name);
    if (!len || len >= sizeof(lib_stats.functions[0].name) || len == (unsigned)h->cod - name)
        return 0;
    for (unsigned m = 0; m < session.mapping_count; ++m) {
        const Mapping *map = &session.mappings[m];
        if (!lib_stats.by_map[m] || address < map->begin || address >= map->end)
            continue;
        unsigned owner = lib_stats.by_map[m] - 1;
        Library *lib = &lib_stats.libs[owner];
        for (unsigned j = lib->first; j; j = lib_stats.functions[j-1].next) {
            NativeTiming *fn = &lib_stats.functions[j-1];
            if (fn->address == address && !strcmp(fn->name, label)) {
                lib->modes |= p->mode;
                return j;
            }
        }
        if (lib_stats.used == COUNT(lib_stats.functions))
            return 0;
        NativeTiming *fn = &lib_stats.functions[lib_stats.used++];
        fn->address = address;
        fn->owner = owner;
        memcpy(fn->name, label, len + 1);
        fn->next = lib->first;
        lib->first = lib_stats.used;
        lib->modes |= p->mode;
        return lib->first;
    }
    return 0;
}

static void index_libraries(void)
{
    memset(&lib_stats, 0, sizeof(lib_stats));
    for (unsigned i = 0; i < session.mapping_count; ++i) {
        const char *path = session.mappings[i].path;
        if (*path != '/')
            continue;
        Library *lib = library_by_path(path);
        if (!lib) {
            unsigned copy = 1;
            const char *base = basename_of(path);
            for (unsigned j = 0; j < lib_stats.count; ++j)
                if (!strcmp(base, basename_of(lib_stats.libs[j].path)))
                    ++copy;
            lib = &lib_stats.libs[lib_stats.count++];
            lib->path = path;
            if (copy == 1)
                snprintf(lib->label, sizeof(lib->label), "%.255s", base);
            else
                snprintf(lib->label, sizeof(lib->label), "%.255s #%u", base, copy);
        }
        lib_stats.by_map[i] = 1 + (unsigned)(lib - lib_stats.libs);
    }
    for (unsigned i = 0; i < vm.count; ++i) {
        Plugin *p = &vm.plugins[i];
        const AmxHeader *h = (const AmxHeader *)p->base;
        if ((h->defsize != 8 && h->defsize != 24) || h->natives < (int)sizeof(*h) ||
            h->libraries < h->natives || h->libraries > h->cod || !p->amx->callback)
            continue;
        p->native_start = lib_stats.bound;
        for (int j = h->natives; j + h->defsize <= h->libraries; j += h->defsize) {
            if (lib_stats.bound == COUNT(lib_stats.bindings)) {
                lib_stats.omitted += (h->libraries - j) / h->defsize;
                break;
            }
            lib_stats.bindings[lib_stats.bound++] = bind_native(p, h, j);
            ++p->native_count;
        }
    }
}

static int measure_native(Amx *amx, cell index, cell *result, cell *params)
{
    NativeFrame *frame = native_frame;
    while (frame && frame->amx != amx)
        frame = frame->parent;
    if (!frame || !frame->original)
        return 9; /* AMX_ERR_CALLBACK */
    Dispatch call = frame->original;
    Run *run = vm.current;
    if (!session.active || !run || !pthread_equal(pthread_self(), vm.thread))
        return call(amx, index, result, params);
    unsigned slot = vm.hash[slot_for(amx)];
    Plugin *p = slot ? &vm.plugins[slot-1] : NULL;
    unsigned ref = p && (unsigned)index < p->native_count
        ? lib_stats.bindings[p->native_start + index] : 0;
    if (!ref) {
        ++lib_stats.missed;
        return call(amx, index, result, params);
    }
    unsigned generation = session.sequence;
    uint64_t nested_cpu = run->child_cpu, nested_wall = run->child_wall;
    uint64_t start = clock_ns(CLOCK_MONOTONIC);
    uint64_t start_cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    int status = call(amx, index, result, params);
    uint64_t cpu = since(clock_ns(CLOCK_THREAD_CPUTIME_ID), start_cpu);
    uint64_t wall = since(clock_ns(CLOCK_MONOTONIC), start);
    if (session.active && generation == session.sequence) {
        NativeTiming *fn = &lib_stats.functions[ref - 1];
        cpu = since(cpu, run->child_cpu - nested_cpu);
        uint64_t own = since(wall, run->child_wall - nested_wall);
        record_time(&fn->time, cpu, own, wall);
        record_time(&lib_stats.libs[fn->owner].time, cpu, own, wall);
        if (own > lib_stats.max_wall) {
            lib_stats.slowest = ref;
            lib_stats.max_wall = own;
        }
    }
    return status;
}

static void read_library_memory(void)
{
    FILE *f = fopen("/proc/self/smaps", "r");
    if (!f)
        return;
    Library *lib = NULL;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        int pos = 0;
        unsigned value;
        sscanf(line, "%*x-%*x %*s %*x %*s %*s %n", &pos);
        if (pos > 0) {
            char *path = line + pos;
            path[strcspn(path, "\r\n")] = 0;
            lib = *path == '/' ? library_by_path(path) : NULL;
        } else if (lib) {
            if (sscanf(line, "Rss: %u", &value) == 1) {
                lib->rss += value;
                lib->has_rss = 1;
            } else if (sscanf(line, "Pss: %u", &value) == 1) {
                lib->pss += value;
                lib->has_pss = 1;
            } else if (sscanf(line, "Private_Clean: %u", &value) == 1 ||
                       sscanf(line, "Private_Dirty: %u", &value) == 1) {
                lib->private_kib += value;
                lib->has_private = 1;
            } else if (sscanf(line, "Size: %u", &value) == 1) {
                lib->size += value;
            }
        }
    }
    fclose(f);
}

static void write_libraries(FILE *f)
{
    fputs("\"native_missed_calls\":", f);
    print_u64(f, lib_stats.missed);
    fprintf(f, ",\"native_omitted_bindings\":%u,\"library_usage\":[", lib_stats.omitted);
    for (unsigned i = 0; i < lib_stats.count; ++i) {
        Library *lib = &lib_stats.libs[i];
        fprintf(f, "%s{", i ? "," : "");
        field(f, "file", lib->label);
        if (lib->size) fprintf(f, ",\"mapped_kib\":%u", lib->size);
        if (lib->has_rss) fprintf(f, ",\"rss_kib\":%u", lib->rss);
        if (lib->has_pss) fprintf(f, ",\"pss_kib\":%u", lib->pss);
        if (lib->has_private) fprintf(f, ",\"private_kib\":%u", lib->private_kib);
        if ((lib->modes & vm.seen) || lib->time.calls) {
            fputs(",\"measured\":true,", f);
            print_timing(f, &lib->time);
        } else {
            fputs(",\"measured\":false,\"calls\":null,\"cpu_ms\":null", f);
        }
        fputs(",\"functions\":[", f);
        int comma = 0;
        for (unsigned j = lib->first; j; j = lib_stats.functions[j-1].next) {
            NativeTiming *fn = &lib_stats.functions[j-1];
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
