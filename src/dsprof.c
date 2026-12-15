#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#if !defined(__i386__) || !defined(__linux__)
#error This module targets the Linux i386 AMX Mod X ABI.
#endif

#define EXPORT __attribute__((visibility("default")))
#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define SAMPLE_CAP 131072u
#define SCRIPT_CAP 1024
#define MAP_CAP 1024
#define MS 1000000ULL

/* AMX Mod X SDK ABI v4. Only the leading AMX fields and AMX header fields
 * needed to identify the code range are declared here. */
typedef int32_t cell;
typedef struct Amx Amx;
typedef int (*Dispatch)(Amx *, cell, cell *, cell *);
struct Amx {
    unsigned char *base;
    void *data;
    Dispatch callback;
    void *debug;
    cell cip, frm, hea, hlw, stk, stp;
    int flags;
};
typedef struct __attribute__((packed)) {
    int32_t size;
    uint16_t magic;
    uint8_t file_version, amx_version;
    int16_t flags, defsize;
    int32_t cod, dat, hea, stp, cip, publics, natives, libraries;
} AmxHeader;
typedef struct { const char *name; cell (*call)(Amx *, cell *); } Native;
typedef struct {
    const char *name, *author, *version;
    int reload;
    const char *logtag, *library, *libclass;
} ModuleInfo;

static Amx *(*get_script)(int);
static const char *(*get_script_name)(int);
static int (*find_script)(const Amx *);
static char *(*get_string)(Amx *, cell, int, int *);
static char *(*build_path)(char *, size_t, const char *, ...);
static void (*server_print)(const char *, ...);

typedef struct { uintptr_t begin, end, offset; char path[512]; } Mapping;
typedef struct { uintptr_t begin, end; char plugin[96]; } JitRange;
typedef struct { int kind; char file[96], name[128], version[40], status[32]; } Inventory;
typedef struct {
    uint64_t start, end, cpu, number, best_cpu;
    unsigned best, slow_native;
    uint64_t native_wall;
} Gap;
typedef struct { char plugin[96], name[96]; uint64_t count, total, max; } Scope;
typedef struct { unsigned token, row; uint64_t start; Amx *owner; } Call;

static struct {
    uint64_t start, start_cpu, previous, previous_cpu, end, end_cpu, timeout, threshold;
    uint64_t gaps, gap_total, gap_max, slow_count, histogram[1002];
    Gap worst[32];
    uint64_t peaks[600], window_ns;
    size_t windows;
    size_t worst_count, mapping_count, jit_count, item_count, scope_count, depth;
    Mapping mappings[MAP_CAP];
    JitRange jit[SCRIPT_CAP];
    Inventory items[SCRIPT_CAP];
    Scope scopes[512];
    Call calls[64];
    uint64_t unclosed, omitted_scopes, omitted_inventory;
    unsigned timeout_s, rate, sequence;
    int active, pending, sampling_error;
    long created;
    char directory[384], map[64], reason[24];
} session;

/* The sampling signal targets only the HLDS main thread. The handler
 * publishes one fixed-size sample without allocating or walking a stack. */
static volatile sig_atomic_t pcs[SAMPLE_CAP], ticks[SAMPLE_CAP], micros[SAMPLE_CAP];
static volatile sig_atomic_t delivered, overruns;
static volatile sig_atomic_t epoch_seconds, epoch_nanos;
static timer_t timer_id;
static int sample_signal;
static struct sigaction previous_action;
static unsigned sequence, next_token;

static uint64_t clock_ns(clockid_t clock)
{
    struct timespec ts;
    if (clock_gettime(clock, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static uint64_t since(uint64_t later, uint64_t earlier)
{
    return later >= earlier ? later - earlier : 0;
}

static void sample_handler(int signo, siginfo_t *info, void *ucontext)
{
    int saved_errno = errno;
    struct timespec now;
    sig_atomic_t count = delivered;
    if (info->si_code == SI_TIMER && info->si_value.sival_ptr == &timer_id &&
        count < INT32_MAX && clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
        long sec = now.tv_sec - epoch_seconds;
        long ns = now.tv_nsec - epoch_nanos;
        if (ns < 0) {
            ns += 1000000000L;
            --sec;
        }
        if (sec >= 0 && sec <= (INT32_MAX - 999) / 1000) {
            unsigned index = (unsigned)count % SAMPLE_CAP;
            const ucontext_t *context = ucontext;
            ticks[index] = (sig_atomic_t)(sec * 1000 + ns / 1000000L);
            micros[index] = (ns / 1000L) % 1000;
            pcs[index] = context->uc_mcontext.gregs[REG_EIP];
            delivered = count + 1;
            if (info->si_overrun > 0 && overruns <= INT32_MAX - info->si_overrun)
                overruns += info->si_overrun;
        }
    }
    (void)signo;
    errno = saved_errno;
}

static void stop_sampler(void)
{
    if (!sample_signal)
        return;
    sigset_t set, prior;
    struct timespec zero = {0, 0};
    sigemptyset(&set);
    sigaddset(&set, sample_signal);
    sigprocmask(SIG_BLOCK, &set, &prior);
    timer_delete(timer_id);
    while (sigtimedwait(&set, NULL, &zero) >= 0 || errno == EINTR) {}
    sigaction(sample_signal, &previous_action, NULL);
    sigprocmask(SIG_SETMASK, &prior, NULL);
    sample_signal = 0;
}

static int start_sampler(unsigned hz)
{
    sigset_t mask, pending;
    sigprocmask(SIG_SETMASK, NULL, &mask);
    sigpending(&pending);
    for (int signo = SIGRTMAX; signo >= SIGRTMIN; --signo) {
        if (!sigismember(&mask, signo) && !sigismember(&pending, signo) &&
            sigaction(signo, NULL, &previous_action) == 0 &&
            previous_action.sa_handler == SIG_DFL) {
            sample_signal = signo;
            break;
        }
    }
    if (!sample_signal)
        return EBUSY;

    struct sigevent event;
    memset(&event, 0, sizeof(event));
    event.sigev_notify = SIGEV_THREAD_ID;
    event.sigev_signo = sample_signal;
    event.sigev_value.sival_ptr = &timer_id;
    event._sigev_un._tid = (pid_t)syscall(SYS_gettid);
    if (timer_create(CLOCK_THREAD_CPUTIME_ID, &event, &timer_id) != 0) {
        sample_signal = 0;
        return errno;
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_SIGINFO | SA_RESTART;
    action.sa_sigaction = sample_handler;
    if (sigaction(sample_signal, &action, NULL) != 0) {
        int error = errno;
        timer_delete(timer_id);
        sample_signal = 0;
        return error;
    }
    struct itimerspec interval = {{0, 1000000000L / hz}, {0, 1000000000L / hz}};
    if (timer_settime(timer_id, 0, &interval, NULL) != 0) {
        int error = errno;
        stop_sampler();
        return error;
    }
    return 0;
}

static const char *pawn_string(Amx *amx, cell address, int buffer)
{
    int length;
    return get_string(amx, address, buffer, &length);
}

static const char *basename_of(const char *path)
{
    if (!path)
        return "[unknown]";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}



static void print_ms(FILE *, uint64_t);
static void print_u64(FILE *, uint64_t);
static void field(FILE *, const char *, const char *);
#include "vm_stats.h"

static void snapshot_jit(void)
{
    for (int index = 0; index < SCRIPT_CAP; ++index) {
        Amx *script = get_script(index);
        if (!script)
            break;
        if (!script->base)
            continue;
        const AmxHeader *header = (const AmxHeader *)script->base;
        if (header->magic != 0xf1e0 || header->cod < (int)sizeof(*header) ||
            header->dat <= header->cod || header->dat > (64 << 20))
            continue;
        remember_vm(script, header, basename_of(get_script_name(index)));
        if (!(script->flags & 0x2000))
            continue;
        JitRange *range = &session.jit[session.jit_count++];
        range->begin = (uintptr_t)script->base + header->cod;
        range->end = (uintptr_t)script->base + header->dat;
        snprintf(range->plugin, sizeof(range->plugin), "%s", basename_of(get_script_name(index)));
    }
}

static void snapshot_maps(void)
{
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return;
    char line[1024];
    while (session.mapping_count < MAP_CAP && fgets(line, sizeof(line), f)) {
        unsigned begin, end, offset;
        int consumed = 0;
        char permissions[5];
        if (sscanf(line, "%x-%x %4s %x %*s %*s %n", &begin, &end, permissions, &offset,
                   &consumed) != 4 || consumed <= 0 || permissions[2] != 'x')
            continue;
        Mapping *mapping = &session.mappings[session.mapping_count++];
        mapping->begin = begin;
        mapping->end = end;
        mapping->offset = offset;
        char *path = line + consumed;
        path[strcspn(path, "\r\n")] = '\0';
        snprintf(mapping->path, sizeof(mapping->path), "%s", path);
    }
    fclose(f);
}

static size_t utf8_sequence(const unsigned char *s)
{
    if (s[0] >= 0xc2 && s[0] <= 0xdf && (s[1] & 0xc0) == 0x80)
        return 2;
    if (s[0] >= 0xe0 && s[0] <= 0xef && (s[1] & 0xc0) == 0x80 &&
        !(s[0] == 0xe0 && s[1] < 0xa0) && !(s[0] == 0xed && s[1] >= 0xa0) &&
        (s[2] & 0xc0) == 0x80)
        return 3;
    if (s[0] >= 0xf0 && s[0] <= 0xf4 && (s[1] & 0xc0) == 0x80 &&
        !(s[0] == 0xf0 && s[1] < 0x90) && !(s[0] == 0xf4 && s[1] >= 0x90) &&
        (s[2] & 0xc0) == 0x80 && (s[3] & 0xc0) == 0x80)
        return 4;
    return 1;
}

static void json_string(FILE *f, const char *str)
{
    fputc('"', f);
    const unsigned char *s = (const unsigned char *)str;
    while (*s) {
        size_t length = utf8_sequence(s);
        if (length > 1)
            fwrite(s, 1, length, f);
        else if (*s == '"' || *s == '\\')
            fprintf(f, "\\%c", *s);
        else if (*s < 32 || *s >= 127)
            fprintf(f, "\\u%04x", (unsigned)*s);
        else
            fputc(*s, f);
        s += length;
    }
    fputc('"', f);
}

static void print_ms(FILE *f, uint64_t ns)
{
    fprintf(f, "%llu.%03llu", (unsigned long long)(ns / MS),
            (unsigned long long)((ns / 1000) % 1000));
}

static void print_u64(FILE *f, uint64_t n)
{
    fprintf(f, "%llu", (unsigned long long)n);
}

static void field(FILE *f, const char *name, const char *value)
{
    fprintf(f, "\"%s\":", name);
    json_string(f, value);
}

static unsigned percentile(unsigned pct)
{
    uint64_t wanted = (session.gaps * pct + 99) / 100, seen = 0;
    unsigned i = 0;
    while (i + 1 < COUNT(session.histogram) && (seen += session.histogram[i]) < wanted)
        ++i;
    return i;
}

static int compare_gaps(const void *left, const void *right)
{
    const Gap *a = left, *b = right;
    uint64_t x = a->end - a->start, y = b->end - b->start;
    return x < y ? 1 : x > y ? -1 : 0;
}

#include "summary.h"

static void write_json(FILE *f, int shared)
{
    if (shared) fprintf(f, "{\"schema\":1,\"unix_start\":%ld,",session.created);
    else
    fprintf(f, "{\"schema\":1,\"pid\":%ld,\"unix_start\":%ld,", (long)getpid(), session.created);
    write_vm(f);
    write_libraries(f);
    field(f, "map", session.map);
    fputc(',', f);
    field(f, "stop_reason", session.reason);
    fprintf(f, ",\"timeout_s\":%u,\"duration_ms\":", session.timeout_s);
    print_ms(f, since(session.end, session.start));
    fputs(",\"main_thread_cpu_ms\":", f);
    print_ms(f, since(session.end_cpu, session.start_cpu));
    fputs(",\"frames\":{\"interval_count\":", f);
    print_u64(f, session.gaps);
    fputs(",\"mean_ms\":", f);
    if (session.gaps) print_ms(f, session.gap_total / session.gaps); else fputs("null", f);
    fputs(",\"max_ms\":", f);
    if (session.gaps) print_ms(f, session.gap_max); else fputs("null", f);
    fputs(",\"p50_ms_upper_bound\":", f);
    unsigned p50 = percentile(50), p95 = percentile(95), p99 = percentile(99);
    if (session.gaps && p50 <= 1000) fprintf(f, "%u", p50); else fputs("null", f);
    fputs(",\"p95_ms_upper_bound\":", f);
    if (session.gaps && p95 <= 1000) fprintf(f, "%u", p95); else fputs("null", f);
    fputs(",\"p99_ms_upper_bound\":", f);
    if (session.gaps && p99 <= 1000) fprintf(f, "%u", p99); else fputs("null", f);
    fputs(",\"slow_threshold_ms\":", f);
    print_ms(f, session.threshold);
    fputs(",\"slow_count\":", f);
    print_u64(f, session.slow_count);
    fputs(",\"window_ms\":", f);
    print_ms(f, session.window_ns);
    fputs(",\"peaks_ms\":[", f);
    for (size_t i = 0; i < session.windows; ++i) {
        if (i) fputc(',', f);
        if (session.peaks[i]) print_ms(f, session.peaks[i]); else fputs("null", f);
    }
    fputs("],\"slowest\":[", f);
    qsort(session.worst, session.worst_count, sizeof(session.worst[0]), compare_gaps);
    for (size_t i = 0; i < session.worst_count; ++i) {
        const Gap *gap = &session.worst[i];
        fprintf(f, "%s{\"number\":", i ? "," : "");
        print_u64(f, gap->number);
        fputs(",\"start_ms\":", f);
        print_ms(f, since(gap->start, session.start));
        fputs(",\"end_ms\":", f);
        print_ms(f, since(gap->end, session.start));
        fputs(",\"wall_ms\":", f);
        print_ms(f, gap->end - gap->start);
        fputs(",\"thread_cpu_ms\":", f);
        print_ms(f, gap->cpu);
        if (shared) {
            cpu_json(f,gap);
            fputs(",\"wall_minus_thread_cpu_ms\":",f);
            print_ms(f,since(gap->end-gap->start,gap->cpu));
        }
        if (gap->best) {
            fputc(',', f);
            field(f, "top_plugin", vm.plugins[gap->best-1].file);
            fputs(",\"top_plugin_cpu_ms\":", f);
            print_ms(f, gap->best_cpu);
        }
        if (gap->slow_native) {
            NativeTiming *fn = &lib_stats.functions[gap->slow_native - 1];
            fputc(',', f);
            field(f, "slow_native", fn->name);
            fputc(',', f);
            field(f, "slow_native_file", lib_stats.libs[fn->owner].label);
            fputs(",\"slow_native_ms\":", f);
            print_ms(f, gap->native_wall);
        }
        fputc('}', f);
    }
    unsigned total = (unsigned)delivered;
    unsigned first = total > SAMPLE_CAP ? total - SAMPLE_CAP : 0;
    fprintf(f, "]},\"sampling\":{\"requested_hz\":%u,\"error\":%d,\"delivered\":%u,"
               "\"overruns\":%u,\"overwritten\":%u}",
            session.rate, session.sampling_error, total, (unsigned)overruns, first);
    if (!shared) {
        fputs(",\"maps\":[",f);
        for (size_t i = 0; i < session.mapping_count; ++i) {
            const Mapping *mapping = &session.mappings[i];
            fprintf(f, "%s{\"begin\":%u,\"end\":%u,\"offset\":%u,", i ? "," : "",
                    (unsigned)mapping->begin, (unsigned)mapping->end, (unsigned)mapping->offset);
            field(f, "path", mapping->path);
            if (lib_stats.by_map[i]) {
                fputc(',', f);
                field(f, "label", lib_stats.libs[lib_stats.by_map[i]-1].label);
            }
            fputc('}', f);
        }
        fputs("],\"jit\":[", f);
        for (size_t i = 0; i < session.jit_count; ++i) {
            const JitRange *range = &session.jit[i];
            fprintf(f, "%s{\"begin\":%u,\"end\":%u,", i ? "," : "",
                    (unsigned)range->begin, (unsigned)range->end);
            field(f, "plugin", range->plugin);
            fputc('}', f);
        }
        fputc(']',f);
    }
    fputs(",\"inventory\":[", f);
    for (size_t i = 0; i < session.item_count; ++i) {
        const Inventory *item = &session.items[i];
        fprintf(f, "%s{", i ? "," : "");
        field(f, "kind", item->kind ? "amxx_module" : "pawn_plugin");
        fputc(',', f);
        field(f, "file", item->file);
        fputc(',', f);
        field(f, "name", item->name);
        fputc(',', f);
        field(f, "version", item->version);
        fputc(',', f);
        field(f, "status", item->status);
        fputc('}', f);
    }
    fputs("],\"inventory_omitted\":", f);
    print_u64(f, session.omitted_inventory);
    fputs(shared ? ",\"scope_timing\":[" : ",\"scopes\":[", f);
    for (size_t i = 0; i < session.scope_count; ++i) {
        const Scope *scope = &session.scopes[i];
        fprintf(f, "%s{", i ? "," : "");
        field(f, "component", scope->plugin);
        fputc(',', f);
        field(f, "function", scope->name);
        fputs(",\"calls\":", f);
        print_u64(f, scope->count);
        fputs(",\"total_wall_ms\":", f);
        print_ms(f, scope->total);
        fputs(",\"max_wall_ms\":", f);
        print_ms(f, scope->max);
        if (shared && scope->count) {
            fputs(",\"avg_wall_ms\":",f);
            print_ms(f,scope->total/scope->count);
        }
        fputc('}', f);
    }
    fputs("],\"scope_unclosed_calls\":", f);
    print_u64(f, session.unclosed);
    fputs(",\"scope_omitted_calls\":", f);
    print_u64(f, session.omitted_scopes);
    if (shared) {
        inventory_json(f);
        fputc('}',f);
        return;
    }
    fputs(",\"samples\":[", f);
    for (unsigned i = first; i < total; ++i)
        fprintf(f, "%s[%d.%03d,%u]", i == first ? "" : ",",
                ticks[i % SAMPLE_CAP], micros[i % SAMPLE_CAP], (unsigned)pcs[i % SAMPLE_CAP]);
    fputs("]}\n", f);
}

#include "upload.h"

static int save_report(void)
{
    char path[512], temporary[528];
    snprintf(path, sizeof(path), "%s/dsprof-%ld-%ld-%u.json", session.directory,
             session.created, (long)getpid(), session.sequence);
    snprintf(temporary, sizeof(temporary), "%s.tmp-XXXXXX", path);
    int fd = mkstemp(temporary);
    if (fd < 0) {
        server_print("[dsprof] Cannot create report in %s (errno=%d).\n", session.directory, errno);
        return 0;
    }
    FILE *f = fdopen(fd, "w");
    int ok = 0;
    if (f) {
        write_json(f,0);
        ok = !ferror(f);
        if (fclose(f) != 0)
            ok = 0;
    } else {
        close(fd);
    }
    if (!ok || rename(temporary, path) != 0) {
        unlink(temporary);
        server_print("[dsprof] Could not write %s. Run ds_prof_stop to retry.\n", path);
        return 0;
    }
    session.pending = 0;
    server_print("[dsprof] %s: %s (%llu intervals, %d CPU samples)\n", session.reason, path,
                 (unsigned long long)session.gaps, delivered);
    snprintf(last_report, sizeof(last_report), "%s", path);
    upload(last_report);
    return 1;
}

static void finish(const char *reason)
{
    session.end = clock_ns(CLOCK_MONOTONIC);
    session.end_cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    stop_sampler();
    session.active = 0;
    vm.seen = bind_observer ? bind_observer(NULL) : 0;
    read_library_memory();
    for (unsigned i = 0; i < vm.count; ++i)
        vm.plugins[i].resident = resident_bytes(&vm.plugins[i]);
    session.unclosed += session.depth;
    session.depth = 0;
    snprintf(session.reason, sizeof(session.reason), "%s", reason);
    session.pending = 1;
    save_report();
}

static cell begin_native(Amx *amx, cell *a)
{
    if (session.active || session.pending)
        return -1;
    if (a[1] < 0 || a[1] > 86400 || a[2] < 10 || a[2] > 199 || a[3] < 1 || a[3] > 60000)
        return -2;
    if (poll_uploads(NULL,NULL)) return -4;
    last_report[0]=0;
    memset(&session, 0, sizeof(session));
    const char *directory = pawn_string(amx, a[4], 0);
    if (!*directory || strlen(directory) >= sizeof(session.directory))
        return -2;
    if (*directory == '/')
        snprintf(session.directory, sizeof(session.directory), "%s", directory);
    else
        build_path(session.directory, sizeof(session.directory), "%s", directory);
    session.directory[sizeof(session.directory) - 1] = '\0';
    if (!session.directory[0] || strlen(session.directory) == sizeof(session.directory) - 1)
        return -2;
    if (mkdir(session.directory, 0700) != 0 && errno != EEXIST) {
        server_print("[dsprof] Cannot create report directory %s (errno=%d).\n",
                     session.directory, errno);
        return -3;
    }
    snprintf(session.map, sizeof(session.map), "%s", pawn_string(amx, a[5], 0));
    session.rate = (unsigned)a[2];
    session.threshold = (uint64_t)a[3] * MS;
    session.timeout_s = (unsigned)a[1];
    session.timeout = (uint64_t)session.timeout_s * 1000 * MS;
    session.window_ns = 100 * MS;
    session.created = (long)time(NULL);
    session.sequence = ++sequence;
    memset(&vm, 0, sizeof(vm));
    vm.thread = pthread_self();
    snapshot_jit();
    snapshot_maps();
    index_libraries();
    delivered = overruns = 0;
    session.start = clock_ns(CLOCK_MONOTONIC);
    session.start_cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    epoch_seconds = session.start / (1000 * MS);
    epoch_nanos = session.start % (1000 * MS);
    session.active = 1;
    if (!bind_observer || !bind_observer(measure_exec))
        server_print("[dsprof] VM timing unavailable. Load dsprof_mm_i386.so before AMX Mod X.\n");
    session.sampling_error = start_sampler(session.rate);
    if (session.sampling_error)
        server_print("[dsprof] CPU sampling unavailable (errno=%d). Frame and scope timing enabled.\n",
                     session.sampling_error);
    return 1;
}

/* Retain peaks over the entire run with bounded storage, including manual captures. */
static void record_peak(uint64_t at, uint64_t elapsed)
{
    while (at >= session.window_ns * COUNT(session.peaks)) {
        for (size_t i = 0; i < COUNT(session.peaks) / 2; ++i) {
            uint64_t first = session.peaks[2*i], second = session.peaks[2*i+1];
            session.peaks[i] = first > second ? first : second;
        }
        memset(session.peaks + COUNT(session.peaks)/2, 0, sizeof(session.peaks)/2);
        session.window_ns *= 2;
        session.windows = (session.windows + 1) / 2;
    }
    size_t index = at / session.window_ns;
    if (session.windows <= index) session.windows = index + 1;
    if (session.peaks[index] < elapsed) session.peaks[index] = elapsed;
}

static cell frame_native(Amx *amx, cell *a)
{
    (void)amx;
    (void)a;
    if (!session.active)
        return 0;
    uint64_t now = clock_ns(CLOCK_MONOTONIC), cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID);
    if (session.previous) {
        uint64_t elapsed = since(now, session.previous);
        record_peak(since(session.previous, session.start), elapsed);
        uint64_t bucket = (elapsed + MS - 1) / MS;
        if (bucket >= COUNT(session.histogram))
            bucket = COUNT(session.histogram) - 1;
        ++session.histogram[bucket];
        ++session.gaps;
        session.gap_total += elapsed;
        if (elapsed > session.gap_max)
            session.gap_max = elapsed;
        if (elapsed >= session.threshold) {
            ++session.slow_count;
            size_t row = session.worst_count;
            if (row < COUNT(session.worst)) {
                ++session.worst_count;
            } else {
                row = 0;
                for (size_t i = 1; i < session.worst_count; ++i)
                    if (session.worst[i].end - session.worst[i].start <
                        session.worst[row].end - session.worst[row].start)
                        row = i;
            }
            if (elapsed > session.worst[row].end - session.worst[row].start) {
                Gap gap = {session.previous, now, since(cpu, session.previous_cpu), session.gaps,
                           vm.best_cpu, vm.best, lib_stats.slowest, lib_stats.max_wall};
                session.worst[row] = gap;
            }
        }
    }
    session.previous = now;
    vm.best_cpu = vm.best = 0;
    lib_stats.slowest = 0;
    lib_stats.max_wall = 0;
    session.previous_cpu = cpu;
    if (session.timeout && since(now, session.start) >= session.timeout) {
        finish("timeout");
        return 0;
    }
    return 1;
}

static cell stop_native(Amx *amx, cell *a)
{
    (void)amx;
    if (session.active) {
        finish(a[1] ? "map_end" : "manual");
    } else if (session.pending) {
        save_report();
    } else {
        return 0;
    }
    return session.pending ? -1 : 1;
}

static cell inventory_native(Amx *amx, cell *a)
{
    if (!session.active)
        return 0;
    if (session.item_count == COUNT(session.items)) {
        ++session.omitted_inventory;
        return 0;
    }
    Inventory *item = &session.items[session.item_count++];
    item->kind = a[1];
    snprintf(item->file, sizeof(item->file), "%s", pawn_string(amx, a[2], 0));
    snprintf(item->name, sizeof(item->name), "%s", pawn_string(amx, a[3], 0));
    snprintf(item->version, sizeof(item->version), "%s", pawn_string(amx, a[4], 0));
    snprintf(item->status, sizeof(item->status), "%s", pawn_string(amx, a[5], 0));
    return 1;
}

static cell enter_native(Amx *amx, cell *a)
{
    if (!session.active)
        return 0;
    if (session.depth == COUNT(session.calls)) {
        ++session.omitted_scopes;
        return 0;
    }
    char name[96];
    snprintf(name, sizeof(name), "%s", pawn_string(amx, a[1], 0));
    int script = find_script(amx);
    const char *plugin = basename_of(script >= 0 ? get_script_name(script) : NULL);
    size_t row = 0;
    while (row < session.scope_count &&
           (strcmp(name, session.scopes[row].name) || strcmp(plugin, session.scopes[row].plugin)))
        ++row;
    if (row == session.scope_count) {
        if (row == COUNT(session.scopes)) {
            ++session.omitted_scopes;
            return 0;
        }
        Scope *scope = &session.scopes[session.scope_count++];
        snprintf(scope->name, sizeof(scope->name), "%s", name);
        snprintf(scope->plugin, sizeof(scope->plugin), "%s", plugin);
    }
    next_token = next_token == INT32_MAX ? 1 : next_token + 1;
    Call call = {next_token, row, clock_ns(CLOCK_MONOTONIC), amx};
    session.calls[session.depth++] = call;
    return (cell)next_token;
}

static cell leave_native(Amx *amx, cell *a)
{
    if (!session.active || a[1] <= 0)
        return 0;
    size_t depth = session.depth;
    while (depth && (session.calls[depth - 1].token != (unsigned)a[1] ||
                     session.calls[depth - 1].owner != amx))
        --depth;
    if (!depth)
        return 0;
    const Call *call = &session.calls[depth - 1];
    uint64_t elapsed = since(clock_ns(CLOCK_MONOTONIC), call->start);
    Scope *scope = &session.scopes[call->row];
    ++scope->count;
    scope->total += elapsed;
    if (elapsed > scope->max)
        scope->max = elapsed;
    session.unclosed += session.depth - depth;
    session.depth = depth - 1;
    return 1;
}

static const Native natives[] = {
    {"hp_internal_begin", begin_native}, {"hp_internal_frame", frame_native},
    {"hp_internal_stop", stop_native}, {"hp_internal_inventory", inventory_native},
    {"hp_internal_poll", poll_uploads}, {"hp_internal_retry", retry_upload},
    {"ds_prof_enter", enter_native}, {"ds_prof_leave", leave_native},
    {NULL, NULL}
};

EXPORT int AMXX_Query(int *version, ModuleInfo *info)
{
    static const ModuleInfo module = {
        "dsprof", "dsprof", "3.3", 0, "DSPROF", "dsprof", ""
    };
    if (!version || !info)
        return 2;
    if (*version != 4) {
        *version = 4;
        return 1;
    }
    *info = module;
    return 0;
}

EXPORT int AMXX_Attach(void *(*request)(const char *))
{
    if (!request)
        return 2;
    int (*add_natives)(const Native *) = request("AddNatives");
    get_script = request("GetAmxScript");
    get_script_name = request("GetAmxScriptName");
    find_script = request("FindAmxScriptByAmx");
    get_string = request("GetAmxString");
    build_path = request("BuildPathnameR");
    server_print = request("PrintSrvConsole");
    if (!add_natives || !get_script || !get_script_name || !find_script ||
        !get_string || !build_path || !server_print)
        return 3;
    add_natives(natives);
    bind_observer = (BindObserver)dlsym(RTLD_DEFAULT, "dsprof_observe_v1");
    return 0;
}

EXPORT int AMXX_Detach(void)
{
    if (session.active)
        finish("module_detach");
    else if (session.pending)
        save_report();
    finish_upload(1);
    return 0;
}
