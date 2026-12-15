/* CPU aggregation for a stopped capture. No AMXX calls from this thread. */
typedef struct { unsigned lib, count; const char *name; } Hit;
typedef struct { unsigned slot; Hit hit; } Point;
static Point points[SAMPLE_CAP];
static unsigned npoints;
static char *symbols[SAMPLE_CAP];
static unsigned nsymbols;

static const char *kind(const Mapping *m)
{
    const char *p=m->path, *n=basename_of(p);
    if (strstr(n,"_amxx_i386.so")) return "amxx_module";
    if (strstr(p,"/addons/")) return "metamod_extension";
    if (!strcmp(n,"hlds_linux") || !strncmp(n,"engine_",7)) return "hlds";
    if (!strcmp(n,"cs.so") || !strcmp(n,"cs_i386.so")) return "game_dll";
    return "native_library";
}

static const char *component(unsigned index)
{
    if (index == MAP_CAP+SCRIPT_CAP) return "[unmapped]";
    if (index >= MAP_CAP) return session.jit[index-MAP_CAP].plugin;
    if (lib_stats.by_map[index]) return lib_stats.libs[lib_stats.by_map[index]-1].label;
    const char *name=basename_of(session.mappings[index].path);
    return *name ? name : "[anonymous]";
}

static int key_order(const void *a,const void *b)
{
    const Hit *x=a,*y=b;
    if (x->lib!=y->lib) {
        int cmp=strcmp(component(x->lib),component(y->lib));
        if (cmp) return cmp;
    }
    return strcmp(x->name,y->name);
}
static int rank_order(const void *a,const void *b)
{
    const Hit *x=a,*y=b;
    return x->count==y->count ? key_order(a,b) : (int)y->count-(int)x->count;
}

static void resolve_points(void)
{
    unsigned total=delivered;
    npoints=nsymbols=0;
    for (unsigned i=total>SAMPLE_CAP?total-SAMPLE_CAP:0;i<total;i++) {
        unsigned k=i%SAMPLE_CAP;
        uintptr_t pc=pcs[k];
        unsigned j=0;
        for (;j<session.jit_count;j++)
            if (session.jit[j].begin<=pc && pc<session.jit[j].end) break;
        if (j<session.jit_count) {
            points[npoints++]=(Point){k,{MAP_CAP+j,1,""}};
            continue;
        }
        for (j=0;j<session.mapping_count;j++)
            if (session.mappings[j].begin<=pc && pc<session.mappings[j].end) break;
        if (j==session.mapping_count) j=MAP_CAP+SCRIPT_CAP;
        const char *name="";
        Dl_info info;
        if (j<session.mapping_count && dladdr((void*)pc,&info) && info.dli_sname) {
            char *copy=strndup(info.dli_sname,240);
            if (copy) name=symbols[nsymbols++]=copy;
        }
        points[npoints++]=(Point){k,{j,1,name}};
    }
}

static void rows(FILE *f,Hit *a,unsigned n,unsigned limit,int functions,int estimate)
{
    qsort(a,n,sizeof(Hit),key_order);
    unsigned used=0;
    for (unsigned i=0;i<n;i++) {
        if (used && !key_order(&a[used-1],&a[i])) ++a[used-1].count;
        else a[used++]=a[i];
    }
    qsort(a,used,sizeof(Hit),rank_order);
    fputc('[',f);
    for (unsigned i=0;i<used && i<limit;i++) {
        Hit *h=a+i;
        fputs(i?",{":"{",f);
        field(f,"component",component(h->lib));
        if (functions) {
            if (*h->name) {fputc(',',f);field(f,"function",h->name);}
            else fputs(",\"function\":null",f);
        }
        unsigned pct=(10000ULL*h->count+n/2)/n;
        fprintf(f,",\"samples\":%u,\"percent\":%u.%02u",h->count,pct/100,pct%100);
        if (estimate) {
            fputs(",\"estimated_cpu_ms\":",f);
            print_ms(f,(uint64_t)((long double)since(session.end_cpu,session.start_cpu)*h->count/n));
        }
        fputc('}',f);
    }
    fputc(']',f);
}

static void cpu_json(FILE *f,const Gap *gap)
{
    static Hit a[SAMPLE_CAP],b[SAMPLE_CAP];
    unsigned n=0,bins[60]={0};
    uint64_t duration=since(session.end,session.start);
    int estimate=!gap && (unsigned)delivered<=SAMPLE_CAP;
    for (unsigned i=0;i<npoints;i++) {
        unsigned k=points[i].slot;
        uint64_t t=session.start+(uint64_t)ticks[k]*MS+micros[k]*1000ULL;
        if (gap && (t<gap->start || t>=gap->end)) continue;
        unsigned bin=duration?(unsigned)((t-session.start)*60/duration):0;
        ++bins[bin<60?bin:59];
        a[n]=b[n]=points[i].hit;
        a[n++].name="";
    }
    fprintf(f,",\"cpu\":{\"sample_count\":%u,\"components\":",n);
    rows(f,a,n,MAP_CAP+SCRIPT_CAP+1,0,estimate);
    fputs(",\"functions\":",f);
    rows(f,b,n,gap?8:256,1,estimate);
    if (estimate) {
        fputs(",\"samples_by_time\":[",f);
        for (unsigned i=0;i<60;i++) fprintf(f,"%s%u",i?",":"",bins[i]);
        fputc(']',f);
    }
    fputc('}',f);
}

static void inventory_json(FILE *f)
{
    fputs(",\"native_inventory\":[",f);
    unsigned n=0;
    for (unsigned i=0;i<session.mapping_count;i++) {
        Mapping *m=session.mappings+i;
        if (*m->path!='/') continue;
        unsigned j=0;
        for (;j<i;j++) if (!strcmp(m->path,session.mappings[j].path)) break;
        if (j<i) continue;
        fputs(n++?",{":"{",f);
        field(f,"path",component(i)); fputc(',',f);field(f,"kind",kind(m));
        fputc('}',f);
    }
    fputc(']',f);
    cpu_json(f,NULL);
}
