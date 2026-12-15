/* One worker owns the stopped capture until join. Only the server thread
 * uses AMXX callbacks. Load curl lazily so offline profiling stays usable. */
#define CURL_DISABLE_TYPECHECK
#include <curl/curl.h>
#define PROFILER_SITE "https://dsprof.hmm.su"

static char last_report[512];
static pthread_t worker;
static int uploading;
static struct {
    char id[33];
    size_t size;
    long http;
    int error;
} response;

static size_t collect(char *data, size_t size, size_t count, void *unused)
{
    (void)unused;
    if (!size || count > (32-response.size)/size) return 0;
    size_t len=size*count;
    memcpy(response.id+response.size,data,len);
    response.size+=len;
    return len;
}

static int publish(const char *body)
{
    void *lib=dlopen("libcurl.so.4",RTLD_NOW|RTLD_LOCAL);
    if (!lib) return -1;
    int result=-1;
#define IMPORT(fn) __typeof__(&fn) fn##_ptr=dlsym(lib,#fn); if (!fn##_ptr) goto done
    IMPORT(curl_easy_init);
    IMPORT(curl_easy_setopt);
    IMPORT(curl_easy_perform);
    IMPORT(curl_easy_getinfo);
    IMPORT(curl_easy_cleanup);
    IMPORT(curl_slist_append);
    IMPORT(curl_slist_free_all);
#undef IMPORT
    CURL *c=curl_easy_init_ptr();
    if (!c) goto done;
    struct curl_slist *headers=curl_slist_append_ptr(NULL,"Content-Type: application/json");
    if (!headers) goto cleanup;
#define SET(option,value) if ((result=curl_easy_setopt_ptr(c,option,value))!=CURLE_OK) goto cleanup
    SET(CURLOPT_URL,PROFILER_SITE "/api/reports");
    SET(CURLOPT_HTTPHEADER,headers);
    SET(CURLOPT_POSTFIELDS,body);
    SET(CURLOPT_WRITEFUNCTION,collect);
    SET(CURLOPT_NOSIGNAL,1L);
    SET(CURLOPT_CONNECTTIMEOUT,5L);
    SET(CURLOPT_TIMEOUT,15L);
    SET(CURLOPT_SSL_VERIFYPEER,1L);
    SET(CURLOPT_SSL_VERIFYHOST,2L);
#undef SET
    for (unsigned attempt=0;attempt<3;attempt++) {
        response.size=0;
        response.http=0;
        result=curl_easy_perform_ptr(c);
        curl_easy_getinfo_ptr(c,CURLINFO_RESPONSE_CODE,&response.http);
        if (!result && (response.http==200 || response.http==201) &&
            response.size==32 && strspn(response.id,"0123456789abcdef")==32) break;
        if (!result) result=-3;
        if (response.http>=400 && response.http<500 && response.http!=429) break;
    }
cleanup:
    curl_slist_free_all_ptr(headers);
    curl_easy_cleanup_ptr(c);
done:
    dlclose(lib);
    return result;
}

static void *send_report(void *unused)
{
    (void)unused;
    char *body=NULL;
    size_t size=0;
    response.error=-2;
    FILE *f=open_memstream(&body,&size);
    if (!f) return NULL;
    resolve_points();
    write_json(f,1);
    int failed=ferror(f);
    if (fclose(f)) failed=1;
    for (unsigned i=0;i<nsymbols;i++) free(symbols[i]);
    if (!failed && size && size<=8*1024*1024) response.error=publish(body);
    free(body);
    return NULL;
}

static int finish_upload(int wait)
{
    if (!uploading) return 0;
    if (wait ? pthread_join(worker,NULL) : pthread_tryjoin_np(worker,NULL)) return 1;
    uploading=0;
    if (response.error) {
        server_print("[dsprof] Upload failed (%d, HTTP %ld). Local file: %s. Retry: ds_prof_upload\n",
                     response.error,response.http,last_report);
    } else {
        char link[544];
        snprintf(link,sizeof(link),"%s.link",last_report);
        FILE *f=fopen(link,"wx");
        if (f) {fputs(response.id,f);fclose(f);}
        server_print("[dsprof] Report %s: " PROFILER_SITE "/r/%s\n",
                     basename_of(last_report),response.id);
    }
    return 0;
}

static cell poll_uploads(Amx *amx, cell *params)
{
    (void)amx;
    (void)params;
    return finish_upload(0);
}

static int upload(const char *path)
{
    if (!*path || session.active || session.pending || finish_upload(0)) {
        server_print("[dsprof] No completed capture available or upload busy.\n");
        return 0;
    }
    char local[512]={0};
    build_path(local,sizeof(local),"%s","addons/amxmodx/configs/dsprof/local-only");
    if (access(local,F_OK)==0 || errno!=ENOENT) {
        server_print("[dsprof] Local only. Check configs/dsprof/local-only.\n");
        return 0;
    }
    memset(&response,0,sizeof(response));
    int err=pthread_create(&worker,NULL,send_report,NULL);
    if (err) {
        server_print("[dsprof] Cannot create upload thread (%d).\n",err);
        return 0;
    }
    uploading=1;
    server_print("[dsprof] Uploading to " PROFILER_SITE " ...\n");
    return 1;
}

static cell retry_upload(Amx *amx, cell *params)
{
    (void)amx;
    (void)params;
    return upload(last_report);
}
