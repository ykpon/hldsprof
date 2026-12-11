/* Called from the main thread. The child handles symbolization, HTTP and
 * retries. No AMXX functions are invoked from a worker thread. */
#include <spawn.h>
#include <dirent.h>
#include <sys/wait.h>

#define PROFILER_SITE "https://amxprof.hmm.su"
static struct {
    pid_t pid;
    char path[512];
} uploads[4];
static char last_report[512];

static cell poll_uploads(Amx *amx, cell *params)
{
    (void)amx;
    (void)params;
    int running = 0;
    for (size_t i = 0; i < COUNT(uploads); ++i) {
        if (!uploads[i].pid)
            continue;
        int status = 0;
        pid_t pid = waitpid(uploads[i].pid, &status, WNOHANG);
        if (!pid || (pid < 0 && errno == EINTR)) {
            ++running;
            continue;
        }
        uploads[i].pid = 0;
        char receipt[544], id[48] = {0};
        snprintf(receipt, sizeof(receipt), "%s.link", uploads[i].path);
        FILE *file = fopen(receipt, "r");
        if (file) {
            if (!fgets(id, sizeof(id), file))
                id[0] = 0;
            fclose(file);
        }
        if ((pid < 0 || (WIFEXITED(status) && WEXITSTATUS(status) == 0)) &&
            strlen(id) == 32 && strspn(id, "0123456789abcdef") == 32) {
            server_print("[hldsprof] Report %s: " PROFILER_SITE "/r/%s\n",
                         basename_of(uploads[i].path), id);
        } else {
            int code = pid > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            server_print("[hldsprof] Upload failed (%d). Local file: %s. Retry: hlds_prof_upload\n",
                         code, uploads[i].path);
        }
    }
    return running;
}

// An uploader may outlive HLDS. Do not retain game sockets or log files.
static int launch_uploader(pid_t *child, char *helper, const char *path)
{
    DIR *dir = opendir("/proc/self/fd");
    if (!dir)
        return errno;
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) {
        closedir(dir);
        return error;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        int fd = atoi(entry->d_name);
        if (fd > 2 && fd != dirfd(dir)) {
            error = posix_spawn_file_actions_addclose(&actions, fd);
            if (error)
                break;
        }
    }
    closedir(dir);
    char *args[] = {helper, (char *)path, NULL};
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "GOMAXPROCS=1", NULL};
    if (!error)
        error = posix_spawn(child, helper, &actions, NULL, args, env);
    posix_spawn_file_actions_destroy(&actions);
    return error;
}

static int upload(const char *path)
{
    char helper[512] = {0}, local[512] = {0};
    build_path(helper, sizeof(helper), "%s", "addons/amxmodx/configs/hldsprof/hldsprof-upload");
    build_path(local, sizeof(local), "%s", "addons/amxmodx/configs/hldsprof/local-only");
    if (access(local, F_OK) == 0 || errno != ENOENT) {
        server_print("[hldsprof] Local only. Check configs/hldsprof/local-only.\n");
        return 0;
    }
    if (access(helper, X_OK)) {
        server_print("[hldsprof] Local only. Check configs/hldsprof/hldsprof-upload and chmod +x.\n");
        return 0;
    }
    poll_uploads(NULL, NULL);
    size_t index = COUNT(uploads);
    for (size_t i = 0; i < COUNT(uploads); ++i) {
        if (uploads[i].pid && !strcmp(uploads[i].path, path)) {
            server_print("[hldsprof] Upload already running.\n");
            return 0;
        }
        if (!uploads[i].pid)
            index = i;
    }
    if (index == COUNT(uploads)) {
        server_print("[hldsprof] Four uploads in progress. Retry later with hlds_prof_upload.\n");
        return 0;
    }
    pid_t child;
    int error = launch_uploader(&child, helper, path);
    if (error) {
        server_print("[hldsprof] Could not start uploader (%d).\n", error);
        return 0;
    }
    uploads[index].pid = child;
    snprintf(uploads[index].path, sizeof(uploads[index].path), "%s", path);
    server_print("[hldsprof] Uploading to " PROFILER_SITE " ...\n");
    return 1;
}

static cell retry_upload(Amx *amx, cell *params)
{
    (void)amx;
    (void)params;
    if (!last_report[0]) {
        server_print("[hldsprof] No saved report in this process.\n");
        return 0;
    }
    return upload(last_report);
}
