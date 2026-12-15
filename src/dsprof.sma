#include <amxmodx>
#include <amxmisc>
#include <fakemeta>

#pragma reqlib dsprof

native hp_internal_begin(seconds, hz, slow_ms, const directory[], const map[]);
native hp_internal_frame();
native hp_internal_stop(map_end);
native hp_internal_poll();
native hp_internal_retry();
native hp_internal_inventory(kind, const file[], const name[], const version[], const status[]);

new bool:g_running;

public plugin_init()
{
    register_plugin("dsprof", "3.3", "dsprof");
    register_srvcmd("ds_prof_start", "command_start");
    register_srvcmd("ds_prof_stop", "command_stop");
    register_srvcmd("ds_prof_status", "command_status");
    register_srvcmd("ds_prof_upload", "command_upload");
    set_task(0.5, "poll_uploads", 20371, "", 0, "b");
    register_forward(FM_StartFrame, "on_frame");
}

public poll_uploads()
{
    hp_internal_poll();
}

public command_upload()
{
    hp_internal_retry();
    return PLUGIN_HANDLED;
}

public plugin_end()
{
    hp_internal_stop(1);
}

public on_frame()
{
    if (g_running && !hp_internal_frame())
        g_running = false;
    return FMRES_IGNORED;
}

public command_start()
{
    new seconds = argument(1, 120);
    new hz = argument(2, 99);
    new slow_ms = argument(3, 50);
    if (read_argc() > 4 || seconds < 0 || seconds > 86400 ||
        hz < 10 || hz > 199 || slow_ms < 1 || slow_ms > 60000) {
        server_print("Usage: ds_prof_start [seconds:0-86400] [Hz:10-199] [slow_ms:1-60000]");
        return PLUGIN_HANDLED;
    }

    new directory[384], map[64];
    get_datadir(directory, charsmax(directory));
    add(directory, charsmax(directory), "/dsprof");
    get_mapname(map, charsmax(map));

    new result = hp_internal_begin(seconds, hz, slow_ms, directory, map);
    if (result == 1) {
        g_running = true;
        capture_inventory();
        server_print("[dsprof] Started. Timeout=%d sec (0=manual), CPU rate=%d Hz, slow gap >=%d ms.",
                     seconds, hz, slow_ms);
    } else if (result == -4) {
        server_print("[dsprof] Upload in progress. Wait for the report link.");
    } else if (result == -1) {
        server_print("[dsprof] A capture is active or a report is pending. Run ds_prof_stop.");
    } else {
        server_print("[dsprof] Could not start capture (code %d).", result);
    }
    return PLUGIN_HANDLED;
}

public command_stop()
{
    new result = hp_internal_stop(0);
    g_running = false;
    if (result == 0)
        server_print("[dsprof] No active capture or pending report.");
    return PLUGIN_HANDLED;
}

public command_status()
{
    server_print("[dsprof] %s Uploads in progress: %d", g_running ? "Recording." : "Idle.", hp_internal_poll());
    return PLUGIN_HANDLED;
}

argument(index, fallback)
{
    if (read_argc() <= index)
        return fallback;
    new value[16];
    new len = read_argv(index, value, charsmax(value));
    if (len < 1 || len > 5)
        return -1;
    for (new i = 0; i < len; ++i)
        if (value[i] < '0' || value[i] > '9')
            return -1;
    return str_to_num(value);
}

capture_inventory()
{
    new file[96], name[128], author[96], version[40], status[32];
    new count = get_pluginsnum();
    for (new i = 0; i < count; ++i) {
        get_plugin(i, file, charsmax(file), name, charsmax(name), version, charsmax(version),
                   author, charsmax(author), status, charsmax(status));
        hp_internal_inventory(0, file, name, version, status);
    }
    count = get_modulesnum();
    for (new i = 0; i < count; ++i) {
        new module_status;
        get_module(i, name, charsmax(name), author, charsmax(author),
                   version, charsmax(version), module_status);
        num_to_str(module_status, status, charsmax(status));
        hp_internal_inventory(1, "", name, version, status);
    }
}
