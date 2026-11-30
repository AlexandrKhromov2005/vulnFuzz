#define _GNU_SOURCE
#include <dlfcn.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int mapping_load_unload(int hold_after_unload)
{
    char executable[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length <= 0 || length >= (ssize_t)sizeof(executable) - 1) {
        return 2;
    }
    executable[length] = '\0';
    char *slash = strrchr(executable, '/');
    if (slash == NULL) {
        return 2;
    }
    *slash = '\0';
    char plugin[PATH_MAX];
    if (snprintf(plugin, sizeof(plugin), "%s/mapping_plugin.so", executable) >= (int)sizeof(plugin)) {
        return 2;
    }
    void *handle = dlopen(plugin, RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 3;
    }
    void *symbol = dlsym(handle, "mapping_plugin_entry");
    if (symbol == NULL) {
        dlclose(handle);
        return 4;
    }
    int (*entry)(void);
    memcpy(&entry, &symbol, sizeof(entry));
    printf("mapping-address=%p\n", symbol);
    printf("mapping-plugin=%d\n", entry());
    if (dlclose(handle) != 0) {
        return 5;
    }
    puts("mapping-unloaded");
    fflush(stdout);
    while (hold_after_unload) {
        pause();
    }
    return 0;
}

__attribute__((noreturn, noinline)) void mapping_exec(char **argv, const char *child_mode)
{
    char *child_argv[] = {argv[0], (char *)child_mode, NULL};
    execv("/proc/self/exe", child_argv);
    _exit(6);
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--exec") == 0) {
        mapping_exec(argv, "--exec-child");
    }
    if (argc == 2 && strcmp(argv[1], "--exec-hold") == 0) {
        char trigger;
        if (read(0, &trigger, 1) != 1) {
            return 7;
        }
        mapping_exec(argv, "--exec-child-hold");
    }
    if (argc == 2 && strcmp(argv[1], "--exec-child-hold") == 0) {
        puts("mapping-exec-child");
        fflush(stdout);
        for (;;) {
            pause();
        }
    }
    if (argc == 2 && strcmp(argv[1], "--exec-child") == 0) {
        puts("mapping-exec-child");
    }
    return mapping_load_unload(argc == 2 && strcmp(argv[1], "--hold-after-unload") == 0);
}
