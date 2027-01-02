// No link-time dependency or RTLD_NODELETE: the library must protect itself.
#include "blood_p2p.h"
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>

static void *worker(void *path) {
    void *lib = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        exit(1);
    }
    __typeof__(&blood_thread_enter) enter = dlsym(lib, "blood_thread_enter");
    __typeof__(&blood_thread_leave) leave = dlsym(lib, "blood_thread_leave");
    __typeof__(&bp_engine_new) create = dlsym(lib, "bp_engine_new");
    __typeof__(&bp_engine_free) destroy = dlsym(lib, "bp_engine_free");
    if (!enter || !leave || !create || !destroy) {
        fputs("missing thread or engine export\n", stderr);
        exit(1);
    }
    if (enter() != 0) {
        fputs("blood_thread_enter failed\n", stderr);
        exit(1);
    }
    uint64_t engine = create(1);
    if (!engine || destroy(engine) != 0) {
        fputs("engine lifecycle failed\n", stderr);
        exit(1);
    }
    leave();
    if (dlclose(lib) != 0) {
        fprintf(stderr, "dlclose: %s\n", dlerror());
        exit(1);
    }
    return NULL; // Thread destructors run after the last dlclose.
}

int main(int argc, char **argv) {
    // A piped Linux core handler can bypass RLIMIT_CORE.
    if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0)
        return 1;
    pthread_t thread;
    if (argc != 2 || pthread_create(&thread, NULL, worker, argv[1]) != 0)
        return 1;
    if (pthread_join(thread, NULL) != 0)
        return 1;
    puts("worker joined after dlclose");
    return 0;
}
