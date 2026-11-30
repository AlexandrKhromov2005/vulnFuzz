#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

__attribute__((noinline)) int crash_hang_crash(void)
{
    raise(SIGSEGV);
    _exit(128);
}

__attribute__((noreturn, noinline)) int crash_hang_hang(void)
{
    for (;;) {
        pause();
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "crash") == 0) {
        return crash_hang_crash();
    }
    if (argc == 2 && strcmp(argv[1], "hang") == 0) {
        return crash_hang_hang();
    }
    fputs("usage: crash_hang crash|hang\n", stderr);
    return 64;
}
