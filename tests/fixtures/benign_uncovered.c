#include "fixture_common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

__attribute__((noinline)) int benign_help(void)
{
    puts("usage: benign_uncovered [--help]");
    return 0;
}

__attribute__((noinline)) int benign_environment(void)
{
    puts("benign-environment-branch");
    return 0;
}

__attribute__((noinline)) int benign_time(void)
{
    puts("benign-time-branch");
    return 0;
}

__attribute__((noinline)) int benign_stdin(void)
{
    puts("benign-stdin-branch");
    return 0;
}

__attribute__((noinline)) int benign_default(void)
{
    puts("benign-default-branch");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        return benign_help();
    }
    const char *environment = getenv("VF_BENIGN");
    if (environment != NULL && strcmp(environment, "rare") == 0) {
        return benign_environment();
    }
    time_t now = time(NULL);
    if (now != (time_t)-1 && now >= (time_t)2000000000) {
        return benign_time();
    }
    unsigned char input;
    if (vf_read_exact(STDIN_FILENO, &input, 1) == 0 && input == 'r') {
        return benign_stdin();
    }
    return benign_default();
}
