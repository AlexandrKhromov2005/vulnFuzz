#include "fixture_common.h"
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>

__attribute__((noinline)) void branches_coverage_spin(void)
{
    for (volatile unsigned int iteration = 0; iteration < 10000; iteration++) {
    }
}

__attribute__((noinline)) int branches_a(void)
{
    puts("branch-a");
    return 0;
}

__attribute__((noinline)) int branches_b(void)
{
    puts("branch-b");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--churn-40") == 0) {
        branches_coverage_spin();
        for (int index = 0; index < 40; index++) {
            pid_t child = fork();
            if (child < 0) {
                return 3;
            }
            if (child == 0) {
                _exit(0);
            }
            if (waitpid(child, NULL, 0) != child) {
                return 4;
            }
        }
    }
    unsigned char input;
    if (vf_read_exact(STDIN_FILENO, &input, 1) != 0) {
        return 2;
    }
    if (input == 'A') {
        return branches_a();
    }
    return branches_b();
}
