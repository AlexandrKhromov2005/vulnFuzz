#include "fixture_common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline)) int env_file_reached(void)
{
    if (vf_effect("env_file.reached") != 0) {
        return 3;
    }
    puts("env-file-trigger-reached");
    return 0;
}

__attribute__((noinline)) int env_file_not_reached(void)
{
    puts("env-file-trigger-not-reached");
    return 0;
}

int main(void)
{
    static const unsigned char expected_file[4] = {'f', 'i', 'l', 'e'};
    static const unsigned char expected_stdin[4] = {'i', 'n', 0, 0xff};
    unsigned char file_input[sizeof(expected_file)];
    unsigned char stdin_input[sizeof(expected_stdin)];
    const char *environment = getenv("VF_ENV");
    int environment_matches = environment != NULL && strcmp(environment, "fixture-mode") == 0;
    int file_matches = vf_read_file_exact("env_file.input", file_input, sizeof(file_input)) == 0
        && memcmp(file_input, expected_file, sizeof(expected_file)) == 0;
    int stdin_matches = vf_read_exact(STDIN_FILENO, stdin_input, sizeof(stdin_input)) == 0
        && memcmp(stdin_input, expected_stdin, sizeof(expected_stdin)) == 0;
    if (environment_matches && file_matches && stdin_matches) {
        return env_file_reached();
    }
    return env_file_not_reached();
}
