#include "fixture_common.h"
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) int stateful_armed(void)
{
    puts("stateful-armed");
    return 0;
}

__attribute__((noinline)) int stateful_reached(void)
{
    if (vf_effect("stateful.reached") != 0) {
        return 3;
    }
    puts("stateful-trigger-reached");
    return 0;
}

__attribute__((noinline)) int stateful_waiting(void)
{
    puts("stateful-waiting");
    return 0;
}

int main(void)
{
    static const unsigned char expected_state[6] = {'a', 'r', 'm', 'e', 'd', '\n'};
    static const unsigned char expected_stdin[4] = {'n', 'e', 'x', 't'};
    unsigned char state[sizeof(expected_state)];
    unsigned char input[sizeof(expected_stdin)];
    int stdin_matches = vf_read_exact(STDIN_FILENO, input, sizeof(input)) == 0
        && memcmp(input, expected_stdin, sizeof(expected_stdin)) == 0;
    int state_matches = vf_read_file_exact("stateful.state", state, sizeof(state)) == 0
        && memcmp(state, expected_state, sizeof(expected_state)) == 0;
    if (state_matches && stdin_matches) {
        return stateful_reached();
    }
    if (!state_matches) {
        int fd = open("stateful.state", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
        if (fd < 0 || vf_write_all(fd, expected_state, sizeof(expected_state)) != 0) {
            return 3;
        }
        if (close(fd) != 0) {
            return 3;
        }
        return stateful_armed();
    }
    return stateful_waiting();
}
