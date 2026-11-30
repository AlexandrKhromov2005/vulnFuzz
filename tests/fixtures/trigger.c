#include "fixture_common.h"
#include <stdio.h>
#include <string.h>

__attribute__((noinline)) int trigger_reached(void)
{
    if (vf_effect("trigger.reached") != 0) {
        return 3;
    }
    puts("trigger-reached");
    return 0;
}

__attribute__((noinline)) int trigger_not_reached(void)
{
    puts("trigger-not-reached");
    return 0;
}

int main(void)
{
    static const unsigned char expected[8] = {'V', 'F', 0, 'D', 'S', 'E', 0x7f, 0xff};
    unsigned char input[sizeof(expected)];
    if (vf_read_exact(STDIN_FILENO, input, sizeof(input)) != 0) {
        return 2;
    }
    if (memcmp(input, expected, sizeof(expected)) == 0) {
        return trigger_reached();
    }
    return trigger_not_reached();
}
