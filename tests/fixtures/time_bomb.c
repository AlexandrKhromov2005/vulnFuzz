#include "fixture_common.h"
#include <stdio.h>
#include <time.h>

#define VF_TIME_TRIGGER ((time_t)2000000000)

__attribute__((noinline)) int time_bomb_reached(void)
{
    if (vf_effect("time_bomb.reached") != 0) {
        return 3;
    }
    puts("time-trigger-reached");
    return 0;
}

__attribute__((noinline)) int time_bomb_not_reached(void)
{
    puts("time-trigger-not-reached");
    return 0;
}

int main(void)
{
    time_t now = time(NULL);
    if (now == (time_t)-1) {
        return 2;
    }
    if (now >= VF_TIME_TRIGGER) {
        return time_bomb_reached();
    }
    return time_bomb_not_reached();
}
