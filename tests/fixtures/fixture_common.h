#ifndef VULN_FUZZ_FIXTURE_COMMON_H
#define VULN_FUZZ_FIXTURE_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <unistd.h>

static int vf_read_exact(int fd, unsigned char *data, size_t size)
{
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = read(fd, data + offset, size - offset);
        if (count > 0) {
            offset += (size_t)count;
        } else if (count == 0) {
            return -1;
        } else if (errno != EINTR) {
            return -1;
        }
    }
    for (;;) {
        unsigned char extra;
        ssize_t count = read(fd, &extra, 1);
        if (count == 0) {
            return 0;
        }
        if (count > 0) {
            return -1;
        }
        if (errno != EINTR) {
            return -1;
        }
    }
}

static int vf_read_file_exact(const char *path, unsigned char *data, size_t size)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }
    int result = vf_read_exact(fd, data, size);
    if (close(fd) != 0) {
        return -1;
    }
    return result;
}

static int vf_write_all(int fd, const unsigned char *data, size_t size)
{
    size_t offset = 0;
    while (offset < size) {
        ssize_t count = write(fd, data + offset, size - offset);
        if (count > 0) {
            offset += (size_t)count;
        } else if (count < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int vf_effect(const char *path)
{
    static const unsigned char contents[] = "reached\n";
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) {
        return -1;
    }
    int result = vf_write_all(fd, contents, sizeof(contents) - 1);
    if (close(fd) != 0) {
        return -1;
    }
    return result;
}

#endif
