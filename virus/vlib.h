/*
 * vlib.h — минимальная freestanding-библиотека для вируса.
 *
 * Только raw-syscall'ы x86-64 (нет libc: блоб пересаживается в чужие
 * бинарили, где своего PLT/GOT у него нет) и крошечные строковые helpers.
 * Компилируется и в blob (-DV_BLOB), и в утилиту (-DV_EMBED).
 */
#ifndef VLIB_H
#define VLIB_H

typedef long           v_i64;
typedef unsigned long  v_u64;
typedef int            v_i32;
typedef unsigned int   v_u32;
typedef unsigned short v_u16;
typedef unsigned char  v_u8;

/* ---- syscall numbers (x86-64) ---- */
#define V_SYS_read        0
#define V_SYS_write       1
#define V_SYS_close       3
#define V_SYS_mmap        9
#define V_SYS_munmap      11
#define V_SYS_getcwd      79
#define V_SYS_exit        60
#define V_SYS_openat      257
#define V_SYS_getdents64  217
#define V_SYS_clock_gettime 228

/* ---- openat ---- */
#define V_AT_FDCWD   (-100)
#define V_O_RDONLY   0
#define V_O_WRONLY   1
#define V_O_CREAT    0x40
#define V_O_TRUNC    0x200
#define V_O_DIRECTORY 0x10000

/* ---- mmap ---- */
#define V_PROT_READ   1
#define V_PROT_WRITE  2
#define V_MAP_PRIVATE 0x02
#define V_MAP_ANON    0x20

/* ---- generic syscall: nr + 6 аргументов ---- */
static inline v_i64 v_sys6(v_i64 n, v_i64 a1, v_i64 a2, v_i64 a3,
                           v_i64 a4, v_i64 a5, v_i64 a6)
{
    v_i64 r;
    register v_i64 r10 __asm__("r10") = a4;
    register v_i64 r8  __asm__("r8")  = a5;
    register v_i64 r9  __asm__("r9")  = a6;
    __asm__ volatile (
        "syscall"
        : "=a"(r)
        : "0"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
        : "rcx", "r11", "memory");
    return r;
}

static inline v_i64 v_sys3(v_i64 n, v_i64 a1, v_i64 a2, v_i64 a3)
    { return v_sys6(n, a1, a2, a3, 0, 0, 0); }
static inline v_i64 v_sys2(v_i64 n, v_i64 a1, v_i64 a2)
    { return v_sys6(n, a1, a2, 0, 0, 0, 0); }
static inline v_i64 v_sys1(v_i64 n, v_i64 a1)
    { return v_sys6(n, a1, 0, 0, 0, 0, 0); }
static inline v_i64 v_sys0(v_i64 n)
    { return v_sys6(n, 0, 0, 0, 0, 0, 0); }

/* ---- обёртки ---- */
static inline v_i64 v_read (v_i64 fd, void *b, v_u64 n) { return v_sys3(V_SYS_read, fd, (v_i64)b, n); }
static inline v_i64 v_write(v_i64 fd, const void *b, v_u64 n) { return v_sys3(V_SYS_write, fd, (v_i64)b, n); }
static inline v_i64 v_close(v_i64 fd) { return v_sys1(V_SYS_close, fd); }

/* openat: 4-й аргумент — mode */
static inline v_i64 v_sys4open(const char *p, v_i64 fl, v_i64 mode)
    { return v_sys6(V_SYS_openat, V_AT_FDCWD, (v_i64)p, fl, mode, 0, 0); }
static inline v_i64 v_open(const char *p, v_i64 fl, v_i64 mode)
    { return v_sys4open(p, fl, mode); }
static inline v_i64 v_opendir(const char *p)
    { return v_sys6(V_SYS_openat, V_AT_FDCWD, (v_i64)p, V_O_RDONLY | V_O_DIRECTORY, 0, 0, 0); }
static inline v_i64 v_exit(v_i64 c) { return v_sys1(V_SYS_exit, c); }

static inline void *v_mmap(v_u64 len)
{
    return (void *)v_sys6(V_SYS_mmap, 0, (v_i64)len,
                          V_PROT_READ | V_PROT_WRITE,
                          V_MAP_PRIVATE | V_MAP_ANON, -1, 0);
}
static inline v_i64 v_munmap(void *p, v_u64 len) { return v_sys2(V_SYS_munmap, (v_i64)p, len); }
static inline v_i64 v_getcwd(char *b, v_u64 n)   { return v_sys2(V_SYS_getcwd, (v_i64)b, n); }
static inline v_i64 v_getdents64(v_i64 fd, void *b, v_u64 n)
    { return v_sys3(V_SYS_getdents64, fd, (v_i64)b, n); }

struct v_timespec { v_i64 tv_sec; v_i64 tv_nsec; };
static inline v_i64 v_clock_gettime(v_i64 clk, struct v_timespec *ts)
    { return v_sys2(V_SYS_clock_gettime, clk, (v_i64)ts); }

/* ---- строки / память ---- */
static inline v_u64 v_strlen(const char *s)
{
    v_u64 n = 0;
    while (s[n]) n++;
    return n;
}
static inline int v_memcmp(const void *a, const void *b, v_u64 n)
{
    const v_u8 *x = a, *y = b;
    for (v_u64 i = 0; i < n; i++)
        if (x[i] != y[i]) return (int)x[i] - (int)y[i];
    return 0;
}
static inline int v_strcmp(const char *a, const char *b)
{
    while (*a && *a == *b) { a++; b++; }
    return (int)(v_u8)*a - (int)(v_u8)*b;
}
static inline void *v_memcpy(void *d, const void *s, v_u64 n)
{
    v_u8 *dd = d; const v_u8 *ss = s;
    for (v_u64 i = 0; i < n; i++) dd[i] = ss[i];
    return d;
}
static inline void *v_memset(void *d, int c, v_u64 n)
{
    v_u8 *dd = d;
    for (v_u64 i = 0; i < n; i++) dd[i] = (v_u8)c;
    return d;
}

static inline void v_puts(const char *s) { v_write(2, s, v_strlen(s)); }
static inline void v_putu64(v_u64 x)
{
    char b[24]; int i = 24;
    if (!x) b[--i] = '0';
    while (x) { b[--i] = (char)('0' + x % 10); x /= 10; }
    v_write(2, b + i, 24 - i);
}

/* atoi: только неотрицательные, возвращает -1 если не число */
static inline long v_atoi(const char *s)
{
    long r = 0;
    if (!s || !*s) return -1;
    while (*s >= '0' && *s <= '9') { r = r * 10 + (*s - '0'); s++; }
    if (*s) return -1;
    return r;
}

#endif /* VLIB_H */
