/* QEMU translates both groups in one block. The inaccessible test page
 * stops the first pass in the middle. Resume from a signal handler. */
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <sys/mman.h>
#include <unistd.h>

static sigjmp_buf resume;
static volatile sig_atomic_t caught;

static void stopped(int sig)
{
    caught = sig;
    siglongjmp(resume, 1);
}

__attribute__((noinline)) static void sample(const void *p)
{
    __asm__ volatile ("pxor %%xmm0, %%xmm0\n"
                      "aesenc %%xmm0, %%xmm1\n"
                      "aesenclast %%xmm0, %%xmm1\n"
                      "movl (%0), %%eax\n"
                      "aesdec %%xmm0, %%xmm2\n"
                      "aesdeclast %%xmm0, %%xmm2\n"
                      : : "r" (p) : "eax", "xmm0", "xmm1", "xmm2", "memory");
}

int main(int argc, char **argv)
{
    (void)argv;
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    void *p = mmap(NULL, size, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED || signal(SIGSEGV, stopped) == SIG_ERR) return 1;
    if (!sigsetjmp(resume, 1)) {
        sample(p);
        return 2;
    }
    if (caught != SIGSEGV) return 3;
    if (argc > 1) {
        if (mprotect(p, size, PROT_READ)) return 4;
        sample(p);
    }
    return munmap(p, size) != 0;
}
