/* QEMU can recycle linux-user vCPU indices after pthread_join(). */
#include <pthread.h>
#include <stdint.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile uint8_t byte;
extern void enter(volatile uint8_t *p);
extern void leave(void);
extern void before_fork(void);
__asm__(".text\n"
        ".globl enter\nenter: nop\nret\n"
        ".globl leave\nleave: nop\nret\n"
        ".globl before_fork\nbefore_fork: nop\nret\n");

static void *worker(void *opaque)
{
    (void)opaque;
    leave();
    byte = 0x11;
    enter(&byte);
    byte = 0x22;
    return NULL; /* deliberately leave the frame and watch armed */
}

int main(void)
{
    for (unsigned i = 0; i < 80; i++) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, worker, NULL)) return 2;
        if (pthread_join(thread, NULL)) return 3;
    }
    before_fork();
    pid_t pid = fork();
    if (pid < 0) return 4;
    if (!pid) {
        leave();
        byte = 0x55;
        return 0;
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 5;
    return WEXITSTATUS(status);
}
