/* One translated block shared by four threads. Visit before and after a
 * user-mode fork to check that the child does not inherit suppression. */
#include <pthread.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_barrier_t ready;

__attribute__((noinline)) static void sample(void)
{
    __asm__ volatile ("pxor %%xmm0, %%xmm0\n"
                      "aesenc %%xmm0, %%xmm1\n"
                      "aesenc %%xmm0, %%xmm2\n"
                      "aesenc %%xmm0, %%xmm3\n"
                      "aesenclast %%xmm0, %%xmm1\n"
                      : : : "xmm0", "xmm1", "xmm2", "xmm3");
}

static void *worker(void *opaque)
{
    (void)opaque;
    pthread_barrier_wait(&ready);
    for (int i = 0; i < 1000; i++) sample();
    return NULL;
}

int main(void)
{
    pthread_t workers[4];
    if (pthread_barrier_init(&ready, NULL, 4)) return 1;
    for (unsigned i = 0; i < 4; i++) if (pthread_create(&workers[i], NULL, worker, NULL)) return 2;
    for (unsigned i = 0; i < 4; i++) if (pthread_join(workers[i], NULL)) return 3;
    pthread_barrier_destroy(&ready);
    sample();
    pid_t pid = fork();
    if (pid < 0) return 4;
    sample();
    if (!pid) return 0;
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) return 5;
    return WEXITSTATUS(status);
}
