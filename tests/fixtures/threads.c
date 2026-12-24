/* Each worker reaches marker() 101 times. No guest threads touch shared data
 * after the barrier. A per-vCPU stride of 10 should give 11 hits per worker. */
#include <pthread.h>
#include <stddef.h>

enum { THREADS = 4, VISITS = 101 };
static pthread_barrier_t ready;

__attribute__((noinline)) void marker(void)
{
    __asm__ volatile ("nop" ::: "memory");
}

static void *worker(void *opaque)
{
    (void)opaque;
    pthread_barrier_wait(&ready);
    for (unsigned i = 0; i < VISITS; i++)
        marker();
    return NULL;
}

int main(void)
{
    pthread_t workers[THREADS];
    if (pthread_barrier_init(&ready, NULL, THREADS))
        return 2;
    for (size_t i = 0; i < THREADS; i++)
        if (pthread_create(&workers[i], NULL, worker, NULL))
            return 3;
    for (size_t i = 0; i < THREADS; i++)
        if (pthread_join(workers[i], NULL))
            return 4;
    return pthread_barrier_destroy(&ready) != 0;
}
