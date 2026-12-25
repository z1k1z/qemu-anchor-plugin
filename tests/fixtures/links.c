/* Each worker saves two buffers. Force all outer and inner calls to overlap.
 * Return in LIFO order with the original argument registers overwritten. */
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

enum { THREADS = 4 };
static pthread_barrier_t barrier;
extern void enter(uint8_t *buf, uintptr_t tag);
extern void leave(void);
__asm__(".text\n"
        ".globl enter\nenter: nop\nret\n"
        ".globl leave\nleave: nop\nret\n");

static void *worker(void *opaque)
{
    uintptr_t id = (uintptr_t)opaque;
    uint8_t outer = (uint8_t)(id + 16), inner = (uint8_t)(id + 32);
    leave(); /* cache the target before it has ever been armed */
    pthread_barrier_wait(&barrier);
    enter(&outer, outer);
    pthread_barrier_wait(&barrier);
    enter(&inner, inner);
    pthread_barrier_wait(&barrier);
    inner += 64;
    leave();
    pthread_barrier_wait(&barrier);
    outer += 64;
    leave();
    pthread_barrier_wait(&barrier);
    leave();
    return NULL;
}

int main(void)
{
    pthread_t workers[THREADS];
    if (pthread_barrier_init(&barrier, NULL, THREADS)) return 2;
    for (uintptr_t i = 0; i < THREADS; i++)
        if (pthread_create(&workers[i], NULL, worker, (void *)i)) return 3;
    for (unsigned i = 0; i < THREADS; i++)
        if (pthread_join(workers[i], NULL)) return 4;
    return pthread_barrier_destroy(&barrier) != 0;
}
