/* Distinct guest threads publish large snapshots with the same prefix.
 * The marker exposes the current buffer in RDI even with optimization. */
#include <pthread.h>
#include <stddef.h>

enum { WORKERS = 4, SIZE = (3 << 20) + 17 };
static unsigned char buffers[WORKERS][SIZE];
static pthread_barrier_t ready;
extern void marker(const unsigned char *);
__asm__(".text\n.globl marker\nmarker: nop\nret\n");

static void *worker(void *opaque)
{
    unsigned char *data = opaque;
    for (unsigned i = 0; i < 4; i++) {
        pthread_barrier_wait(&ready);
        marker(data);
    }
    return NULL;
}

int main(void)
{
    pthread_t workers[WORKERS];
    if (pthread_barrier_init(&ready, NULL, WORKERS)) return 2;
    for (unsigned i = 0; i < WORKERS; i++) {
        buffers[i][SIZE - 1] = i + 1;
        if (pthread_create(&workers[i], NULL, worker, buffers[i])) return 3;
    }
    for (unsigned i = 0; i < WORKERS; i++)
        if (pthread_join(workers[i], NULL)) return 4;
    return pthread_barrier_destroy(&ready) != 0;
}
