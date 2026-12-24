/* Each participant hits the same instruction. The child's shutdown must
 * neither wait for its parent's worker nor remove a live control socket. */
#include <sys/wait.h>
#include <unistd.h>

__attribute__((noinline)) void marker(void)
{
    __asm__ volatile ("nop" ::: "memory");
}

int main(void)
{
    pid_t pid = fork();
    if (pid < 0) return 2;
    marker();
    if (pid == 0) return 0;
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status)) return 3;
    if (access("fork.sock", F_OK) != 0) return 4;
    return WEXITSTATUS(status);
}
