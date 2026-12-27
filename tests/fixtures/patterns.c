/* Feed independently generated data to the plugin, including an unaligned
 * start and a partial final page. The marker's argument is in RDI. */
#include <stdio.h>

#ifndef IMAGE_SIZE
#define IMAGE_SIZE 12305
#endif

extern void test_marker(const unsigned char *p);
__asm__(".text\n.globl test_marker\ntest_marker: nop\nret\n");

int main(void)
{
    static unsigned char data[3 + IMAGE_SIZE];
    while (fread(data + 3, IMAGE_SIZE, 1, stdin) == 1) test_marker(data + 3);
    return ferror(stdin) ? 1 : 0;
}
