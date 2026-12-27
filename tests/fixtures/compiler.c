/* Freestanding, single-section x86-64 compiler fixture. This is one public
 * arithmetic pattern and one control, not a cipher. The observable checks
 * keep the code live in native Windows builds as well as in the test ROM. */
#ifdef _MSC_VER
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
#define ROL(x,n) (((x) << (n)) | ((x) >> (32-(n))))
#define BODY(p,q,r,s) do { \
    a += b; d ^= a; d = ROL(d,p); \
    c += d; b ^= c; b = ROL(b,q); \
    a += b; d ^= a; d = ROL(d,r); \
    c += d; b ^= c; b = ROL(b,s); \
    return a ^ b ^ c ^ d; \
} while (0)

NOINLINE unsigned motif(unsigned a, unsigned b, unsigned c, unsigned d)
{
    BODY(16, 12, 8, 7);
}

NOINLINE unsigned ordinary(unsigned a, unsigned b, unsigned c, unsigned d)
{
    BODY(3, 5, 9, 17);
}

#ifdef _WIN32
int anchor_entry(void)
#else
int main(void)
#endif
{
    volatile unsigned one = 1, two = 2, three = 3, four = 4;
    unsigned x = motif(one, two, three, four);
    unsigned y = ordinary(one, two, three, four);
    return x != 0xfb8ea9bbU || y != 0x62360704U;
}
