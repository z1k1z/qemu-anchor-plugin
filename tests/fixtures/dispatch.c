/* Test-only denominator. Count instructions at dispatch, not at translation
 * or by guessing that every translated block necessarily ran to completion. */
#include <stdint.h>
#include <stdio.h>
#include <qemu-plugin.h>

QEMU_PLUGIN_EXPORT int qemu_plugin_version = QEMU_PLUGIN_VERSION;
static struct qemu_plugin_scoreboard *counts;

static void instrument(struct qemu_plugin_tb *tb, void *unused)
{
    (void)unused;
    size_t n = qemu_plugin_tb_n_insns(tb);
    for (size_t i = 0; i < n; i++)
        qemu_plugin_register_vcpu_insn_exec_inline_per_vcpu(qemu_plugin_tb_get_insn(tb, i),
            QEMU_PLUGIN_INLINE_ADD_U64, qemu_plugin_scoreboard_u64(counts), 1);
}

static void finish(void *unused)
{
    (void)unused;
    /* Some utilities close stderr before the emulator's exit callback. */
    FILE *out = fopen("dispatch.count", "wx");
    if (out) {
        fprintf(out, "%llu\n", (unsigned long long)qemu_plugin_u64_sum(qemu_plugin_scoreboard_u64(counts)));
        fclose(out);
    }
    qemu_plugin_scoreboard_free(counts);
}

QEMU_PLUGIN_EXPORT int qemu_plugin_install(qemu_plugin_id_t id, const qemu_info_t *info,
                                          int argc, char **argv)
{
    (void)info;
    (void)argc;
    (void)argv;
    counts = qemu_plugin_scoreboard_new(sizeof(uint64_t));
    qemu_plugin_register_vcpu_tb_trans_cb(id, instrument, NULL);
    qemu_plugin_register_atexit_cb(id, finish, NULL);
    return 0;
}
