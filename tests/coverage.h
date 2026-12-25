/* Included only by tests/check.py --coverage. linux-user can call _exit()
 * without running the gcov destructor. Flush at both plugin exit points. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <gcov.h>
#include <unistd.h>
#include <qemu-plugin.h>

static qemu_plugin_udata_cb_t coverage_exit_cb;

static void coverage_flush(void *data)
{
    coverage_exit_cb(data);
    __gcov_dump();
}

static void coverage_register(qemu_plugin_id_t id, qemu_plugin_udata_cb_t cb, void *data)
{
    coverage_exit_cb = cb;
    qemu_plugin_register_atexit_cb(id, coverage_flush, data);
}

static _Noreturn void coverage_exit(int code)
{
    __gcov_dump();
    _exit(code);
}

#define qemu_plugin_register_atexit_cb coverage_register
#define _exit coverage_exit
