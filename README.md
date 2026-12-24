![qemu-anchor-plugin](.github/anchor.svg)

[![QEMU](https://github.com/z1k1z/qemu-anchor-plugin/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/z1k1z/qemu-anchor-plugin/actions/workflows/ci.yml) &nbsp; [Сборка](#сборка) · [Пример](#пример) · [Параметры](docs/usage.md#параметры) · [Дампы](docs/usage.md#дампы-и-jsonl) · [Управление](docs/usage.md#управление) · [Тесты](docs/usage.md#тесты)

TCG-плагин для QEMU. Ставишь якорь на нужную инструкцию, и когда гость
до нее доходит, плагин снимает регистры и кусок памяти.

Делал под Windows-гостей. Если DLL каждый раз грузится по разным адресам,
можно просто задать `module=demo.dll,rva=0x1000`. Базу плагин найдет через PEB.
Если известен адрес, хватит `va=0x401000`. Еще можно искать по байтам
с маской, например `sig=4883EC28??8B05`.

## Сборка

Весь плагин в [anchor.c](anchor.c). Для сборки под Linux нужны GCC или Clang, CMake,
pkg-config, GLib и `qemu-plugin.h` от совместимой сборки QEMU (API 7).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Получится `build/libanchor.so`. Если установлен libzstd, можно будет сжимать
дампы. [Собрать одной командой без CMake](docs/usage.md#сборка-вручную) тоже можно.

## Пример

В [loop.s](tests/fixtures/loop.s) цикл крутится 11 раз. Строка с `nop` в шапке
как раз из него. Поймаем `90 66 87 db` и снимем 16 байт по адресу из `rdi`.
Для этого хватит `qemu-x86_64` и binutils.

```bash
as --64 -o build/loop.o tests/fixtures/loop.s
ld -m elf_x86_64 --build-id=none -o build/loop build/loop.o

plugin=./build/libanchor.so,out=hits.jsonl,dumpdir=dumps
qemu-x86_64 -plugin "$plugin,sig=9066??db,dumpva=rdi,dumplen=16" ./build/loop
```

По умолчанию якорь сработает один раз, на первом заходе. В `hits.jsonl`
будут регистры и путь к файлу. Посмотреть сам дамп можно так.

```bash
xxd "$(jq -r 'select(.event == "anchor_hit") | .dump_path' hits.jsonl)"
```

```text
00000000: 5145 4d55 5f41 4e43 484f 525f 4445 4d4f  QEMU_ANCHOR_DEMO
```

## Как снять DLL в Windows

Допустим, надо снять `demo.dll` целиком, когда `host.exe` дойдет до
`demo.dll+0x1000`. В [examples/windows.ini](examples/windows.ini) первый якорь
делает как раз это.

```ini
[anchor.image]
process=host.exe
module=demo.dll
rva=0x1000
user_only=1
mode=pe
dumpva=module_base
```

Подставь свои имена и RVA. Сам конфиг подключается при запуске виртуалки.

```bash
-accel tcg -plugin './build/libanchor.so,config=examples/windows.ini'
```

Размер берется из `SizeOfImage`. В дампе секции лежат так же, как в памяти.
Если Windows 32-битная, а запускаешь через `qemu-system-x86_64`, укажи
`guest_bits=32` в секции `[global]`.

## Еще примеры

| Что нужно | Что добавить к якорю |
|---|---|
| Первые три захода с `eax == 1` | `cond=eax==1,count=3` |
| 1-й, 11-й, 21-й и т.д. | `once=0,every=10` |
| Только один поток | `tid=501` |
| Вывести `rcx`, `rdx` и первые 64 байта стека | `regs=rcx:rdx,stack=64` |
| После первого дампа писать только изменившиеся страницы | `once=0,diff=pages` |

Якорей может быть до 32. В командной строке они разделяются `anchor=new`,
в ini у каждого своя секция. Если надо включать и выключать их на ходу,
есть [управление через Unix-сокет](docs/usage.md#управление).

[Все параметры и примеры](docs/usage.md) · [Ограничения](docs/usage.md#ограничения) · [MIT](LICENSE)
