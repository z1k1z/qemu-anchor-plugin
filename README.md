![qemu-anchor-plugin](.github/anchor.svg)

[![QEMU](https://github.com/z1k1z/qemu-anchor-plugin/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/z1k1z/qemu-anchor-plugin/actions/workflows/ci.yml) &nbsp; [Сборка](#сборка) · [Пример](#пример) · [Отчет](#кто-изменил-буфер) · [Параметры](docs/usage.md#параметры) · [Дампы](docs/usage.md#дампы-и-jsonl) · [Управление](docs/usage.md#управление) · [Тесты](docs/usage.md#тесты)

TCG-плагин для QEMU. Ставишь якорь на нужную инструкцию, и когда гость
до нее доходит, плагин снимает регистры и кусок памяти.

Делал под Windows-гостей. Если DLL каждый раз грузится по разным адресам,
можно просто задать `module=demo.dll,rva=0x1000`. Базу плагин найдет через PEB.
Если известен адрес, хватит `va=0x401000`. Еще можно искать по байтам
с маской, например `sig=4883EC28??8B05`.
Чтобы отличить нужную версию кода по известному адресу, добавь
[`expect=4883EC28??8B05`](docs/usage.md#проверка-байтов-по-известному-адресу).
Плагин сверит байты в памяти гостя при исполнении.

Если адрес неизвестен, можно включить [поиск криптографических инструкций](#поиск-криптографических-инструкций).
В отчете будут предполагаемый алгоритм, правило и конкретные инструкции,
по которым оно сработало. По умолчанию поиск выключен.

## Сборка

Основной код в [anchor.c](anchor.c), правила распознавания в [crypto_match.h](crypto_match.h).
Для сборки под Linux нужны GCC или Clang, CMake,
pkg-config, GLib и `qemu-plugin.h` от совместимой сборки QEMU (API 7).

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

Получится `build/libanchor.so`. Рядом будет `build/anchor-check`, им можно
проверить ini до запуска QEMU. CMake автоматически включает поддержку
libzstd, libcrypto и Capstone, если они установлены. libcrypto нужна только
для ускорения SHA-256 больших снимков. Capstone ускоряет разбор инструкций
в QEMU user. [Собрать одной командой без CMake](docs/usage.md#сборка-вручную) тоже можно.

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

## Поиск криптографических инструкций

Добавь `crypto=1` в секцию `[global]`. Можно запускать без якорей.
В [готовом конфиге](examples/crypto.ini) уже заданы пути к отчету и JSONL.

```ini
[global]
crypto=1
out=build/crypto.jsonl
report=build/crypto.html
```

Для проверки собери [короткий пример](tests/fixtures/crypto.s) и запусти его под QEMU.

```bash
as --64 --defsym WIDE=1 -o build/crypto.o tests/fixtures/crypto.s
ld -m elf_x86_64 --build-id=none -o build/crypto build/crypto.o
./build/anchor-check examples/crypto.ini
qemu-x86_64 -cpu max -plugin './build/libanchor.so,config=examples/crypto.ini,peb_walk=0' ./build/crypto
```

Открой `build/crypto.html`. В первой записи `CHACHA.QR32` видны четыре
связанных шага с поворотами на **16 → 12 → 8 → 7** бит. Вторая запись
`CHACHA.QR32.PART` показывает только два шага. По такой цепочке можно
узнать четверть раунда ChaCha. Сколько раундов выполняет программа,
она не говорит.

![Правило CHACHA.QR32 с адресами, байтами и выделенными поворотами](docs/crypto.png)

Для длинных запусков попробуй `crypto_compact=1`. Если нужны только
специализированные инструкции процессора, задай `crypto_min=exact`.
[Все семейства, объяснение уровней, замеры точности и нагрузки](docs/crypto.md).

## Кто изменил буфер

Иногда на входе и на выходе байты одинаковые, а между ними кто-то успел
все переписать и вернуть обратно. Для этого есть `watch`. Достаточно
указать адрес и длину, например `watch=rcx,watchlen=rdx`. В логе будет
адрес инструкции, смещение в буфере, что было и что записали.

Вот пример на [changes.s](tests/fixtures/changes.s). Программа шесть раз
заходит в одну точку. Между первым и вторым заходом меняет два байта.

```bash
as --64 -o build/changes.o tests/fixtures/changes.s
ld -m elf_x86_64 --build-id=none -o build/changes build/changes.o

./build/anchor-check examples/changes.ini
qemu-x86_64 -plugin './build/libanchor.so,config=examples/changes.ini' ./build/changes
```

Открой `build/changes.html` в браузере, выбери `buffer · 2` и нажми
«К отличию». Первый байт на `+0x1003` поменялся с `41` на `42`.
Еще одно нажатие перенесет на `+0x3002`. Если выбрать запись слева,
увидишь инструкцию, которая туда писала.

![Второе срабатывание и байт по смещению 0x1003](docs/report.png)

В [конфиге](examples/changes.ini) стоит `diff=pages`. Кнопка «Скачать .bin»
собирает полный снимок из дельт. Для сравнения двух запусков можно открыть
второй HTML или JSONL прямо в отчете. [Как это работает](docs/usage.md#отчет-в-браузере).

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
| Такой же шаг отдельно на каждом vCPU | `once=0,every=10,every_per_vcpu=1` |
| Только один поток | `tid=501` |
| Только когда изменилось значение | `once=0,onchange=u32(rcx)` |
| Посмотреть, откуда пришли и куда ушли | `history=256,history_after=32,callstack=16` |
| Снять сразу два буфера | `dump.src=rcx:rdx,dump.dst=r8:rdx` |
| Вывести `rcx`, `rdx` и первые 64 байта стека | `regs=rcx:rdx,stack=64` |
| После первого дампа писать только изменившиеся страницы | `once=0,diff=pages` |
| Полный снимок на 1-м, 11-м, 21-м заходах | `once=0,diff=pages,full_every=10` |

Если на выходе из функции аргументы уже затерты, можно
[сохранить их на входе](docs/usage.md#аргументы-на-входе-дамп-на-выходе)
и обратиться к ним через `$buffer` и `$size`.

Якорей может быть до 32. В командной строке они разделяются `anchor=new`,
в ini у каждого своя секция. Если надо включать и выключать их на ходу,
есть [управление через Unix-сокет](docs/usage.md#управление).

## Как снизить нагрузку

Если нужен каждый заход, оставь `once=0,every=1`. Выбери только нужные
регистры через `regs=rcx:rdx` или отключи их вывод через `regs=0`.
Для гостя без Windows-контекста можно добавить `peb_walk=0`.
Для повторных снимков одного буфера попробуй `diff=pages` и выдели
под `history_bytes` место хотя бы на один снимок каждого такого буфера.

По умолчанию индекс дубликатов хранит до 65 536 записей суммарно по всем
якорям. Старые файлы сохраняются. Чтобы помнить все повторы до конца
запуска, укажи `dedup_entries=0`.

[Замеры и настройки производительности](docs/performance.md) · [Все параметры и примеры](docs/usage.md) · [Ограничения](docs/usage.md#ограничения) · [MIT](LICENSE)
