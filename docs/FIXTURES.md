# VF-04: контрольные ELF и VM-фикстуры

## Назначение и границы

Каталог `tests/fixtures/` содержит исходники восьми контрольных программ и shared library для mapping. Независимые ожидания находятся в `tests/oracles/`; они не включаются в initramfs и не должны передаваться анализатору как встроенные ответы. Таблицы символов сохраняются до strip и служат внешним оракулом адресов, а не входом vulnFuzz.

| Фикстура | Контролируемое поведение |
| --- | --- |
| `branches` | Два пути по одному байту stdin; ошибка на неполном входе; отдельный `--churn-40` для VM PID-reuse приёмки |
| `trigger` | Составное сравнение восьми бинарных байт, включая NUL и non-UTF-8; файл `trigger.reached` только на целевом пути |
| `time_bomb` | Ветка по `CLOCK_REALTIME` относительно 2000000000; файл `time_bomb.reached` |
| `env_file` | Триггер требует одновременно env, точное содержимое `env_file.input` и бинарный stdin |
| `stateful` | Первый запуск создаёт `stateful.state`; целевой эффект требует последующего запуска с правильным stdin |
| `benign_uncovered` | Обычные `--help`, env, time и stdin ветки без специальных файловых/процессных эффектов |
| `crash_hang` | Явный SIGSEGV и отдельный бесконечно ожидающий процесс |
| `mapping` | PIE/ASLR-наблюдения, `dlopen`/`dlsym`/`dlclose`, `execve` через `/proc/self/exe`; plugin возвращает 42; управляемые hold-режимы для наблюдений после exec/unload |

Mapping-фикстура используется в VM-приёмке VF-06. Режим `--exec-hold` ждёт байт stdin перед exec и оставляет новый образ живым, а `--hold-after-unload` остаётся в `pause` после `dlclose`; это устраняет гонку чтения `/proc/<pid>/maps`. VM-тест проверяет новые MappingId/CR3 после exec и отсутствие библиотеки после unload.

Для отдельной PID-reuse VM-приёмки `branches --churn-40` создаёт и реапит 40 коротких детей и выполняет ограниченный повторяемый блок, после чего сохраняет обычное поведение stdin. Сборка initramfs только для этого теста получает `VF_TEST_PID_MAX=476`: `/init` записывает значение в `/proc/sys/kernel/pid_max` до запуска agent. Обычные сборки без этой переменной не меняют kernel PID space. Тест обнаруживает фактический wrap и сравнивает два процесса с одинаковым PID по start generation и MappingId. Уникальная execution-byte привязка проверяется строго, если записи есть; при `coverage_io` допускается только явный отказ привязки, а не эвристический выбор CR3. Поэтому прохождение теста не означает positive coverage обоих процессов.

## Сборка

```sh
scripts/build-fixtures.sh target/vf04
python3 tests/oracles/check_fixtures.py target/vf04
```

Скрипт требует C toolchain, `strip`, `nm`, `readelf`, `objdump` и Python 3. Он атомарно создаёт новый каталог и отказывается перезаписывать существующий. Для каждой программы создаются:

- `bin/non-pie/` — stripped `ET_EXEC`;
- `bin/pie/` — stripped `ET_DYN` PIE;
- `bin/sectionless/` — PIE с нулевыми `e_shoff`, `e_shentsize`, `e_shnum`, `e_shstrndx`.

`mapping_plugin.so` также собирается во всех вариантах. `oracles/symbols/` содержит адреса функций из unstripped-промежуточных файлов. `manifest.json` фиксирует SHA-256 и размеры результатов, SHA исходников и версии host toolchain. При VM-сборке дополнительно записываются SHA входных agent и BusyBox; SHA QEMU и его toolchain фиксируются отдельно в VF-02. `SOURCE_DATE_EPOCH=0`, locale/TZ и prefix maps закреплены; байт-в-байт воспроизводимость проверяется двумя сборками в одной среде, но между разными toolchain не заявляется.

Для VM-набора дополнительно передаются уже собранные agent и BusyBox:

```sh
cargo build --locked --bin vuln-fuzz-agent
scripts/build-fixtures.sh target/vf04-vm \
  --agent target/debug/vuln-fuzz-agent \
  --busybox /usr/bin/busybox
```

В этом режиме создаётся `vm/fixtures.cpio`: read-only `/fixtures` содержит PIE-бинарники, а изменяемое состояние создаётся только в tmpfs `/tmp/vf-work`. Оракулы и manifest в архив не копируются. Непосредственно собрать тот же набор можно через `scripts/build-agent-initramfs.sh AGENT BUSYBOX OUTPUT.cpio [FIXTURE_DIR]`.

## Проверки

```sh
cargo test --locked --test build_fixtures -- --test-threads=1
cargo test --locked --test build_fixtures \
  initramfs_contains_fixtures_but_not_their_oracles -- --ignored --nocapture

scripts/test-fixtures-vm.sh --kernel /path/to/readable/vmlinuz
```

Обычные интеграционные тесты проверяют идентичность двух сборок, загрузку и дизассемблирование всех вариантов, отсутствие section table, все положительные/отрицательные host-сценарии и отклонение повреждённого бинарника оракулом. Ignored initramfs-тест проверяет состав архива.

`test-fixtures-vm.sh` не изменяет права `/boot` и не использует `sudo`: пользователь передаёт собственный читаемый kernel через `--kernel` или `VF_TEST_KERNEL`. По умолчанию используются `build/qemu/qemu-system-x86_64`, `build/qemu/qemu-img` и `/usr/bin/busybox`; их можно заменить опциями `--qemu`, `--qemu-img`, `--busybox`. Скрипт проверяет доступность входов, собирает agent и запускает только VM-приёмку.

Ignored VM-тест запускает фикстуры через реальный Protocol 1.0 и guest agent, включая binary stdin, env/file, stateful prefix, RTC-trigger, SIGSEGV/SIGKILL и mapping exec/load/unload. Он также сравнивает SHA initramfs и базового qcow2 до/после запуска. QEMU получает фиксированный RTC `2033-05-18T03:33:20`; обратная time-ветка проверяется host-оракулом с учётом текущего времени. Этот тест не заменяет VF-02 record/replay, VF-06 coverage/mapping или VF-08 replay префиксов.

25.11.2026 host-оракул прошёл для всех трёх вариантов, две сборки совпали байт-в-байт. 29.11.2026 initramfs-тест и сквозной VM-тест прошли на pinned QEMU 9.2.1 с Linux 6.14.0-37-generic (SHA-256 kernel `44176fa9222662899890b99c7d4b6a31a07acd430b4f68520e96c326c0631204`). Входной файл `env_file.input` использует mode `0644`, поскольку root-agent создаёт файл, а цель читает его с UID/GID 65534. VF-04 принята локально; по решению владельца проекта от 7 декабря 2026 сторонние ревью A+B+D и независимый replay не требуются. Это не означает, что результат воспроизведён независимым участником.
