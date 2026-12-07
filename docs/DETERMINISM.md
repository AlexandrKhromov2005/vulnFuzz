# VF-02: детерминированный QEMU spike

Актуализировано: **07.12.2026**. Документ сохраняет исходный spike и итоговые production-проверки VF-02; детерминизм заявляется только для описанного normalized VM-профиля.

## Закреплённый источник и сборка

`qemu/source.lock` задаёт официальный репозиторий QEMU, тег `v9.2.1` и коммит `cac3fb4414778eab741a5e58ca0a30f1edc9528a`. `scripts/build-qemu.sh` клонирует источник, проверяет точный `HEAD`, отказывается перезаписывать локальные изменения, применяет только патчи из `qemu/patches/series` и собирает x86-64 system/user targets с TCG plugins. Серия содержит upstream `34febb2831ea51345fb853ee0f11bbbd5292dd6e` для совместимости `struct sched_attr` с glibc 2.41, virtual-clock и exact VM-state patches для VF-08, а также `0004-vuln-fuzz-user-pie-base.patch`. Последний фиксирует initial reservation main ET_DYN с PT_INTERP через `MAP_FIXED_NOREPLACE`: selective PIE trace получает заданный base либо явную load failure, а interpreter сохраняет upstream mmap-hint поведение.

```sh
QEMU_JOBS=4 scripts/build-qemu.sh
```

Сборка использует `SOURCE_DATE_EPOCH` из коммита, фиксированные locale/TZ и `--with-pkgversion=vulnFuzz-cac3fb441477`. Компилятор и версии инструментов записываются в `build/qemu/provenance.txt`. Хостовый toolchain пока не закреплён контейнером, поэтому бит-в-бит воспроизводимость на разных машинах не заявляется.

## Проверенный профиль

Spike использует `pc-i440fx-9.2`, `qemu64`, одну vCPU, TCG, 16 MiB RAM, `icount shift=0,align=off`, фиксированный RTC и `clock=vm`. Неявные устройства, display, serial/parallel, monitor и сеть отключены. Диск подключается через `blkreplay`; запись и replay используют одинаковые аргументы, кроме `rr=record|replay`.

`icount sleep=off` в профиль не входит: на этой boot-фикстуре такое сочетание оставляет BIOS в ожидании таймера и запись не завершается. Для production VM это ограничение должно проверяться отдельно, а не скрываться увеличением таймаута.

Boot-сектор читает второй сектор через BIOS и выводит `vf-disk-ok\n` в `debugcon`. `isa-debug-exit` завершает запись с кодом 1; replay того же журнала на системном QEMU завершался с кодом 0 или 1 при одинаковом эффекте. Поэтому для replay допускаются оба кода, а оракулом служит только нормализованный эффект, не transport/debug exit status. Другие коды, timeout и неверный эффект отклоняются. Таймаут уничтожает всю процессную группу QEMU.

## Snapshot spike

`snapshot_replay.py` использует QMP и отдельную staged boot-фикстуру. Запись начинается с `rrsnapshot=initial`; после успешной записи второго сектора в CoW-overlay и маркера `vf-stage-1\n` VM останавливается и сохраняется `mid`. После продолжения гость читает изменённый сектор и выводит `vf-stage-2\n`.

Для каждого replay используется отдельная копия записанного overlay. Replay из `initial` должен повторить изменение диска и оба маркера; replay из `mid` — вывести только второй маркер. `snapshot=on` в этом эксперименте запрещён: snapshots RAM/devices сохраняются вместе с состоянием qcow2, а базовый образ проверяется по SHA-256. Ошибки QMP, отсутствие снапшотов, неправильный эффект и преждевременный выход процесса отклоняются.

## Команды и результат

```sh
python3 -m unittest discover -s experiments/determinism -p 'test_*.py' -v
experiments/determinism/run.py --work-dir target/vf02-system --iterations 10

# После сборки pinned QEMU:
experiments/determinism/run.py \
  --qemu build/qemu/qemu-system-x86_64 \
  --qemu-img build/qemu/qemu-img \
  --work-dir target/vf02-pinned \
  --iterations 10 --require-pinned

experiments/determinism/snapshot_replay.py \
  --qemu build/qemu/qemu-system-x86_64 \
  --qemu-img build/qemu/qemu-img \
  --work-dir target/vf02-snapshots \
  --iterations 10 --require-pinned
```

19.11.2026 на системном QEMU 9.2.1 (`Debian 1:9.2.1+ds-1ubuntu5.2`, SHA-256 `/usr/bin/qemu-system-x86_64` = `18f4d767e5ad356d8f76d2ea57ed3d99409b800043002e28ef35d472a7f05371`) выполнены 10 независимых циклов record + replay. Все 20 запусков дали ожидаемый эффект; каждый replay совпал с записью. SHA-256 базового qcow2 до и после серии одинаков: `25f6b2bab1c3667e4d488297807a74b3a69911d7e69e6c9d0e132ee5767e6d94`. В финальной системной серии среднее wall time запуска 629.4 ms, диапазон 452–956 ms; серия шла параллельно с компиляцией QEMU и не является измерением production overhead.

Затем та же серия из 10 циклов прошла с `--require-pinned` на собранном QEMU: SHA-256 system binary `86e5079c2210bc8117cf0f93e3e96608abb8c1f409466000e5dddff89e22d65b`, qemu-img `fc2778f3800a53ff6be8ff1affbb8c2068416b20445731a494676959b7d5d1cb`. Все эффекты совпали, базовый SHA не изменился, среднее wall time 480.1 ms при диапазоне 409–589 ms. Точные версии компилятора, Make/Ninja/Python, submodules и hashes патчей находятся в `build/qemu/provenance.txt` после локальной сборки.

Snapshot spike на том же pinned QEMU также прошёл 10 циклов. Initial replay 10/10 повторил оба маркера и изменение диска; mid replay 10/10 выдал только `vf-stage-2\n`. SHA-256 базового образа остался `615c2a389e15f1ae48a3af081bab72b520ecdeded774d5c9897fa9986c52561d`. Среднее wall time 30 VM-процессов — 3967.3 ms, диапазон 3593–4353 ms. Отчёт содержит список snapshots, SHA overlay/replay log и наблюдения каждого процесса.

Скрипт сохраняет `report.json` с версиями и SHA QEMU/qemu-img, версиями assembler/objcopy, фактическими аргументами профиля, эффектами, кодами выхода, wall time и SHA replay-логов. Независимые записи могут иметь разные replay-логи: критерием являются нормализованные наблюдения, а не равенство этих файлов. Существующий work directory не перезаписывается. `--require-pinned` отклоняет системный QEMU.

## Итог VF-02 и границы профиля

Production `QemuSystemVm` использует `-icount shift=0,align=off` и Linux `norandmaps`: последний фиксирует PIE load bias для selective trace, но не гарантирует одинаковый CR3 между episodes. CR3 всегда определяется заново через coverage/execution records; wildcard trace записывает фактический CR3 каждого address space. Agent/QMP sockets создаются в коротком уникальном `/tmp/vfq-vm-*` каталоге и удаляются при teardown.

Patch `0002-vuln-fuzz-virtual-clock.patch` добавляет `x-vuln-fuzz-advance-clock`. Команда продвигает часы через мигрируемый `qemu_icount_bias`, сдвигает pending virtual timer deadlines без промежуточных tick-ов и арифметически учитывает HPET periods. Linux-VM regression подтверждает однодневный threshold crossing, следующий spawn и быстрый отказ delta более 365 дней. `snapshot_identity.py` подтверждает stable exact VM-state и logical raw disk SHA-256 для cp1→cp2→restore cp1 и replay с новым tag.

На предоставленном kernel дополнительно пройдены execution coverage/mappings, guest effects, timeout/KILL/restore, полные VM fixtures, normalized campaign repeat и 100 restore/teardown циклов. VF-02 принят локально для заявленного профиля. Не заявляются побайтовая идентичность всех transport/ASLR полей, детерминизм произвольных устройств или внешних событий, универсальный controlled RNG и воспроизводимость между разными host toolchains. Сторонняя чистая среда по решению владельца проекта не требуется; независимая проверка не выполнялась.
