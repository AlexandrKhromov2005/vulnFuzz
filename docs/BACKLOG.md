# Backlog blackbox MVP vulnFuzz

Актуализировано: **07.12.2026**. Эта редакция соответствует полносистемной архитектуре из [ROADMAP.md](../ROADMAP.md) и контрактам v2 из [CONTRACTS.md](CONTRACTS.md). Прежние карточки одиночного ELF/stdin MVP заменены; история сохранена в Git.

Приоритеты: **P0** — блокирует первый достоверный сквозной запуск; **P1** — обязательно для MVP; **P2** — после MVP. Размер: **S** — локальный результат, **M** — несколько файлов и интеграционная проверка, **L** — перед реализацией разделить на отдельные PR.

Роли: A — ELF/CFG/DSE; B — QEMU/VM/agent; C — scenario/fuzz/state graph; D — contracts/store/report/CI/интеграция. Один участник может совмещать роли.

## Текущий статус

На 07.12.2026 VF-01–VF-20 реализованы и **приняты локально как исследовательский MVP**. Владелец проекта разрешил финальную приёмку без стороннего проверяющего и независимых ревью A/B/C/D. Внутреннее ревью и автоматические проверки выполнены одним разработчиком; документы не выдают их за независимую воспроизводимость. Открытых P0/P1 в согласованных границах MVP не остаётся.

Пройдены полный host/unit/integration набор, настоящие qemu-user и Linux-VM проверки, Z3 4.13.3, system/user coverage, production run/discovery/full/accelerated replay, mutator-created stateful+DSE, controlled finding replay, VM campaign comparison и normalized reuse-repeat. Серия из 100 полных VM restore/teardown циклов завершена успешно за 7580.17 с. Полный env/file/time/negative discovery завершён с нулём errors и replay; отрицательная фикстура не получила confirmed behavioral hints.

Подтверждены VM campaign metrics 16/50 для mutations без trigger и 31/50 для +DSE с SAT и trigger на обоих seeds. Mock solver не засчитывается как настоящий solver. Ограничения accepted MVP: normalized, а не побайтовый replay; limited precise propagation без полного ALU/vector engine; отсутствие полного низкоуровневого VM file/network effect tracing; checkpoint/prefix replay только в qemu-system. Эти границы опубликованы в SUPPORTED и не считаются открытыми P0/P1. Исходная база аудита `39bf206` и промежуточная история сохранены в ROADMAP и Git, но не описывают текущий объём кода.

## Порядок и интеграция

| Этап | Задачи | Демонстрация |
| --- | --- | --- |
| I0 | VF-01–04 | Контракты, QEMU/determinism spike, agent protocol, VM-фикстуры |
| I1 | VF-05–09 | Один episode: snapshot → действие → coverage → dynamic CFG → replay |
| I2 | VF-10–13 | Discovery, stateful сценарии, corpus и эффекты |
| I3 | VF-14–16 | Concolic DSE с конкретным достижением цели |
| I4 | VF-17–18 | Минимальные пары, доказательные findings, оба backend |
| I5 | VF-19–20 | Реальный CLI, эксперимент и чистая приёмка |

До I1 критичны VF-02/03/05/06; параллельно D ведёт модель/store, A — динамический CFG, C — TestCase. До воспроизводимого episode нельзя принимать stateful fuzzing и DSE как сквозной результат.

<a id="vf-01"></a>
## VF-01 — Утвердить архитектуру и Contracts v2

- **Статус:** принято локально; внутреннее ревью A/B/C/D выполнено разработчиком, стороннее ревью по решению владельца не требуется.
- **Результат:** согласованные TestCase/Action/State/Mapping/Coverage/DSE/Finding, JSON v2 и границы backend.
- **Файлы:** `ROADMAP.md`, `docs/CONTRACTS.md`, `docs/contracts/examples/*`, затем `src/model.rs`.
- **Зависимости:** нет. **P0, M, D + все роли.**
- **Приёмка:** различаются EpisodeId/StepId/StateId/MappingId/BinaryId/AnalysisRevision; SourceId адресует поле действия; Finding ссылается на префикс; partial/invalid и unsupported определены. Примеры round-trip без потери HexU64; чужие IDs отклоняются. Физический mmap не навязан system-backend.
- **Проверка:** примеры stateful trigger, ASLR mapping, DSE ContextPatch и controlled anomaly читаются Rust; канонические хеши стабильны.

<a id="vf-02"></a>
## VF-02 — Проверить pinned QEMU fork и детерминизм VM

- **Статус:** принято локально для заявленного normalized VM-профиля. По 10 циклов record/replay эффекта прошли на системном и pinned QEMU 9.2.1; базовый образ не изменился. Дополнительно 10 циклов подтвердили RAM/device/CoW snapshots и replay из initial/mid с изменением диска. Linux-VM coverage/effects, clock, timeout/KILL/restore, normalized campaign repeat и 100 restore/teardown циклов проверены. Ограничения профиля и отсутствие сторонней чистой среды зафиксированы в [DETERMINISM.md](DETERMINISM.md).
- **Результат:** воспроизводимая сборка QEMU, минимальные патчи/plugins и решение о детерминированном профиле.
- **Файлы:** `third_party/` или зафиксированный external source, `qemu/patches/`, `qemu/plugins/`, `scripts/build-qemu.sh`, `experiments/determinism/`.
- **Зависимости:** VF-01. **P0, L, B.**
- **Приёмка:** записаны QEMU SHA/patches/toolchain; snapshots включают RAM/devices/disks. Два запуска одного сценария дают одинаковые нормализованные coverage/effects; проверены virtual clock, RNG, KILL/timeout и restore. Неподдерживаемые события явно отклоняются.
- **Проверка:** 10 повторов каждой начальной фикстуры, replay от начального и промежуточного snapshot, измерение overhead. Если детерминизм не достигнут, fuzzing не принимается.

<a id="vf-03"></a>
## VF-03 — Реализовать guest agent и безопасный control protocol

- **Статус:** принято локально; внутреннее ревью B+D выполнено, стороннее ревью не требуется по решению владельца. Protocol 1.0, JSON payload, Linux agent, Rust host client и QMP checkpoints проверены 28 локальными тестами и отдельным pinned-QEMU тестом: virtio-console, spawn/files/stdin/env/cwd, raw mappings, UID/GID 65534, изоляция control device, CoW-snapshot и неизменность исходных образов. В рамках VF-08 QMP checkpoint дополнен проверенным SnapshotId от VM backend, а `advance_clock` реализован отдельной экспериментальной QMP-командой pinned QEMU. Production-детерминизм VF-02 и полный набор VM-фикстур VF-04 этим результатом не закрываются. ABI и границы — [AGENT_PROTOCOL.md](AGENT_PROTOCOL.md).
- **Результат:** Linux x86-64 agent и Rust host client для spawn/files/stdin/env/cwd/checkpoints.
- **Файлы:** `agent/`, `src/agent.rs`, `docs/AGENT_PROTOCOL.md`, `tests/agent.rs`.
- **Зависимости:** VF-01, начальный VF-02. **P0, M, B+D.**
- **Приёмка:** versioned framing, request/step IDs, hashes и лимиты; нет shell; argv/env бинарно корректны; agent сообщает PID/mappings и эффекты. Канал изолирован от цели, исходный образ не изменяется.
- **Проверка:** NUL/пустой вход, non-UTF-8 argv/path, большой вывод, разрыв канала, зависший agent, неизвестная версия и попытка path traversal.

<a id="vf-04"></a>
## VF-04 — Создать VM/ELF фикстуры и независимые оракулы

- **Статус:** принято локально; внутреннее ревью A+B+D и локальные replay завершены, сторонняя проверка не требуется по решению владельца. Восемь фикстур собираются как stripped non-PIE/PIE/sectionless, symbol-оракулы сохраняются отдельно, две сборки побайтово совпали. Все 24 сочетания варианта и поведения прошли независимый Python-оракул; повреждённый бинарь отклоняется. 29.11.2026 initramfs-проверка и оба сквозных теста VF-03/VF-04 прошли на pinned QEMU 9.2.1 с Linux 6.14.0-37-generic, включая неизменность исходных образов. См. [FIXTURES.md](FIXTURES.md).
- **Результат:** `branches`, `trigger`, `time_bomb`, `env_file`, `stateful`, `benign_uncovered`, `crash_hang`, `mapping`, генератор образов и оракулы.
- **Файлы:** `tests/fixtures/`, `tests/oracles/`, `tests/build_fixtures.rs`, `tests/agent_qemu.rs`, `scripts/build-fixtures.sh`, `scripts/test-fixtures-vm.sh`.
- **Зависимости:** VF-01, VF-02, VF-03. **P0, L, A+B+D.**
- **Приёмка:** stripped PIE/non-PIE/sectionless ELF, контрольные блоки до strip, известные эффекты и stateful/time triggers. Есть отрицательные обычные редкие ветки. Образ собирается воспроизводимо; оракул не передаётся vulnFuzz.
- **Проверка:** readelf/objdump, SHA образов/QEMU/agent, поведение без фаззера, независимый replay оракула.

<a id="vf-05"></a>
## VF-05 — Собрать один детерминированный VM episode

- **Статус:** принято локально; внутреннее ревью B завершено, стороннее ревью не требуется по решению владельца. Runner различает исходы цели/agent/backend, лимиты и отмену. `QemuSystemVm` создаёт CoW-overlay, запускает изолированный QEMU, ждёт agent, экспортирует согласованный snapshot и выполняет QMP quit с kill/reap fallback. Внешний internal snapshot загружается из частной копии snapshot-bearing qcow2, поскольку snapshots не наследуются через backing file. 29.11.2026 двухпроцессный VM-тест подтвердил restore и сквозной `run_episode`; 100 unit-циклов проверили принудительный teardown, но не заменяют 100 полных VM-циклов. 6 декабря 2026 один полный restore/run/teardown повторно пройден на предоставленном kernel после исправления устаревшего test assumption о порядке Process/Stdout effects. Тест поддерживает `VF_TEST_VM_CYCLES`; отдельная серия из 100 полных VM restore/teardown циклов завершилась успешно с exit code 0 за 7580.17 с. `advance_clock`, StateNode/replay и coverage относятся к VF-08/VF-06.
- **Результат:** restore snapshot → agent spawn → действия → timeout/cancel → checkpoint → сохранение результата.
- **Файлы:** `src/backend/qemu_system.rs`, `src/backend/qemu_system/vm.rs`, `src/runner.rs`, `src/episode.rs`, `tests/episode.rs`, `tests/agent_qemu.rs`.
- **Зависимости:** VF-01–04. **P0, M, B.**
- **Приёмка:** различаются исходы цели/agent/QEMU/VM; эпизоды и запуски цели учитываются раздельно; stdout/stderr ограничены; после ошибки не остаются QEMU/процессы/CoW-ресурсы.
- **Проверка:** exit/signal/timeout/cancel/agent failure/QEMU failure, 100 restore/teardown циклов без утечек.

<a id="vf-06"></a>
## VF-06 — Сопоставить system coverage с процессом и ELF

- **Статус:** принято локально; реализованы `MappingTracker`, execution-only QEMU plugin, строгий binary ABI/parser и нормализация `CoverageSnapshot`. Учитываются SHA/BinaryId, executable PT_LOAD, bias, CR3/generation, PID start generation, remap/exec/unload, instruction bytes, overflow и missing footer/partial. Transient register/memory errors не останавливают последующий сбор. Тринадцать host-тестов покрывают PIE/ASLR, non-PIE, PID reuse, malformed ABI и invalid coverage. 30.11.2026 pinned-QEMU тесты подтвердили два пути `branches`, CR3-привязку по execution bytes, разные MappingId/CR3 до и после exec, исключение выгруженной библиотеки и положительные execution records как partial после SIGKILL QEMU без footer. Timeout цели завершается SIGKILL через agent. Отдельный VM-тест с `pid_max=476` форсирует wrap: PID 309 повторно выделен через 13 последующих запусков, start generation и MappingId различаются; при `coverage_io` отсутствие уникальной привязки корректно отклоняется без эвристик. Два прогона загрузки VM, двух путей и teardown дали 19,744/19,967 с без plugin и 87,581/85,547 с plugin (≈4,28–4,44×); это ограниченный overhead smoke, а не статистический benchmark. Карточка принята локально: неоднозначная execution-byte привязка при PID reuse отклоняется, поэтому смешивание coverage не допускается даже при `coverage_io`. Устойчивое positive coverage обоих процессов при повторном PID не гарантируется и не требуется для accepted ограниченного профиля. Тесты допускают partial с явным `coverage_io`, поэтому успешный прогон не доказывает complete stream или наличие PC каждого mapping.
- **Результат:** QEMU plugin, MappingId, нормализация PC и CoverageSnapshot для исследуемого процесса.
- **Файлы:** `qemu/plugins/coverage.c`, `scripts/build-coverage-plugin.sh`, `src/mapping.rs`, `src/coverage.rs`, `tests/system_coverage.rs`, `tests/agent_qemu.rs`; вспомогательно `src/loader.rs`.
- **Зависимости:** VF-02–05. **P0, L, B+A.**
- **Приёмка:** execution, а не translation; учитываются address space, bias и mapping generation; PID reuse не смешивает покрытие. Библиотеки/ядро out_of_scope. KILL даёт partial, malformed/foreign mapping invalid.
- **Проверка:** oracle двух путей, PIE/ASLR, exec/unload/PID reuse, дырки диапазонов, timeout/KILL и повреждённый snapshot.

<a id="vf-07"></a>
## VF-07 — Достраивать динамический CFG и AnalysisRevision

- **Статус:** принято локально; внутреннее ревью A и сквозной рост модели на реальных QEMU/VM-трассах проверены, стороннее ревью не требуется по решению владельца. `DynamicCfg` строит speculative CFG рекурсивным обходом от entry, прямых рёбер и необязательного main-hint, не требуя символов или секций. Execution-записи VF-06 валидируются по BinaryId, mapping range/load bias, CR3 и байтам инструкции; partial сохраняет только положительные факты, invalid отклоняется. Наблюденные PC становятся validated dynamic block leaders, конфликтующие границы и invalid suffix остаются UnknownRegion, indirect targets не выдумываются. Модель перестраивается детерминированно независимо от порядка наблюдений; `compare_coverage` использует текущие BlockId как явный общий знаменатель и отклоняет несовместимые revisions. Восемь тестов покрывают PIE/ASLR, stripped sectionless PIE/non-PIE, рост между episodes, прямые/indirect рёбра, конфликт и ошибочные наблюдения; полный `cargo test --locked` проходит.
- **Результат:** стабильные BlockId, растущая модель, рёбра и unknown-области по статике и реальным трассам.
- **Файлы:** `src/dynamic_cfg.rs`, `src/disasm.rs`, `src/loader.rs`, `tests/dynamic_cfg.rs`.
- **Зависимости:** VF-01, VF-04, VF-06. **P0, M, A.**
- **Приёмка:** stripped/main не требуются; реальные PC подтверждают блоки, unresolved и конфликтующие байты не выдумываются. AnalysisRevision версионируется; повторный анализ детерминирован; сравнение покрытия имеет общий знаменатель.
- **Проверка:** objdump/oracle, данные в PF_X, invalid suffix, indirect branch, ASLR и рост модели между episodes.

<a id="vf-08"></a>
## VF-08 — Выполнить и воспроизвести TestCase с Action[]

- **Статус:** принято локально; внутреннее ревью C+B завершено, настоящий Linux-VM production full и accelerated checkpoint replay проходят, стороннее ревью не требуется по решению владельца. Внутреннее ревью выявило пять дефектов, все исправлены: SnapshotId больше не хэширует изменяемый qcow2; QEMU tags уникальны по EpisodeId/StepId; full replay обязан восстановить и проверить initial snapshot; effects digest канонизирован без transport IDs; логический clock origin применяет `initial_clock_ns` и deltas префикса. `execute_scenario` использует общий runner и создаёт StateNode с AnalysisRevision, parent SnapshotId и digest эффектов. `StateGraph` проверяет сценарий, checkpoint action и lineage, поддерживает ветвление и отклоняет чужие родители. `replay` выполняет полный префикс `[0,end)` либо восстанавливает checkpoint и выполняет суффикс с исходными action indexes. Сравнение исходов, эффектов и target coverage исключает transport PID/process starttime и out-of-scope ASLR-dependent unmapped VAs; covered BlockIds, quality, overflow и error kinds обязаны совпасть. `advance_clock` использует `x-vuln-fuzz-advance-clock` с лимитом 365 дней и сдвигом pending timer deadlines без промежуточных tick-ов; Linux-VM regression подтверждает однодневный переход через порог `time_bomb` и быстрый отказ 14-летнего delta. `x-vuln-fuzz-export-vmstate` экспортирует точный VM-state stream загруженного snapshot. SnapshotId вычисляется по SHA-256 VM-state и logical raw disk конкретного tag, их длинам и VM-профилю. Последующий production export/replay regression выявил зависимость от SHA физического source qcow2; она удалена, поэтому exported контейнер с тем же состоянием сохраняет SnapshotId, а source integrity проверяется отдельно. Run/discovery/replay экспортируют `checkpoints.qcow2` до teardown; accelerated `--state` восстанавливает original EpisodeId/StepId tag из этого artifact, а отсутствие файла отклоняется до QEMU start. Production VM test подтверждает suffix-only StepResults с исходными action indexes. Отдельный QEMU regression `cp1→cp2→restore cp1` подтвердил одинаковые хэши обоих потоков и успешный replay checkpoint с новым tag. Шесть scenario/replay-тестов дополнительно покрывают длинную/пустую цепочки, branching, повторное время, ошибку в середине, foreign initial/checkpoint, изменённый ScenarioId, равенство effects digest и различие эффектов. Полный `cargo test --locked`, штатная сборка QEMU и QMP smoke проходят. На предоставленном kernel VM fixtures/coverage/mapping/lifecycle, production full run/replay и production discovery с полным/accelerated replay прошли.
- **Результат:** декларативный TestCase, последовательный executor, StateNode и replay префикса.
- **Файлы:** `src/scenario.rs`, `src/state_graph.rs`, `src/replay.rs`, `src/runner.rs`, `src/agent/qemu.rs`, `qemu/patches/0002-vuln-fuzz-virtual-clock.patch`, `qemu/patches/0003-vuln-fuzz-export-vmstate.patch`, `experiments/determinism/snapshot_identity.py`, `tests/scenario_replay.rs`.
- **Зависимости:** VF-01, VF-03, VF-05. **P0, M, C+B.**
- **Приёмка:** поддержаны все действия MVP, часы и checkpoints; StateId/lineage сохраняются; replay включает весь префикс, а не последний вход. Ускоренный replay сверяется с полным.
- **Проверка:** пустая/длинная цепочка, branching, повторное время, ошибка на середине, foreign snapshot и изменённый ScenarioId.

<a id="vf-09"></a>
## VF-09 — Соединить первый сквозной CLI и короткий отчёт

- **Статус:** принято локально; store/report, production CLI и run/replay coverage pipeline реализованы; настоящий Linux-VM production `run` и полный `replay` со snapshot-bearing qcow2, normalized initial SnapshotId и coverage plugin проходят. `RunStore` атомарно публикует manifest через `renameat2(RENAME_NOREPLACE)`, сохраняет scenario/analysis/episode/coverage, versioned JSONL и report с mode 0600; одинаковые content-addressed артефакты идемпотентны, чужие identities отклоняются. `RunReport` backend-независим и показывает общий denominator, partial/invalid/overflow и ограничения. Команды `run` и `replay` используют настоящий `QemuSystemVm`, сохраняют входы до VM start и работают с абсолютными run paths из другого cwd; `discover` использует production fresh-VM probes из VF-10 и сохраняет `discovery.json`. При `--coverage-plugin` run собирает ProcessObservations до teardown, проверяет host ELF/BinaryId, строит MappingRecord, связывает CR3 по execution bytes и прикрепляет нормализованный CoverageSnapshot к каждому spawn step; отдельный regression на `/bin/true` проходит Contracts v2 cross-validation. AnalysisRevision не переписывается задним числом: dynamic CFG growth остаётся между episodes. Replay собирает coverage для spawn steps внутри replay range и повторно вычисляет normalized mismatches после прикрепления snapshots; старые процессы из восстановленного префикса не получают фиктивных spawn records. Три CLI smoke, четыре store/report теста и pipeline test проверяют чистый каталог, отсутствие перезаписи manifest, ошибки без паники, foreign episode, truncated JSONL, ASLR/CR3 и загрузку episode по ID. Отсутствие coverage в episode отражается в report как limitation и не выдаётся за реальный system coverage.
- **Результат:** команды `discover`, `run --scenario`, `replay --episode`; manifest/events/coverage/model/report.
- **Файлы:** `src/cli.rs`, `src/main.rs`, `src/store.rs`, `src/report.rs`, `tests/cli_smoke.rs`.
- **Зависимости:** VF-01, VF-05–08. **P0, M, D.**
- **Приёмка:** VM+snapshot+target передаются аргументами; один episode даёт реальный system coverage и replay; JSON v2, атомарные записи, ошибки без паники. Inspection CLI не выдаётся за этот сценарий.
- **Проверка:** чистый каталог, два backend-независимых отчёта, replay из другого cwd, существующий manifest не перезаписывается.

<a id="vf-10"></a>
## VF-10 — Автоматически обнаруживать CLI/file/env/time интерфейсы

- **Статус:** принято локально; Discovery Engine, fresh-VM `QemuProbeExecutor` и строгий `discovery.json` реализованы; host-тесты и настоящий production Linux-VM probe с coverage проходят. 19-probe VM `time_bomb` серия завершена с confirmed clock, zero errors и full/accelerated replay; `env_file` завершил 23 probes с confirmed stdin absence/short/corrupt, zero errors и replay; negative `benign_uncovered` завершил 17 probes без confirmed hints и с replay; независимая приёмка по решению владельца не требуется. Движок выполняет отдельные baseline/variant пары для stdin absence/empty/short/corrupt, controlled file/env, cwd и clock, а также `--help`/`--version`. Сравниваются только spawn outcome/stdout/stderr/coverage/quality. Каждая разница сначала `Hint`; независимая повторная пара переводит её в `Confirmed`, нестабильность сохраняется в observation. Network/IPC всегда явно `Unsupported` без утверждения об обнаруженном обращении и без executable actions. Production CLI `discover` создаёт новый `QemuSystemVm` и EpisodeId для каждого system probe, а `discover --backend qemu-user` использует `QemuUserExecutor` со свежим process/workspace, coverage и optional trace. Оба сохраняют scenario до запуска и episode до построения hints, а teardown/executor failure отклоняет probe. `DiscoveryReport` содержит IDs начальных TestCase, hints, observations, errors и число probes. Бюджет 1..=64 ограничивает все попытки, controlled file остаётся в guest workspace, а cwd probe использует только существующий `/tmp/vf-work/cwd` в VM или создаваемый аналог в qemu-user, не запрещённый `/tmp`. Четыре теста подтверждают 31-probe happy path, 17-probe benign run без ложных hints, unstable observation, остановку по бюджету и запрет превращения AgentError/invalid coverage в Confirmed interface hint. VM `time_bomb` завершил 19 probes с confirmed clock и replay; stdin absence корректно различает open pipe/target timeout благодаря раздельным process/wall/socket бюджетам.
- **Результат:** Discovery Engine с ограниченными probes и InterfaceHint → начальные TestCase.
- **Файлы:** `src/discovery.rs`, `src/probes.rs`, `tests/discovery.rs`.
- **Зависимости:** VF-08, VF-09. **P1, M, C+A.**
- **Приёмка:** probes без исходников; выявляются stdin/files/env/cwd/time; сеть/IPC помечаются unsupported_source. Каждая подсказка имеет наблюдение и не становится фактом без проверки.
- **Проверка:** env_file/time_bomb, отсутствие stdin, ложный файл, `--help`, таймаут и запрет деструктивных probes.

<a id="vf-11"></a>
## VF-11 — Мутировать цепочки действий и состояния

- **Статус:** принято локально; детерминированный mutator, checkpoint branching и minimization реализованы с host-тестами; реальный qemu-user stateful trigger достигнут через InsertAction и DSE, Linux-VM stateful+DSE цепочка с checkpoint достигнута; независимое ревью по решению владельца не требуется; stateful сценарий с `advance_clock` и normalized campaign repeat уже прошли. `ScenarioMutator` использует SplitMix64 и 13 явных MutationKind: flip/insert/delete/replace/arithmetic/splice bytes, argv/cwd/clock, insert/delete/reorder/duplicate actions. `InsertAction` дополнительно умеет создавать уникальную пару SpawnProcess+WriteStdin и stdin для существующего процесса, поэтому stateful последовательность с новым запуском после изменения state выразима без дублирования process_ref. Каждый кандидат пересчитывает ScenarioId и проходит Contracts v2 validation; no-op, превышение action/input/clock budgets и пустая цепочка отклоняются. `MutationRecord` сохраняет kind, RNG state, base/result ScenarioId, parent StateId и start action. Branch выполняет до 16 детерминированных попыток и принимает только мутацию суффикса с неизменным checkpoint prefix. `minimize_actions` удаляет необязательные действия по внешнему concrete predicate. Пять тестов покрывают все фиксированные операции, повторяемость seed, уникальную пару процесс/stdin, пустые/нулевые лимиты, damaged/foreign snapshot, замороженный префикс и minimization. Отдельный real-Z3 integration test в `tests/propagation.rs` начинает с первого процесса, обнаруживает созданный мутатором второй SpawnProcess+WriteStdin, строит предикат по второму stdin, получает `next` от Z3 и подтверждает целевой BlockId и `stateful-trigger-reached` на production runner.
- **Результат:** stateful fuzzer действий, времени и snapshot lineage.
- **Файлы:** `src/scenario_mutations.rs`, `src/state_graph.rs`, `tests/stateful_fuzz.rs`.
- **Зависимости:** VF-08, VF-10. **P1, M, C.**
- **Приёмка:** параметры, вставка/удаление/перестановка, clock delta, branch от checkpoint; лимиты длины и ресурсов; детерминированный RNG. Достигается stateful trigger без зашитого сценария.
- **Проверка:** фиксированные мутации, minimization после достижения, повреждённый snapshot, пустая цепочка и бюджет.

<a id="vf-12"></a>
## VF-12 — Реализовать corpus, novelty и общий бюджет кампании

- **Статус:** принято локально; content-addressed corpus, novelty, canonical queue, campaign loop и budgets реализованы с host-тестами; реальный qemu-user campaign, stateful trigger и DSE integration подтверждены, Linux-VM stateful trigger подтверждён; VM campaign comparison и normalized reuse-repeat завершены и сохранены. `Corpus` использует ScenarioId, хранит происхождение MutationRecord, принимает новые validated blocks и confirmed effects, а crash/timeout сохраняет отдельно даже без coverage. Duplicate ScenarioId и invalid coverage не создают прогресс; partial даёт только положительные блоки. Queue детерминирована score/insertion/ScenarioId. `CampaignProgress` раздельно учитывает VM episodes, target execs, wall/virtual time и предоставляет solver counters; `run_campaign` сохраняет RNG seed и MutationRecord, ошибки executor не увеличивают episodes, cancel имеет отдельный статус. `PhaseScheduler` не запускает DSE до обычных мутаций и без solver budget. Семь тестов покрывают duplicate/partial/invalid, crash/timeout, каноническую очередь, limits 0/1, wall/target/virtual budgets, spawn failure, cancel и scheduler.
- **Результат:** content-addressed TestCase corpus, очередь и scheduler обычных/DSE-фаз.
- **Файлы:** `src/corpus.rs`, `src/campaign.rs`, `src/fuzz.rs`, `tests/campaign.rs`.
- **Зависимости:** VF-09, VF-11. **P1, M, C+D.**
- **Приёмка:** novelty по новым validated-блокам/эффектам, crash/timeout отдельно; invalid не даёт прогресс. Учитываются episodes, target execs, wall/virtual time, solver calls; происхождение и RNG сохраняются.
- **Проверка:** duplicate scenario, partial/invalid, лимиты 0/1, spawn/boot failure, cancel и воспроизводимая очередь.

<a id="vf-13"></a>
## VF-13 — Собирать поведенческие эффекты и минимальные наблюдения

- **Статус:** принято локально в заявленных границах; normalizer, bounded agent capture и runner/report integration реализованы с host-тестами; полное низкоуровневое VM tracing file/process/network остаётся явным ограничением, а не открытым P1. `normalize_effects` разделяет RawEffectObservation и EffectEvent, проверяет Episode/Step и PID+start_generation, не приписывает VM background или чужой процесс цели. Поддерживаются stdout/stderr, files/process/network/clock виды, ScenarioAction и TargetProcess attribution, явный список unsupported и event/data limits. При truncation сохраняется либо digest полных данных, либо ограниченный prefix, но не одновременно data+digest. `capture_bounded` дренирует весь поток и хэширует байты за пределами prefix. Runner нормализует stdout/stderr через этот контракт, добавляет Process при spawn и Exit/Signal при wait; malformed capture становится backend_error. Большой вывод сохраняется в episode как полный digest, а report содержит totals, confirmed/unknown attribution и truncation counters. Пять тестов покрывают одинаковый stdout с разными скрытыми эффектами, file write/process/clock, ложную атрибуцию, truncation, unsupported, foreign IDs, event limit и agent drain.
- **Результат:** нормализованные stdout/stderr, files/processes/network/time events с привязкой к StepId.
- **Файлы:** `src/effects.rs`, `agent/effects.rs`, `tests/effects.rs`.
- **Зависимости:** VF-03, VF-05, VF-09. **P1, M, B+D.**
- **Приёмка:** различаются наблюдение и интерпретация; digest/полные данные имеют лимиты; фоновый шум VM не создаёт событие цели без атрибуции; unsupported эффекты видны.
- **Проверка:** одинаковый вывод при разных скрытых эффектах, file write, процесс, clock, truncation и ложная атрибуция.

<a id="vf-14"></a>
## VF-14 — Построить выборочную трассу и SourceId/taint

- **Статус:** принято локально в заявленных границах; versioned trace ABI/parser, selective QEMU system/user plugin и memory-read SourceId/taint реализованы; host-тесты, реальный QEMU lifecycle smoke и настоящая qemu-user PIE/non-PIE × stripped/debug матрица проходят. Selective execution и read(0) SourceId в Linux VM подтверждены; полный ALU/vector propagation не входит в accepted limited precise engine и остаётся явным ограничением. ABI 1.0 содержит 32-byte header, 80-byte instruction/memory/unsupported/overflow/input-range records и 24-byte footer. Header profile 0 обозначает system, profile 1 — user; input-range records разрешены в обоих профилях и содержат фактический CR3 (ноль в user mode). Parser проверяет magic/version/profile/lengths/reserved/padding, declared record limit, footer count и overflow flags. Malformed stream invalid, missing footer/overflow partial с положительными complete records. `analyze_taint` проверяет TestCase SourceIds, MappingId/BinaryId/CR3 и target executable PC, исключает libraries/другие address spaces. Unaligned/overlap reads создают narrowed SourceId с точными offset/length для stdin/file/env/clock; unsupported operations видны как taint losses. Поскольку pinned QEMU собран без Capstone, plugin сохраняет execution-time instruction bytes и memory facts, а полный mnemonic whitelist выполняет host Rust Capstone. `qemu/plugins/trace.c` требует start/end/CR3 и ограничивает окно 64 MiB, число records и memory records. System требует nonzero CR3; user принимает только CR3=0 и использует Mapping generation. User syscall enter/return и system syscall entry/первый user-mode TB после возврата записывают read(0) buffer/length с фактическим CR3, а `stdin_guest_sources` связывает split reads с точными WriteStdin offsets без content-guessing. `0004-vuln-fuzz-user-pie-base.patch` фиксирует main PIE load base через MAP_FIXED_NOREPLACE; backend сверяет configured bias с фактическим mapping и отклоняет расхождение. `src/propagation.rs` добавляет precise byte-level mov/movabs/movzx/load/store propagation, known concrete bytes, cmp/test/setcc и signed/unsigned jcc predicates. Точный `xor reg,reg` обнуляет соответствующий alias, а адресно-связанные push/pop сохраняют и восстанавливают байты и symbolic boolean condition; неизвестные старшие байты запрещают вывод из widened test. Little-endian multi-byte values собираются через SMT-LIB concat; `select_condition_for_target` выбирает taken или inverted fallthrough condition по CFG edge. Unsupported ALU/vector/call effects очищают затронутое состояние с явным propagation loss, unknown bytes не подменяются нулями. Propagation regression suite покрывает spill/reload, little-endian condition, отрицательный ALU case, setcc через call/endbr64/push/pop, неизвестные старшие байты, инвалидацию записи, реальный qemu-user trace→SourceId→predicate→CFG target, optimized 8-byte composite predicate и concrete DSE reached. Два ignored теста с настоящим Z3 отдельно подтверждают composite и mutator-created stateful trigger. Шесть taint-тестов и backend matrix покрывают все источники, multi-process SourceId, overlap, out-of-scope, malformed/partial/overflow, host classification, split stdin offsets, builds, QEMU lifecycle и положительные user instruction/memory/input records.
- **Результат:** ограниченная трасса исследуемого процесса с источниками из Action[].
- **Файлы:** `qemu/plugins/trace.c`, `src/trace.rs`, `src/symbolic.rs`, `src/propagation.rs`, `tests/taint.rs`, `tests/propagation.rs`.
- **Зависимости:** VF-06, VF-08, VF-12. **P1, L, A+B.**
- **Приёмка:** SourceId связывает action/field/offset/length с байтами процесса; окно/инструкции/память ограничены; unsupported instructions и потеря taint видны. Библиотеки/ядро не попадают в symbolic scope MVP.
- **Проверка:** stdin/file/env/clock sources, overlap, unaligned read, unsupported operation, trace overflow и overhead.

<a id="vf-15"></a>
## VF-15 — Решать path constraints через Z3 и создавать ContextPatch

- **Статус:** принято локально; SMT-LIB bitvector predicates, отдельный solver process и ContextPatch реализованы; mock-process и настоящий Z3 4.13.3 тесты проходят. Real smoke подтвердил SAT с точной little-endian model и UNSAT для contradiction. `setrlimit(RLIMIT_AS)` ограничивает address space solver child (default 256 MiB); mock allocation failure и real Z3 под лимитом 8 MiB не выдаются за SAT, нулевой лимит отклоняется. Predicates поддерживают 1/2/4/8-byte little-endian constants/sources, eq/ne, signed/unsigned comparisons, and/invert и строгие widths. `Z3Solver` создаёт QF_BV input, ограничивает wall time и output, дренирует pipes и уничтожает/reaps process через ChildGuard. Sat/unsat/unknown/timeout/error различаются; модель обязана содержать каждый declared SourceId и значение точной ширины. `context_patch_from_model` отклоняет foreign SourceId/length и вызывает Contracts v2 `apply_context_patch` с новым ScenarioId. После composite integration найден и исправлен дефект: patches теперь изменяют ровно `offset..offset+length`, сохраняют остальные bytes и отклоняют overlapping SourceIds вместо последовательной замены всего поля. Отдельный Contracts regression проверяет disjoint byte patches и overlap. Пять обычных тестов и real-Z3 ignored test покрывают width/endian/sign, составные условия, model parsing 1/2/4/8 bytes, unsat/unknown/timeout/malformed, memory limit и round-trip/foreign patch.
- **Результат:** bitvector constraints для выбранного jcc, solver process и преобразование модели в TestCase.
- **Файлы:** `src/path_predicate.rs`, `src/solver.rs`, `src/context_patch.rs`, `tests/solver.rs`.
- **Зависимости:** VF-14. **P1, L, A.**
- **Приёмка:** width/endian/sign корректны; sat/unsat/unknown/timeout/unsupported различены; лимиты процесса и памяти; патч меняет только разрешённые SourceId. Solver не считается конкретным доказательством.
- **Проверка:** 1/2/4/8-byte cmp, составные условия, signed/unsigned, невозможное условие, timeout, чужой SourceId и round-trip патча.

<a id="vf-16"></a>
## VF-16 — Замкнуть DSE-кампанию с конкретной валидацией

- **Статус:** принято локально; solver→patch→candidate persistence→concrete validation→corpus orchestration реализован с mock/host-тестами и настоящим Z3 4.13.3; Linux-VM stateful trigger с production executor и checkpoint-сегментацией достигнут; campaign comparison и stateful `advance_clock` прошли; normalized repeat совпал; независимое ревью по решению владельца не требуется. Реальный qemu-user composite path уже проверен сквозным integration test: optimized trigger выдаёт один 64-bit cmp predicate с восемью byte-level SourceIds и точной константой, mock SAT model преобразуется в disjoint ContextPatch, настоящий qemu-user validator достигает target BlockId и `reached=true`. Mock заменяет только solver process; trace, propagation, CFG selection, patch, coverage и concrete execution настоящие. Отдельный ignored test повторяет тот же composite путь с настоящим Z3 4.13.3 и получает `reached=true` после concrete validation. `QemuUserExecutor` в `src/user_pipeline.rs` предоставляет production `ConcreteValidator`: fresh no-replace workspace на EpisodeId, общий runner, обязательное CoverageSnapshot прикрепление и optional trace. Integration test использует этот production validator, проверяет повторный EpisodeId rejection и zero timeout. `run_dse_attempt` проверяет target/source identities и SourceIds, отклоняет независимые конкретные условия, вызывает solver один раз и применяет только declared model. Sat запускает общий ConcreteValidator, перекрёстно проверяет patched ScenarioId/EpisodeId и засчитывает успех только по наблюдённому target BlockId в `source.step_id`, исключая ложный success по coverage другого процесса или действия. Sat-but-not-reached сохраняет validation, но `reached=false`; unsat не создаёт patch и не запускает VM. Исправлена Contracts v2 cross-validation non-sat attempts: patched ScenarioId запрещён без sat. `CampaignProgress` отдельно учитывает solver calls, sat/unsat/timeouts и solver time. `DseRecorder` фиксирует Candidate до ConcreteValidator и Completed после cross-validation; `StoreDseRecorder` сохраняет patched TestCase, `dse/<id>-candidate.json` и финальный `<id>.json`. Успешный validation входит в Corpus с ScenarioId→DseAttemptId provenance. Шесть DSE-тестов и budget test покрывают positive, sat-but-not-reached, чужой step coverage, unsat, independent condition, порядок candidate→validation→completed, store files и независимый solver budget.
- **Результат:** выбор цели → трасса → Z3 → ContextPatch → общий runner → corpus/finding.
- **Файлы:** `src/dse.rs`, `src/campaign.rs`, `src/user_pipeline.rs`, `tests/dse_campaign.rs`, `tests/propagation.rs`.
- **Зависимости:** VF-12, VF-14, VF-15. **P1, M, A+C+D.**
- **Приёмка:** DSE достигает контрольного составного триггера без встроенного ответа; достижение по наблюдённому BlockId; попытки/solver budget/unsupported журналируются; неудача не зацикливает кампанию.
- **Проверка:** sat-but-not-reached, unsat, timeout, stateful prefix, time/env patch и сравнение с обычными мутациями на том же бюджете.

<a id="vf-17"></a>
## VF-17 — Формировать доказательные аномалии и replay findings

- **Статус:** принято локально; controlled/DSE evidence builder, pair minimization, finding persistence и `replay --finding` реализованы с host-тестами; локальный Linux-VM controlled pair и `replay --finding` пройдены, независимый replay по решению владельца не требуется. Реальный qemu-user composite integration теперь строит DseValidatedTrigger по двум стабильным baseline и двум trigger episodes, сохраняет Finding/DseAttempt и успешно выполняет production `replay --finding`. Whole-field SourceId описывает minimal pair, тогда как DseAttempt сохраняет восемь byte-level SourceIds. Для user signatures игнорируются только transport PID/starttime в Process effects; target blocks, outcomes и остальные effects сравниваются. `build_controlled_finding` требует ровно один SourceId patch от baseline к trigger, идентичные VM/target, минимум два episode на стороне, стабильные normalized signatures и различие поведения. Target BlockId обязан присутствовать во всех trigger и отсутствовать в baseline; backend/cancelled episodes отклоняются. DSE level дополнительно требует reached attempt, matching target и validation EpisodeId. Score объясняется факторами и не является вердиктом вредоносности. `minimize_pair_with_oracle` удаляет общие действия, сохраняет spawn/source ActionIds, пересчитывает SourceId index и требует внешний concrete oracle. `RunStore` сохраняет `findings/<id>.json`. `replay --finding` загружает Finding/DseAttempt, выбирает trigger repeat, фиксирует префикс `action_index+1` и запрещает конфликтующие selectors/end-action; FindingId попадает в report JSON/Markdown. Пять тестов покрывают controlled pair, DSE identity, unstable/benign/extra sources, insufficient repeats и minimization.
- **Результат:** минимальные пары, уровни Finding, объяснимый score, `report.json/md`, `replay --finding`.
- **Файлы:** `src/analysis.rs`, `src/minimize.rs`, `src/report.rs`, `tests/findings.rs`.
- **Зависимости:** VF-13, VF-16. **P1, M, D+A.**
- **Приёмка:** уровни от static_hypothesis до dse_validated_trigger имеют проверяемые условия; controlled trigger требует включение/выключение минимальным изменением; replay восстанавливает префикс. Нет автоматического вердикта о вредоносности.
- **Проверка:** нестабильный результат, benign редкость, одинаковый stdout/разные эффекты, нехватка бюджета и независимый replay.

<a id="vf-18"></a>
## VF-18 — Интегрировать qemu-user и общую матрицу backend

- **Статус:** принято локально; qemu-user EpisodeBackend, process/file/env/stdin matrix и normalized user-mode coverage реализованы с настоящим `build/qemu/qemu-x86_64`; настоящий solver DSE и сравнение с qemu-system пройдены, а checkpoint/prefix replay по контракту остаётся system-only. Backend использует canonical QEMU/target paths, env_clear с binary-safe SetEnv, изолированный workspace, O_NOFOLLOW/canonical path checks и stdout/stderr capture с полным digest. Spawn/stdin/files работают через общий runner; system-only actions отклоняются до запуска. Timeout и cleanup выполняют kill/reap, сигналы и вывод нормализуются общими effects. Execution-only `-d exec` лог ограничен 64 MiB, строго разбирается и нормализуется через общий `CoverageSnapshot`. Load bias выводится из `/proc/<pid>/maps` и executable `PT_LOAD` без предположения о host `PF_X`; mappings снимаются, пока процесс жив. Неоднозначный/отсутствующий bias, invalid и overflow логи не считаются полным покрытием. Четыре теста на настоящем qemu-user покрывают binary stdin, environment, timeout, system-only action, path traversal, symlink escape, PIE/non-PIE со stripped/debug вариантами и invalid/overflow coverage. Общий versioned trace plugin дополнительно выдаёт positive instruction/memory/read(0)-range records во всех четырёх ELF-вариантах; fixed PIE base подтверждён post-run mapping. DSE на qemu-user с настоящим Z3 и сравнение system/user на общей PIE-фикстуре выполнены; совпали 16 normalized BlockIds и outcome/stdout на обоих seeds. Evaluation harness дополнительно сохраняет backend-neutral JSON/Markdown `RunReport` для каждого qemu-user episode, включая denominator, effects и partial/invalid limitations. Публичный `QemuUserExecutor` реализует production DSE `ConcreteValidator` и coverage/trace pipeline. `run --backend qemu-user`, `discover --backend qemu-user` и полный `replay --backend qemu-user` используют этот executor, отклоняют VM-only options и сохраняют episode/coverage/report/discovery через RunStore; настоящий CLI smoke на `/bin/cat` подтверждает binary stdin, observations, coverage и raw trace artifacts всех команд. Replay сравнивает target blocks/outcomes/effects/quality, исключая только transport PID и ASLR-dependent unmapped library VAs. Checkpoint/prefix replay остаётся system-only.
- **Результат:** быстрый ELF backend с общими CoverageSnapshot/CFG/DSE/report и обязательная CI-матрица.
- **Файлы:** `src/backend/qemu_user.rs`, `src/user_pipeline.rs`, `instrumentation/qemu-user/`, `tests/backend_matrix.rs`, CI.
- **Зависимости:** VF-06, VF-09, VF-16, VF-17. **P1, M, B+A+D.**
- **Приёмка:** на общей фикстуре нормализованные наблюдения совместимы; transport различия не меняют модель; system-only TestCase явно unsupported в user-mode. Ошибки QEMU не считаются целевыми.
- **Проверка:** PIE/non-PIE/stripped, file/stdin, partial/invalid, DSE trigger и сравнение system/user без смешивания несовместимых сценариев.

<a id="vf-19"></a>
## VF-19 — Провести эксперимент на VM-фикстурах и реальном CLI

- **Статус:** принято локально; зафиксированы протокол, повторяемое qemu-user сравнение mutations/+DSE и blackbox discovery `/usr/bin/basename` и `/usr/bin/sha256sum`; выполнено и VM сравнение на общем snapshot (16/50 против 31/50 с trigger на обоих seeds); повтор с теми же snapshot/TestCase/hashes также совпал по normalized episodes/reports/DSE attempts. `examples/evaluate.rs` использует настоящий qemu-user, общий runner/campaign/corpus, production QemuUserExecutor, настоящий Z3 и normalized CoverageSnapshot. Для каждого seed общий cap равен 16 episodes: mutation arm выполняет 16 attempts, +DSE резервирует traced seed и concrete validation и выполняет 14 attempts. Две независимые серии воспроизводят normalized outcomes/effects/coverage/reports. Mutations не нашли trigger и покрыли 20/21 blocks; +DSE покрыл 34/35, получил один SAT и достиг trigger с `concrete_target_reached` на обоих seeds. Candidate сохраняется до validation, completed attempt/validation — после; solver time и ограничения опубликованы. Реальный `sha256sum` дал один confirmed file hint, `basename` — отрицательный результат. Сырые результаты находятся в `experiments/compare/results/comparison-final`, `comparison-repeat`, `comparison-system-v2-final`, `comparison-system-v2-repeat` и `experiments/real-cli/results/`; итоговый анализ и ограничения — в `docs/EVALUATION.md`.

- **Результат:** зафиксированный протокол, сырые данные, сравнение context fuzzing и +DSE, разбор реального CLI.
- **Файлы:** `experiments/compare/`, `experiments/real-cli/`, `docs/EVALUATION.md`.
- **Зависимости:** VF-17, VF-18. **P1, M, D+все роли.**
- **Приёмка:** одинаковые snapshots/seeds/budgets; известные оракулы только для внешней проверки; метрики coverage/time-to-trigger/solver/replay/false positives; неуспешные попытки сохранены. Реальный CLI исследуется без встроенного ответа.
- **Проверка:** повтор выбранных серий, общий знаменатель покрытия, публикация отрицательного результата и ограничений.

<a id="vf-20"></a>
## VF-20 — Принять исследовательский MVP из чистой среды

- **Статус:** исследовательский MVP **принят локально 07.12.2026**. README, BUILD, SUPPORTED, EVALUATION и MVP_ACCEPTANCE отражают реально пройденные host/qemu-user/Linux-VM/Z3/DSE проверки и ограничения. Все десять критериев ROADMAP закрыты в согласованных границах. Владелец проекта разрешил приёмку без второго участника, сторонней чистой VM и независимых ревью A/B/C/D; эти проверки не выполнялись и не выдаются за выполненные. Исходники на момент проверки идентифицируются базовым Git SHA и content manifest.

- **Результат:** README/BUILD/SUPPORTED, команды run/discover/replay, запись приёмки на SHA всех компонентов.
- **Файлы:** `README.md`, `docs/BUILD.md`, `docs/SUPPORTED.md`, `docs/MVP_ACCEPTANCE.md`.
- **Зависимости:** VF-19 и транзитивно VF-01–18. **P1, M, D; локальная приёмка владельцем проекта.**
- **Приёмка:** выполнены все десять критериев ROADMAP; чистая сборка Rust/QEMU/agent/Z3, обязательные backend tests, stateful+DSE демонстрация, отрицательный пример, реальный CLI и replay. Нет открытых P0/P1.
- **Проверка:** разработчик выполняет инструкции из отдельной копии исходников без прежнего Cargo target и сохраняет команды, коды возврата, hashes и отчёты. По решению владельца второй участник на чистой изолированной VM не требуется; отсутствие независимой проверки явно указывается в акте.

## После MVP

Отдельные задачи создаются для network/IPC mutation, services и GUI, stateful protocols, DSE библиотек и ядра, других архитектур/OS, распределённых VM workers, production sandbox и долгих кампаний. Эти возможности не должны неявно считаться реализованными из-за наличия общих полей Contracts v2.

## Definition of Done

Задача закрывается после реализации, успешного и ошибочного теста, ревью, обновления документации и интеграции с реальным соседним модулем. Для текущего MVP владелец проекта разрешил внутреннее ревью одним разработчиком вместо независимых ролей; это ограничение фиксируется в приёмке. Синтетические снимки подходят для ранних unit tests, но не заменяют QEMU/VM приёмку. Изменение контракта требует миграции схемы или явного отказа читать старую версию.
