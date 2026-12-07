# Поддерживаемые возможности и ограничения

Эта матрица описывает фактическую реализацию accepted research MVP, а не целевую архитектуру. «Host-tested» не означает Linux-VM acceptance. MVP принят локально; независимая приёмка не проводилась по решению владельца проекта.

## ELF и CFG

- ELF64 little-endian x86-64 `ET_EXEC` и `ET_DYN` PIE с `PT_INTERP`; executable file-backed `PF_X PT_LOAD`.
- Stripped и sectionless файлы; overlapping/malformed ranges отклоняются. Символы/`main` — только подсказки.
- Recursive speculative CFG, direct flow, validated dynamic roots, deterministic AnalysisRevision и сравнение разных revisions на общем знаменателе.
- Неподтверждённые indirect targets и разборочные пробелы остаются unknown; полный произвольный CFG не гарантируется.

## Backend и наблюдения

| Возможность | qemu-system | qemu-user |
| --- | --- | --- |
| Common EpisodeRunner, binary stdin/env, files, argv/cwd | Реализовано | Реализовано и проверено на настоящем QEMU |
| Timeout/cleanup kill/reap | Реализовано | Проверено |
| Clock/checkpoint/snapshot | Реализовано через QMP/patches | Явно unsupported |
| Coverage | Execution plugin, CR3/mapping binding | `-d exec`, `/proc` + ELF PT_LOAD, PIE/non-PIE/stripped matrix |
| Main CLI | Доступен | `run`, `discover`, полный `replay` с coverage/optional trace; checkpoint/prefix replay unsupported |
| DSE end-to-end | Настоящий Z3 и system selective trace подтверждают composite/stateful BlockId; VM campaign и normalized reuse-repeat завершены | Настоящий Z3 4.13.3 composite и mutator-created stateful DSE с real concrete validation достигают BlockId |

Qemu-user переводит `/tmp/vf-work` paths в argv/cwd в отдельный workspace и нормализует host prefix обратно в captured stdout/stderr. Это не chroot и не security sandbox. Произвольные guest absolute paths вне профиля не виртуализируются; file/network syscall tracing не является полным. Host `/proc` executable permission не используется как guest `PF_X`.

ASLR-dependent unmapped library VAs и PID/mapping transport IDs могут различаться между episodes. Cross-episode replay сравнивает target BlockIds, outcomes, semantic effects, quality, overflow и error kinds, но не raw out-of-scope VAs или process starttime; исходные значения остаются в artifacts. Детерминированность заявляется только для конкретного normalized профиля, а не для всех сырых полей.

## Сценарии и кампании

- Strict Contracts v2, canonical ScenarioId, full/checkpoint replay, StateGraph lineage и normalized comparison реализованы.
- SnapshotId системного backend строится из VM-state и logical raw disk конкретного snapshot, их длин и VM-профиля. SHA физического qcow2/source image не входит в SnapshotId: exported контейнер с тем же состоянием сохраняет ID. Неизменность source image проверяется отдельно. Перед teardown run/discovery/replay сохраняют `episodes/<EpisodeId>/checkpoints.qcow2`; accelerated `--state` использует этот artifact и отклоняет его отсутствие до QEMU start.
- Детерминированный SplitMix64 mutation engine: bytes/argv/cwd/clock/action-chain mutations, no-op rejection и frozen checkpoint prefix. Один VM `advance_clock` ограничен 365 днями; промежуточные device timer ticks не выполняются, pending deadlines сохраняют относительные задержки.
- Corpus учитывает validated novelty, crashes/timeouts и canonical queue; wall/virtual/target/solver budgets разделены.
- Qemu-user mutation baseline выполнен реально. `InsertAction` создаёт второй процесс с отдельным stdin; stateful+DSE достигает `stateful-trigger-reached` без зашитого ответа. Mutator-created stateful Linux-VM цепочка с checkpoint и Z3 concrete validation достигает trigger; сценарий с `advance_clock` также прошёл. Локальный controlled finding replay подтверждён; независимый replay по решению владельца не требуется.

## Discovery и эффекты

- Stdin/file/env/cwd/clock/CLI probes ограничены бюджетом; Hint/Confirmed различаются, network/IPC unsupported явно видны.
- Настоящий qemu-user discovery выполнен для `basename` и `sha256sum`. Production fresh-Linux-VM discovery с coverage пройден; 19-probe `time_bomb` серия подтвердила clock interface, zero errors и full/accelerated replay. `env_file`: 23 probes с confirmed stdin absence/short/corrupt и zero errors; env/file hints не фабрикуются. Negative `benign_uncovered`: 17 probes, zero errors и ноль confirmed behavioral hints; все три VM серии имеют full/accelerated replay. Discovery принят локально; независимая приёмка по решению владельца не требуется.
- Эффекты атрибутируются PID+generation, имеют bounded prefix/full digest и явные unsupported потери. Runner добавляет process/exit/signal.
- Нет полноценного низкоуровневого VM file/network effect tracing; скрытые эффекты нельзя считать отсутствующими только из-за одинакового stdout.

## Trace, solver и DSE

- Versioned selective trace ABI 1.0 и QEMU system/user plugin собираются; parser различает complete/partial/invalid и overflow. System и user profiles содержат read(0) input ranges с фактическим CR3. System plugin фиксирует syscall entry и первый user-mode TB после возврата (CPL3), а `stdin_guest_sources`/`stdin_guest_sources_for_process` фильтруют CR3 и восстанавливают точные split SourceId offsets без сопоставления содержимого.
- Host SourceId/taint поддерживает stdin/file/env/clock, overlap и unaligned memory reads с точными offsets. Инструкции классифицируются host Capstone, потому что pinned QEMU собран без Capstone. Precise propagation ограничен mov/movabs/movzx/load/store/cmp/test/setcc/jcc, точным `xor reg,reg` и адресно-связанным push/pop сохранением регистров; CFG taken/fallthrough selection работает. Неизвестные старшие байты не считаются нулевыми. Unsupported ALU/vector/call effects дают явные propagation losses, полный instruction-level engine не заявляется.
- Реальные QEMU smoke подтверждают system lifecycle и положительные qemu-user instruction/memory/input records для PIE/non-PIE × stripped/debug. Main PIE base фиксируется pinned `MAP_FIXED_NOREPLACE` patch и сверяется с mapping; optimized composite и stateful DSE triggers подтверждены реальными qemu-user запусками.
- SMT-LIB QF_BV, ширины/endian/sign, отдельный solver process, timeout/output/address-space limits и ContextPatch реализованы. Настоящий Z3 4.13.3 SAT/UNSAT и memory-limit tests проходят вместе с mock-process regressions.
- DSE orchestration сохраняет candidate до concrete validation и засчитывает success только по наблюдённому BlockId в `source.step_id`, не принимая coverage другого процесса или действия. Публичный `QemuUserExecutor` реализует production `ConcreteValidator` со свежим EpisodeId workspace, coverage и trace. Optimized composite `trigger` проходит полный путь trace→8-byte predicate→настоящий Z3→ContextPatch→real qemu-user validation с `reached=true`. Отдельный stateful тест начинает с mutator-created второго процесса, получает `next` от Z3 и подтверждает целевой BlockId и stdout во втором запуске. `QemuSystemExecutor` дополнительно проверяет initial SnapshotId, использует `norandmaps` для фиксированного PIE trace window и разделяет stateful сценарий по checkpoint: каждый VM-сегмент имеет однозначный process/CR3 coverage. Linux-VM stateful+DSE достиг `next` и целевого BlockId; campaign comparison и normalized repeat совпали.
- System-mode DSE связывает guest stdin buffer с SourceId через syscall registers и CR3, не через content matching. Partial trace с явными `trace_io` допускается только без overflow; ошибки сохраняются в `unsupported_operations`, а solver SAT сам по себе не является доказательством. Несколько одинаковых процессов в одном coverage stream остаются неоднозначными и требуют checkpoint-сегментации.

## Findings и отчёты

- Controlled/DSE evidence rules, pair minimization через внешний oracle, versioned store, JSON/Markdown reports и `replay --finding` реализованы.
- Редкость сама по себе не создаёт сильное заключение. Backend errors, invalid coverage и solver SAT без concrete reach не считаются доказательством.
- Linux-VM controlled pair и полный `replay --finding` проходят; ручной false-positive разбор завершён. Findings приняты локально; независимый replay по решению владельца не требуется.

## Безопасность и область исследования

Проект предназначен для изолированной исследовательской VM. Qemu-user process execution происходит на host и не обеспечивает защиту от вредоносной цели. Store использует no-replace atomic artifacts и restrictive files, но это не заменяет изоляцию учётной записи, VM и сети. Другие архитектуры/OS, GUI/services, распределённые workers и production sandbox не входят в текущую поддержку.
