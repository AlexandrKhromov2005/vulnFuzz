# vulnFuzz

Исследовательский прототип blackbox-фаззинга Linux x86-64 ELF и VM-сценариев с обратной связью по покрытию. Проект строит цепочки действий и snapshots, нормализует поведение и coverage, мутирует контекст и содержит компоненты selective trace, DSE и доказательных findings.

**Текущий статус: исследовательский MVP принят локально.** Host/unit/integration tests, настоящие qemu-user и Linux-VM stateful+DSE проверки проходят, VM campaign comparison завершено с приростом +DSE, его normalized repeat совпал, полный env/file/time/negative VM discovery завершён с сохранёнными отчётами и replay. Владелец проекта 7 декабря 2026 разрешил приёмку без стороннего проверяющего и независимых ревью A/B/C/D; это не обозначает независимо воспроизведённый результат. Точные границы перечислены в [docs/SUPPORTED.md](docs/SUPPORTED.md) и [docs/MVP_ACCEPTANCE.md](docs/MVP_ACCEPTANCE.md).

## Быстрый локальный запуск

```sh
cargo build --locked --bins
scripts/build-fixtures.sh target/fixtures
target/debug/vulnFuzz target/fixtures/bin/non-pie/trigger
cargo test --locked
```

Inspection CLI печатает ELF entry, executable `PT_LOAD`, дизассемблирование и необязательную подсказку `main`. Символы и section table не требуются.

Быстрый реальный qemu-user эксперимент:

```sh
scripts/build-qemu.sh
experiments/compare/run.sh \
  build/qemu/qemu-x86_64 \
  target/fixtures/bin/non-pie/trigger \
  target/evaluation-compare
experiments/real-cli/run.sh \
  build/qemu/qemu-x86_64 /usr/bin/sha256sum target/evaluation-cli
```

Оба wrapper отказываются перезаписывать output directory. Compare запускает mutations и +DSE с настоящим Z3 при его наличии; real-cli выполняет discovery. Это не заменяет завершённую Linux-VM кампанию. Сохранённые результаты и протокол описаны в [docs/EVALUATION.md](docs/EVALUATION.md).

## Основной qemu-system CLI

Бинарь `target/debug/vulnFuzz` поддерживает `run`, `discover`, `replay` и однофайловый inspection mode. `run`, `discover` и `replay` поддерживают `qemu-system` и `qemu-user`. Qemu-user replay выполняет только полный сценарий без checkpoint state или сокращённого prefix. Qemu-user discovery доступен и в production CLI, и в evaluation harness, а backend-neutral replay primitives — в library tests.

Для быстрого qemu-user run используются те же согласованные Contracts, но не нужны kernel/initramfs/image:

```sh
target/debug/vulnFuzz run \
  --backend qemu-user \
  --scenario /path/to/scenario.json \
  --analysis /path/to/analysis.json \
  --manifest /path/to/campaign-manifest.json \
  --episode-id episode-0000000000000001 \
  --run-dir /path/to/new-run \
  --qemu build/qemu/qemu-x86_64 \
  --target-elf /path/to/target-on-host \
  --trace-plugin /path/to/trace.so \
  --timeout-ms 30000
```

`--trace-plugin` необязателен. Coverage собирается в обоих случаях; raw trace сохраняется в `user-workspaces/<EpisodeId>/`. VM-only options (`--kernel`, `--image`, `--coverage-plugin` и другие) явно отклоняются в user mode. Scenario/analysis сохраняются до запуска, а episode/coverage/report — через общий `RunStore`.

Для user discovery в существующем run store:

```sh
target/debug/vulnFuzz discover \
  --backend qemu-user \
  --scenario /path/to/scenario.json \
  --analysis /path/to/analysis.json \
  --episode-id episode-0000000000000100 \
  --max-probes 48 \
  --run-dir /path/to/existing-run \
  --qemu build/qemu/qemu-x86_64 \
  --target-elf /path/to/target-on-host \
  --trace-plugin /path/to/trace.so \
  --timeout-ms 30000
```

Каждый probe сохраняется как отдельный episode с новым workspace; `discovery.json` содержит observations, hints, errors и фактическое число probes.

Для VM нужны собственные читаемые Linux kernel, initramfs с vulnFuzz agent, qcow2 image и согласованные Contracts v2 JSON. Файлы в `docs/contracts/examples/` демонстрируют схему с искусственными IDs: их нельзя без изменения использовать как реальную VM-конфигурацию. `ScenarioId`, `AnalysisRevision`, image/snapshot/binary IDs и manifest hashes должны соответствовать фактическим входам.

Шаблон первого запуска:

```sh
target/debug/vulnFuzz run \
  --scenario /path/to/scenario.json \
  --analysis /path/to/analysis.json \
  --manifest /path/to/campaign-manifest.json \
  --episode-id episode-0000000000000001 \
  --run-dir /path/to/new-run \
  --qemu build/qemu/qemu-system-x86_64 \
  --qemu-img build/qemu/qemu-img \
  --kernel /path/to/readable/vmlinuz \
  --initramfs /path/to/fixtures.cpio \
  --image /path/to/base.qcow2 \
  --coverage-plugin /path/to/coverage.so \
  --target-elf /path/to/target-on-host \
  --rtc-base 2033-05-18T03:33:20 \
  --timeout-ms 30000
```

`--run-dir` должен быть новым. Store сохраняет scenario/analysis до VM start, затем episode, coverage и `report.json`/`report.md`. Отсутствие plugin допустимо, но тогда не создаётся положительное coverage.

Discovery выполняется в существующем run store; EpisodeId должен начинать неиспользованный диапазон:

```sh
target/debug/vulnFuzz discover \
  --scenario /path/to/scenario.json \
  --analysis /path/to/analysis.json \
  --episode-id episode-0000000000000100 \
  --max-probes 48 \
  --run-dir /path/to/existing-run \
  --qemu build/qemu/qemu-system-x86_64 \
  --qemu-img build/qemu/qemu-img \
  --kernel /path/to/readable/vmlinuz \
  --initramfs /path/to/fixtures.cpio \
  --image /path/to/base.qcow2 \
  --coverage-plugin /path/to/coverage.so \
  --target-elf /path/to/target-on-host \
  --rtc-base 2033-05-18T03:33:20 \
  --timeout-ms 30000
```

Полный replay episode:

```sh
target/debug/vulnFuzz replay \
  --episode-id episode-0000000000000001 \
  --replay-episode-id episode-0000000000000200 \
  --analysis /path/to/analysis.json \
  --run-dir /path/to/existing-run \
  --qemu build/qemu/qemu-system-x86_64 \
  --qemu-img build/qemu/qemu-img \
  --kernel /path/to/readable/vmlinuz \
  --initramfs /path/to/fixtures.cpio \
  --image /path/to/base.qcow2 \
  --coverage-plugin /path/to/coverage.so \
  --target-elf /path/to/target-on-host \
  --rtc-base 2033-05-18T03:33:20 \
  --timeout-ms 30000
```

`--end-action N` ограничивает system replay префиксом, `--state STATE_ID` выбирает ускоренный checkpoint prefix. `replay --finding sha256:...` загружает trigger episode и сам фиксирует префикс; конфликтующие `--episode-id`, `--state` и `--end-action` отклоняются. Replay mismatch приводит к ненулевому коду возврата.

Полный qemu-user replay:

```sh
target/debug/vulnFuzz replay \
  --backend qemu-user \
  --episode-id episode-0000000000000001 \
  --replay-episode-id episode-0000000000000200 \
  --analysis /path/to/analysis.json \
  --run-dir /path/to/existing-run \
  --qemu build/qemu/qemu-x86_64 \
  --target-elf /path/to/target-on-host \
  --trace-plugin /path/to/trace.so \
  --timeout-ms 30000
```

User replay повторно выполняет весь TestCase в свежем workspace. При сравнении игнорируются только transport PID и ASLR-dependent unmapped library VAs; target blocks, outcomes, normalized output/effects, quality и errors сравниваются. Checkpoint/prefix replay требует qemu-system.

## Сборка и исследование

- [docs/BUILD.md](docs/BUILD.md) — зависимости, pinned QEMU, plugins, agent, fixtures и тесты.
- [docs/CONTRACTS.md](docs/CONTRACTS.md) — версионированные модели и identity rules.
- [docs/DETERMINISM.md](docs/DETERMINISM.md) — детерминированный VM-профиль и ограничения replay.
- [docs/FIXTURES.md](docs/FIXTURES.md) — контрольные программы и внешние оракулы.
- [docs/BACKLOG.md](docs/BACKLOG.md) — состояние VF-01–VF-20 и невыполненные критерии.

Инструмент сообщает о наблюдаемых фактах и кандидатах на аномалии; он не выдаёт автоматический вердикт о вредоносности. Не запускайте недоверенное ПО на host через qemu-user вне отдельной изолированной среды: workspace checks не являются production sandbox.
