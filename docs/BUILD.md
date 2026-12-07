# Сборка и проверка

## Среда

Поддерживаемая платформа разработки — Linux x86-64. Нужны:

- Rust toolchain с Cargo; текущая проверка выполнена на `rustc/cargo 1.97.1`, edition 2024;
- Git, C compiler, Make, Ninja, Python 3, `pkg-config`;
- заголовки/библиотеки GLib 2.0 и стандартные зависимости сборки QEMU;
- `strip`, `nm`, `readelf`, `objdump` для fixtures;
- BusyBox и `cpio` для initramfs;
- Z3 на `PATH` для настоящего solver acceptance; в текущей среде проверен Z3 4.13.3.

Не используйте `sudo` для обхода прав на `/boot`. Передайте собственный читаемый kernel через `--kernel` или `VF_TEST_KERNEL`.

## Rust

```sh
cargo build --locked --bins
cargo test --locked
cargo clippy --locked --all-targets
cargo fmt --all -- --check
git diff --check
```

Lockfile обязателен. Clippy в текущем дереве завершается успешно, но сохраняются предупреждения naming/collapsible-if; отсутствие ошибок не означает warning-free сборку.

## Pinned QEMU

`qemu/source.lock` фиксирует upstream QEMU `v9.2.1`, commit `cac3fb4414778eab741a5e58ca0a30f1edc9528a`.

```sh
scripts/build-qemu.sh
```

Скрипт клонирует/fetches только зафиксированный источник, проверяет origin/HEAD, инициализирует SeaBIOS/iPXE, последовательно проверяет и применяет зависимые патчи из `qemu/patches/series` и собирает `x86_64-softmmu` и `x86_64-linux-user`. Он отказывается перезаписывать неизвестные локальные изменения. Результаты: `build/qemu/qemu-system-x86_64`, `qemu-x86_64`, `qemu-img`, `provenance.txt`.

Переменные `QEMU_SOURCE_DIR`, `QEMU_BUILD_DIR`, `QEMU_JOBS` позволяют изменить каталоги и parallelism. Сетевая загрузка требуется только при отсутствии нужных исходников/submodules.

## Coverage и trace plugins

После получения pinned QEMU source:

```sh
scripts/build-coverage-plugin.sh build/plugins/coverage.so
scripts/build-trace-plugin.sh build/plugins/trace.so
```

Оба скрипта используют `-Wall -Wextra -Werror`, reproducibility locale/epoch и отказываются перезаписывать файл. Plugin ABI несовместим с другими QEMU builds без повторной проверки. Trace lifecycle smoke входит в обычный тестовый набор; полноценный selective Linux-VM trace дополнительно проверяется отдельным `system_dse` тестом ниже и не заменяется smoke.

## Agent, BusyBox и fixtures

```sh
cargo build --locked --bin vuln-fuzz-agent
scripts/build-agent-initramfs.sh \
  target/debug/vuln-fuzz-agent /usr/bin/busybox \
  build/agent.cpio
scripts/build-fixtures.sh target/fixtures
python3 tests/oracles/check_fixtures.py target/fixtures
```

Для общего VM initramfs:

```sh
scripts/build-fixtures.sh target/fixtures-vm \
  --agent target/debug/vuln-fuzz-agent \
  --busybox /usr/bin/busybox
```

Результат `target/fixtures-vm/vm/fixtures.cpio` содержит agent, BusyBox и PIE fixtures, но не их оракулы. Профиль создаёт обе разрешённые рабочие директории `/tmp/vf-work` и `/tmp/vf-work/cwd` для differential cwd probes. Скрипты отказываются перезаписывать результаты. Побайтовая воспроизводимость fixtures проверена в одной toolchain-среде и не обещается между разными компиляторами.

## VM acceptance тесты

Обычный `cargo test --locked` не запускает ignored VM tests. При наличии всех входов:

```sh
scripts/test-fixtures-vm.sh --kernel /path/to/readable/vmlinuz
cargo test --locked --test agent_qemu -- --ignored --nocapture
cargo test --locked --test build_fixtures \
  initramfs_contains_fixtures_but_not_their_oracles -- --ignored --nocapture
```

`agent_qemu` содержит и snapshot identity smoke, которому не нужен kernel; запуск всего ignored набора без `VF_TEST_KERNEL` оставит kernel-dependent тесты ignored. Для отдельного snapshot теста:

```sh
cargo test --locked --test agent_qemu \
  qemu_snapshot_identity_survives_later_checkpoints_and_replay_tags \
  -- --ignored --nocapture
```

Для настоящего Z3, composite DSE и mutator-created stateful DSE:

```sh
cargo test --locked --test solver \
  real_z3_solves_sat_and_unsat_bitvector_conditions -- --ignored --nocapture
cargo test --locked --test propagation \
  real_z3_composite_dse_reaches_target_with_real_concrete_validation \
  -- --ignored --nocapture
cargo test --locked --test propagation \
  mutator_created_second_process_reaches_stateful_trigger_through_real_dse \
  -- --ignored --nocapture
```

Linux-VM stateful+DSE с checkpoint-сегментацией и `advance_clock` проверяется отдельно. Clock regression дополнительно пересекает порог `time_bomb` однодневным сдвигом и проверяет отказ многолетнего сдвига:

```sh
VF_TEST_KERNEL=/path/to/readable/vmlinuz \
cargo test --locked --test system_dse \
  linux_vm_mutator_created_stateful_trigger_is_reached_through_real_dse \
  -- --ignored --nocapture --test-threads=1
VF_TEST_KERNEL=/path/to/readable/vmlinuz \
cargo test --locked --test agent_qemu \
  qemu_large_advance_clock_allows_a_following_spawn \
  -- --ignored --nocapture --test-threads=1
```

Для 100 полных restore/teardown циклов используется один exported snapshot и 100 независимых QEMU processes:

```sh
VF_TEST_KERNEL=/path/to/readable/vmlinuz \
VF_TEST_VM_CYCLES=100 \
cargo test --locked --test agent_qemu \
  qemu_vm_restores_an_exported_snapshot_in_a_new_process_and_cleans_up \
  -- --ignored --nocapture --test-threads=1
```

Production Linux-VM `run→replay` с bootstrap SnapshotId, coverage plugin и snapshot-bearing qcow2:

```sh
VF_TEST_KERNEL=/path/to/readable/vmlinuz \
cargo test --locked --test cli_smoke \
  linux_vm_production_run_discover_and_replay_cli \
  -- --ignored --nocapture --test-threads=1
```

VM tests требуют pinned QEMU, подходящий initramfs и права на создание процессов/файлов. Полный discovery сохраняет snapshot-bearing qcow2 на каждый probe; при маленьком tmpfs `/tmp` задайте `TMPDIR=/path/on/disk/with/free/space`, чтобы VM-state export не завершался `No space left on device`. В текущей локальной приёмке использовался читаемый kernel `/home/alex/.local/share/vulnFuzz/vmlinuz`, задаваемый через `VF_TEST_KERNEL`; недоступные `/boot/vmlinuz-*` не подставлялись. См. [MVP_ACCEPTANCE.md](MVP_ACCEPTANCE.md).

## Эксперименты

```sh
scripts/build-fixtures.sh target/vf19-fixtures
experiments/compare/run.sh build/qemu/qemu-x86_64 \
  target/vf19-fixtures/bin/non-pie/trigger target/compare
experiments/real-cli/run.sh build/qemu/qemu-x86_64 \
  /usr/bin/sha256sum target/real-cli
```

Для Linux-VM сравнения на общем exported snapshot и controlled finding replay:

```sh
experiments/compare/run_system.sh /path/to/readable/vmlinuz target/compare-system
experiments/compare/run_system.sh /path/to/readable/vmlinuz target/compare-system-repeat target/compare-system
experiments/compare/run_system_finding.sh /path/to/readable/vmlinuz target/compare-system
```

Wrapper получает Cargo target directory через `cargo metadata`, использует короткие Unix socket paths и сохраняет hashes входов/результатов. Третий аргумент repeat передаёт прежнюю серию: повтор использует её snapshot, baseline TestCase и initramfs/agent, а не создаёт новые входы; несовпадение hashes отклоняется до QEMU start. Для повтора двух уже созданных серий используйте `experiments/compare/check_repeat.py FIRST SECOND`. Команды и нормализация метрик подробно описаны в [EVALUATION.md](EVALUATION.md).
