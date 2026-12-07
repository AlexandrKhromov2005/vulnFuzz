# Приёмка исследовательского MVP

Дата локальной приёмки: **7 декабря 2026**.

**Итог: исследовательский MVP ПРИНЯТ ЛОКАЛЬНО.** Все десять критериев ROADMAP закрыты в согласованных границах; открытых P0/P1 не остаётся. Владелец проекта разрешил финальную приёмку без стороннего проверяющего, чистой изолированной VM и независимых ревью A/B/C/D. Эти внешние проверки не выполнялись: результат не называется независимо воспроизведённым.

## Идентичность проверенных входов

- Базовый Git HEAD перед локальной приёмкой: `f4e972dc01c9e2ace95472ed1d5bf2cb587f1e61`. Проверка выполнялась в рабочем дереве до его последующей фиксации; build/test inputs однозначно определяются content manifest ниже.
- Content manifest 122 build/test-файлов: `experiments/acceptance/mvp-local/source-content.sha256`.
- SHA-256 manifest: `9c5ead36c45a711848424c2f20957ba8b7557f97a23fb6c3b6c48521def27389`. Manifest включает код, тесты, fixtures, scripts, QEMU patches/plugins и experiment sources; документы, generated results и сам acceptance manifest в него не входят.
- Pinned QEMU source: `cac3fb4414778eab741a5e58ca0a30f1edc9528a`.
- Финальный `qemu-system-x86_64` SHA-256: `ad473ada85d838656384d2b186a80931ba65cde2bf288c4c21727c28dce29092`.
- Финальный `qemu-x86_64` SHA-256: `8f8064067475b5635f45c417966e4e5760cc8f8417c93addc62261a80cf8e7a4`.
- `qemu-img` SHA-256: `bbcbaa0b81815da06e26c6140f6689bf7cafc80e391218bce05fdc85ddef24e3`.
- Linux kernel SHA-256: `44176fa9222662899890b99c7d4b6a31a07acd430b4f68520e96c326c0631204`.
- Проверенный solver: Z3 4.13.3.

## Локальная проверка из отдельной копии

Исходники скопированы без `.git`, прежнего Cargo target, build outputs и experiment results. Для pinned QEMU binaries/source использовались явно зафиксированные локальные зависимости; это проверка чистой пересборки Rust-кода, а не новая ОС или независимая VM.

```sh
CARGO_TARGET_DIR=/home/alex/projects/vulnFuzz/build/mvp-local-acceptance-20261207/target \
  cargo test --locked
CARGO_TARGET_DIR=/home/alex/projects/vulnFuzz/build/mvp-local-acceptance-20261207/target \
  cargo clippy --locked --all-targets
cargo fmt --all -- --check
```

Все команды завершились с exit code 0; тесты дали 0 failures, Clippy сохранил известные naming/collapsible-if warnings. Полный вывод: `experiments/acceptance/mvp-local/rust-checks.log`, SHA-256 `814e553e9b61d6ad1b7f4d1143c2015baf6fd8dea850c903b13432798ea80918`.

На исходном рабочем дереве также успешно выполнены `git diff --check`, `scripts/build-qemu.sh` и `third_party/qemu/scripts/checkpatch.pl --no-tree --no-signoff qemu/patches/0002-vuln-fuzz-virtual-clock.patch`. Точные команды остальных проверок приведены в [BUILD.md](BUILD.md).

## Выполненные технические проверки

- Backend matrix: настоящий qemu-user, binary stdin/file/env, argv/cwd mapping, timeout/reap, path protections, PIE/non-PIE × stripped/debug, invalid/overflow logs.
- Production qemu-user CLI smoke: `run→discover→full replay` на `/bin/cat` с observations, coverage, reports/discovery и raw trace artifacts.
- Coverage/trace plugin builds, QEMU trace lifecycle и snapshot identity QMP smoke: cp1→cp2→restore cp1 и replay с новым tag.
- Ignored initramfs acceptance: fixtures присутствуют, их оракулы отсутствуют.
- Настоящий Z3 SAT/UNSAT и memory-limit tests; composite DSE с production qemu-user validator достигает target BlockId.
- Linux-VM fixtures, mapping exec/unload, двухпутный coverage, guest agent, partial-after-KILL, PID reuse, snapshot identity и полный restore lifecycle. Серия из 100 полных restore/teardown циклов завершилась успешно за 7580.17 с.
- Production Linux-VM `run`, `discovery`, полный и accelerated checkpoint replay со snapshot-bearing artifacts, initial SnapshotId и coverage plugin.
- Mutator-created stateful+DSE на qemu-user и Linux VM: system trace связывает stdin по CR3, Z3 находит `next`, checkpoint-сегментированная валидация достигает BlockId второго process step и наблюдает `stateful-trigger-reached`. Trace имеет явный `Partial/trace_io`, 309 records и 4 input records.
- Clock regression: однодневный threshold crossing, следующий spawn и быстрый отказ 14-летнего delta на финальной QEMU-сборке.
- Qemu-user mutations/+DSE comparison и repeat совпали по normalized метрикам. Linux-VM серия на общем snapshot: mutations 16/50 без trigger, +DSE 31/50 с SAT и trigger на обоих seeds; executor failures 0. Общий PIE system/user baseline совпал по 16 BlockIds на каждом seed. VM reuse-repeat совпал по normalized episodes/reports/DSE attempts.

Полные campaign серии после последней пересборки QEMU не повторялись. Их доказательства относятся к hashes в сохранённых `inputs.json`/`results.sha256`; на финальной сборке отдельно повторены ключевой Linux-VM stateful+DSE и clock regression. Это ограничение не скрывается и не подменяется утверждением о полном rerun.

## Внутреннее ревью

Ревью выполнено разработчиком и не выдаётся за независимые роли A/B/C/D. Исправлены: syscall return на границе TB; CR3/ASLR reuse; неоднозначный coverage одинаковых процессов через checkpoint-сегментацию; гонка `/proc` mappings; Unix socket path length; повторная запись scenario; относительные QEMU paths; учёт runner timeout; обязательный reuse snapshot/TestCase/hashes; tmpfs overflow; последовательное применение зависимых QEMU patches; large-clock storm и лимит 365 дней; ложные hints из AgentError/invalid coverage; late stdin short write; replay diagnostics; сохранение первой transport error; раздельные process/socket/wall budgets; host-clock process deadline; запрет coverage observe для failed scenarios.

Partial trace и ambiguous mappings отклоняются или требуют явной сегментации. Backend failures не классифицируются как поведение цели, solver SAT без concrete reach не считается успехом, invalid coverage не создаёт novelty.

## Десять критериев ROADMAP

| № | Статус | Подтверждение |
| --- | --- | --- |
| 1 | Выполнено локально | Отдельная копия без прежнего Cargo target прошла Rust tests/Clippy/fmt; pinned QEMU, plugins, agent и настоящий Z3 проверены штатными командами. |
| 2 | Выполнено локально | Host replay, qemu-user repeat, production Linux-VM full/accelerated replay и normalized VM campaign repeat работают. ASLR/transport нормализация и границы профиля документированы. |
| 3 | Выполнено локально | ASLR/exec/unload/PID-reuse mapping tests прошли; общий PIE system↔user baseline совпал по 16 BlockIds и outcome/stdout на обоих seeds. |
| 4 | Выполнено локально | `time_bomb`: 19 probes, confirmed clock; `env_file`: 23 probes, confirmed stdin absence/short/corrupt; negative: 17 probes, ноль confirmed behavioral hints. Во всех сериях zero errors и успешный replay. |
| 5 | Выполнено локально | Mutator-created stateful цепочка с checkpoint, вторым процессом и часами достигнута на qemu-user и Linux VM. |
| 6 | Выполнено локально | Настоящий Z3 composite/stateful DSE достигает concrete BlockId; VM campaign 16/50 mutations против 31/50 +DSE и normalized repeat сохранены. |
| 7 | Выполнено локально | Qemu-user и Linux-VM controlled pairs сохранены как DseValidatedTrigger; полный `replay --finding` проверил replay episode. |
| 8 | Выполнено локально | Negative fixtures, unsupported/error reporting и invalid coverage tests проходят; benign VM run не получил confirmed behavioral hints, ручной false-positive разбор завершён. |
| 9 | Выполнено локально | Qemu-user и Linux-VM comparisons/repeats, два реальных CLI, env/file/time/negative discovery и отчёты завершены. |
| 10 | Выполнено локально | Открытых P0/P1 нет. Владелец заменил приёмку вторым участником локальной content-hash приёмкой; отсутствие независимой проверки явно зафиксировано. |

## Канонические результаты

- Campaign/repeat: `experiments/compare/results/comparison-system-v2-final/` и `comparison-system-v2-repeat/`.
- `experiments/compare/results/discovery-time-bomb-v5.json`, SHA-256 `ac6b8a5ba6ddd8124784c02306b4ebd1d2506e3204417a0f3f69710d188ca54e`.
- `experiments/compare/results/discovery-env-file.json`, SHA-256 `bd9743a1b6a8fed9366f7491adefd0d41c9e6743bb6e3682c8b45994afd4d645`.
- `experiments/compare/results/discovery-benign-uncovered.json`, SHA-256 `d9b4e28700e24da38988b80e4c3bb783897e4c903a7241fa4a5129a06e709433`.

Файлы `*-pre-fix.json`, `discovery-time-bomb-v2.json` и `discovery-env-file-transport-error.json` содержат промежуточные infrastructure-error hints и не являются итоговыми доказательствами.

## Принятые ограничения и дальнейшая работа

- Полный ALU/vector taint propagation не реализован; accepted engine ограничен precise mov/load/store/cmp/test/setcc/jcc, точным xor и register push/pop с явными propagation losses.
- Полного низкоуровневого VM file/network effect tracing нет; network/IPC остаются unsupported, скрытые эффекты нельзя считать отсутствующими только по stdout.
- Детерминизм заявляется для normalized наблюдений конкретного VM-профиля, не для побайтовых transport/ASLR полей или произвольных устройств и внешних событий.
- Checkpoint/prefix replay доступен только в qemu-system; qemu-user выполняет полный replay.
- Малые controlled campaign budgets не являются статистическим доказательством общего превосходства DSE.
- Сторонняя чистая среда и независимые ревью не проводились. По решению владельца это не блокирует локальную приёмку, но остаётся ограничением силы доказательства.

Эти возможности и проверки относятся к дальнейшему развитию и не должны неявно считаться реализованными из-за локального принятия MVP.
