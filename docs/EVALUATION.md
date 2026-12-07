# Экспериментальная оценка VF-19

## Статус и допустимые выводы

Выполнены воспроизводимое **qemu-user сравнение context mutations и +DSE** и blackbox discovery двух реальных CLI. В +DSE arm настоящий Z3 4.13.3 дважды достиг concrete target на обоих seeds, тогда как mutation-only arm триггер не нашёл. Отдельный mutator-created stateful тест подтверждает второй процесс, `next` от Z3, target BlockId и `stateful-trigger-reached`. Дополнительно выполнено Linux-VM сравнение на одном exported initial snapshot: mutations 16/50 блоков без trigger, +DSE 31/50 с одним SAT и concrete trigger на каждом seed при общем cap 4 episodes. Повтор VM-серии с теми же snapshot/TestCase/hashes завершён и полностью совпал по normalized метрикам; результат ограничен данной ELF-фикстурой и малым бюджетом. Документ не заявляет универсальную эффективность DSE, общую VM time-to-trigger или частоту ложных срабатываний findings; конкретный controlled finding replay проверен отдельно.

Сырые `TestCase`, `EpisodeResult`, JSON/Markdown `RunReport`, failure records и discovery observations сохранены. Нулевой результат и unsupported probes не удаляются из данных. Evaluation example использует production `QemuUserBackend`, общий runner, `DynamicCfg`, campaign/corpus и `CoverageSnapshot`; он не создаёт синтетические coverage или solver results.

## Зафиксированный протокол

- QEMU: `build/qemu/qemu-x86_64`, SHA-256 `3f1b5a5d374104aebcd172375eae00fc25d870a57712a14a6f5fcfeee6da5cf1`.
- Контрольная цель: stripped non-PIE `tests/fixtures/trigger.c`, собранная штатным `scripts/build-fixtures.sh`; SHA-256 `4b5979d0ff5cac82af038dbef0c201a61c91ad2816412815e763b4ea72e94d7c`.
- Общая AnalysisRevision: `2dcd108d55a1c3fe27e288304f1f27ba607fac6fa0a03922e22d0ca829564808`; общий знаменатель — 51 static/dynamic block одной модели.
- Seeds: 0 и 1. Общий cap — 16 episodes/target executions на arm. Mutation arm выполняет до 16 attempts. +DSE arm резервирует один traced seed и одну concrete validation, поэтому выполняет до 14 mutation attempts и один solver call. Wall budget campaign — 120000 ms; solver time измеряется отдельно. Виртуальный лимит не ограничивает генерацию clock mutations, но такие действия явно unsupported в qemu-user.
- Каждый episode получает новый процесс и новый workspace. VM snapshots для qemu-user неприменимы; это **не эквивалент** протоколу одинаковых VM snapshots.
- Мутатор и corpus не получают известный ответ. Внешний oracle ищет `trigger-reached` в сохранённом stdout только после episode для time-to-trigger. Файловый эффект и полный вывод остаются в сырых данных.
- Повтор сравнивается `experiments/compare/check_repeat.py`. Из сравнения исключены wall/solver time, ASLR-dependent unmapped guest VAs и transport PID/mapping identity; целевые BlockIds, outcomes, normalized effects, quality, overflow, error kinds и RunReport обязаны совпасть.

Команды:

```sh
scripts/build-fixtures.sh target/vf19-fixtures
experiments/compare/run.sh \
  build/qemu/qemu-x86_64 \
  target/vf19-fixtures/bin/non-pie/trigger \
  experiments/compare/results/comparison-final
experiments/compare/run.sh \
  build/qemu/qemu-x86_64 \
  target/vf19-fixtures/bin/non-pie/trigger \
  experiments/compare/results/comparison-repeat
python3 experiments/compare/check_repeat.py \
  experiments/compare/results/comparison-final \
  experiments/compare/results/comparison-repeat
```

Wrapper фиксирует seeds и бюджеты; output directory обязан отсутствовать. Полный machine-readable протокол и итог находятся в `comparison.json` каждой серии.

## Результат контрольной серии

| Seed | Arm | Episodes / attempts | Target blocks | Solver SAT | Trigger |
| --- | --- | ---: | ---: | ---: | --- |
| 0 | mutations | 16 / 16 | 20 / 51 | 0 | не достигнут |
| 0 | +DSE | 16 / 14 + DSE | 34 / 51 | 1 | episode 16 |
| 1 | mutations | 13 / 16 | 21 / 51 | 0 | не достигнут |
| 1 | +DSE | 13 / 14 + DSE | 35 / 51 | 1 | episode 1000016 |

Оба +DSE attempts имеют `concrete_target_reached`, `dse_reached=true`, один SAT и ноль unsat/timeouts. Candidate JSON и patched scenario сохранены до validation, completed attempt и validation episode/report — после. Все обычные и непринятые в corpus attempts также сохранены; executor failures в итоговых сериях отсутствуют.

Две независимые серии совпали по нормализованным метрикам, сценариям и отчётам. На этом малом бюджете +DSE дал +14 covered blocks и достиг триггер на обоих seeds, тогда как mutations не достигли его. Это положительный результат именно для данной фикстуры, а не статистическое доказательство общего превосходства DSE. Побайтовая идентичность episodes не заявляется из-за ASLR и transport identities.

## Реальные CLI

Запуск:

```sh
experiments/real-cli/run.sh build/qemu/qemu-x86_64 /usr/bin/basename OUTPUT
experiments/real-cli/run.sh build/qemu/qemu-x86_64 /usr/bin/sha256sum OUTPUT
```

Discovery получает только ELF и начальный TestCase. Исходники, symbols и ожидаемые ответы CLI в probes не передаются. `--help` и `--version` запускаются как обычные scenarios; результаты находятся в episodes и `discovery.json`.

| Цель | Probes | Hints | Confirmed | Результат |
| --- | ---: | ---: | ---: | --- |
| `/usr/bin/basename` | 17 | 2 | 0 | Только unsupported network/IPC; file/cwd/stdin/env чувствительность не подтверждена. |
| `/usr/bin/sha256sum` | 19 | 3 | 1 | Confirmed file interface плюс два unsupported network/IPC hint. |

Для обоих целей clock probe сохранил явную qemu-user unsupported ошибку. Эти hints описывают наблюдаемую чувствительность интерфейса, а не недекларированное поведение. Findings и false-positive verdict по ним не строились.

Сырые итоговые каталоги:

- `experiments/real-cli/results/basename-final/`;
- `experiments/real-cli/results/sha256sum-final/`.

В ходе ревью эксперимента были найдены и исправлены три backend-дефекта: гонка снятия mappings, отсутствие guest-path translation для argv/cwd и утечка host workspace в normalized stdout/stderr. Промежуточные invalidated hints в итоговые данные не включены; регрессии закреплены в `tests/backend_matrix.rs`.

## Linux-VM сравнение

Команда `experiments/compare/run_system.sh /home/alex/.local/share/vulnFuzz/vmlinuz experiments/compare/results/comparison-system-v2-final` собрала PIE `trigger`, восстановила один exported initial snapshot во всех episodes и выполнила seeds 0/1 с cap 4 episodes на arm. Mutation arms покрыли по 16/50 блоков без trigger. +DSE arms покрыли по 31/50, получили один Z3 SAT и достигли trigger на episode 4 каждого seed. Executor failures и invalid-coverage episodes: 0. `trace_io` сохранён в `unsupported_operations`; overflow не принимается.

`comparison-system-v2-final/inputs.json` содержит hashes входов, `results.sha256` — hashes результатов. Candidate сохранён до validation, completed attempts и raw coverage/trace — после. `backend-comparison.json` подтверждает совпадение 16 normalized BlockIds и outcome/stdout между system и user для общего PIE baseline на обоих seeds.

## Linux-VM discovery

`discovery-time-bomb-v5.json` содержит 19 probes, 10 scenarios, ноль errors и ровно три hints: unsupported network/IPC и один confirmed clock. Однодневный advance от RTC за день до порога изменил stdout и coverage (13 added/4 removed blocks); повторная пара подтвердила различие. Полный и accelerated replay прошли. Более ранние `*-pre-fix.json` и `discovery-time-bomb-v2.json` содержат infrastructure-error hints и не являются итоговыми результатами.

`discovery-env-file.json` содержит 23 probes, 10 scenarios и ноль errors. Подтверждены три stdin interfaces: open-pipe absence дал `TimedOut`, short/corrupt входы изменили coverage; все повторные пары совпали. Controlled file/env/cwd не дали доказанных hints, поэтому они не выдаются за обнаруженные интерфейсы `VF_ENV` или `env_file.input`. Полный и accelerated replay прошли.

`discovery-benign-uncovered.json` содержит 17 probes, 10 scenarios, ноль errors и только unsupported network/IPC. Ни один stdin/file/env/cwd/clock hint не подтверждён; `--help`/`--version` остаются observations, а не findings. Таким образом negative fixture не получает сильного заключения из-за редкой или нестабильной ветки. Полный и accelerated replay прошли.

## Итог и границы VF-19

1. VF-19 принят локально: env/file/time/negative discovery и ручной false-positive разбор завершены, reuse-repeat и controlled finding replay прошли. По решению владельца проекта от 7 декабря 2026 сторонняя чистая приёмка и внешние ревью не требуются; независимая воспроизводимость этим не утверждается.
2. Не делать статистический вывод из малого controlled budget и не использовать qemu-user baseline как замену VM-проверок.
