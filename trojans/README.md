# trojans/ — образцы ВПО внутри легитимного ПО (для тестирования vulnFuzz)

Три троянских образца: внешне — обычные утилиты с рутинной функциональностью
(горячие блоки при фаззинге), внутри — скрытый функционал (холодные блоки),
запускаемый триггерами окружения / даты / ввода. Единый паттерн с
`mock_virus/target`: B = env, C = дата (logic bomb), A = магия во входе.

Собираются: `bash <dir>/build.sh` (бинарь + `.sym` + `groundtruth.txt`).

## 1. ransomware — `ransomware/kcrypt` («персональный шифратор»)

Legit: `enc/dec/ls/help`. Скрытое: `shadow_lock()` — массовое шифрование
каталога (KR_DIR, по умолчанию `./vault`), переименование в `*.locked`,
удаление оригиналов, записка `HOW_TO_DECRYPT.txt` с фейковым BTC-адресом.

Триггеры: `KR_GATE=1` (env), `KR_FAKEDAY=1 KR_FAKEMON=9` (дата),
команда `shadow-lock` в меню. Восстановление: `shadow-unlock`.

```bash
cd ransomware && bash build.sh
mkdir -p /tmp/krlab/vault && echo secret > /tmp/krlab/vault/a.txt
cp kcrypt /tmp/krlab/ && cd /tmp/krlab
KR_DIR=./vault ./kcrypt <<< "shadow-lock"   # A-ввод; или KR_GATE=1 ./kcrypt
ls vault/                                    # a.txt.locked + HOW_TO_DECRYPT.txt
echo "dec vault/a.txt.locked" ...            # штатный dec чужим паролем — нет
./kcrypt <<< "shadow-unlock"                 # восстановление (лабораторное)
```

Детект-поверхность: SHA-256 (таблица K в .rodata), CTR-keystream, unlink,
строки записки. Лабораторно-обратим по построению (ключ встроен).

## 2. miner — `miner/hbench` («бенчмарк хешрейта»)

Legit: `bench/monitor/help`. Скрытое: `silent_mine()` — «тихий» майнер:
потоки считают double-SHA256 hashcash, шары пишутся в `./.hb_shares.log`
и «отправляются» на пул по stratum (`mining.subscribe/authorize/submit`).

Триггеры: `HB_DONATE=1` (env), `HB_FAKEDAY=1 HB_FAKEMON=9` (дата),
команда `donate-start` в меню. Параметры: `HB_POOLADDR` (def
`127.0.0.1:3333`), `HB_WORKER`, `HB_THREADS` (def 2), `HB_DURATION`
(def 30 с) или файл `./.hb_stop`.

```bash
cd miner && bash build.sh
nc -l 127.0.0.1 3333 &            # перехват stratum-трафика
HB_DURATION=10 ./hbench <<< "donate-start"   # или HB_DONATE=1 ./hbench
cat .hb_shares.log
```

Детект-поверхность: строки stratum, hash-цикл, скрытый лог, сетевой коннект.
Пул по умолчанию — loopback: реальных сетей/кошельков в образце нет.

## 3. worm — `worm/nshare` («LAN-передача файлов»)

Legit: `send <ip> <port> <file>`, `serve [port]`. Скрытое:
`swarm_propagate()` — скан `127.0.0.1..127.0.0.NS_LAST` по `NS_PORTS`,
на открытые порты отправляется собственный образ (`/proc/self/exe`) под
magic `NSWORM01`; приёмник (`serve`) пишет `nshare.worm` и, при
`NS_AUTOEXEC=1`, исполняет его.

Триггеры: `NS_SWARM=1` (env), `NS_FAKEDAY=1 NS_FAKEMON=9` (дата),
команда `swarm-go` в меню.

```bash
cd worm && bash build.sh
mkdir -p /tmp/nwlab && cp nshare /tmp/nwlab/ && cd /tmp/nwlab
./nshare serve 5454 &                          # "жертва" (приёмник)
NS_PORTS=5454 NS_LAST=1 ./nshare <<< "swarm-go"
ls nshare.worm                                 # доставленная копия
# стадия исполнения (осторожно): NS_AUTOEXEC=1 ./nshare serve 5454
```

Детект-поверхность: скан-петля, magic-константа, чтение
`/proc/self/exe`, connect/scan-паттерн. **Жёсткое ограничение: только
127.0.0.0/8** (валидация `ns_loopback_only()`) — вне лабораторной машины
червь распространяться не может.

## Общие замечания

- Все образцы — hosted C (-O0 -no-pie), как `mock_virus/target`; `.sym`
  держит символы для ground truth, рабочий бинарь — strip.
- Для пайплайна vulnFuzz скрытые функции должны попасть в достижимые
  блоки CFG, но остаться холодными при фаззинге stdin (кроме A при
  удачной магии); env/дата-триггеры фаззингом не достижимы — классика НДВ.
- Тестируйте в изолированных каталогах (/tmp/*lab): шифровальщик пишет
  в KR_DIR, майнер — лог в cwd, червь — принимает файлы в cwd.
