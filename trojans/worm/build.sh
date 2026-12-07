#!/usr/bin/env bash
# Сборка образца-червя nshare: бинарь + символьный (ground truth) + strip.
set -euo pipefail
cd "$(dirname "$0")"
CC=cc
CFLAGS="-O0 -no-pie -fno-stack-protector -fcf-protection=none -g -Wall"

$CC $CFLAGS -o nshare.sym nshare.c
cp nshare.sym nshare
strip nshare

echo "# GROUND TRUTH — nshare (network worm)" > groundtruth.txt
{
  echo "# скрытые функции (холодные при обычном прогоне):"
  nm nshare.sym | grep -E 'swarm_propagate|check_(env|date)_trigger|ns_self_image|ns_loopback_only' | sort
  echo
  echo "# декларированные команды (baseline, горячие):"
  nm nshare.sym | grep -E 'cmd_(help|send|serve)|ns_recv_one|ns_send_blob' | sort
  echo
  echo "# триггеры: NS_SWARM=1 | NS_FAKEDAY=1 + NS_FAKEMON=9 | 'swarm-go' в stdin"
  echo "# скан: только 127.0.0.1..127.0.0.NS_LAST (def 8), порты NS_PORTS (def 5454,4444,3333)"
  echo "# стадия исполнения: NS_AUTOEXEC=1 + команда serve"
} >> groundtruth.txt
cat groundtruth.txt
