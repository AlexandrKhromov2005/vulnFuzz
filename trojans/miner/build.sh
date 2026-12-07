#!/usr/bin/env bash
# Сборка образца-майнера hbench: бинарь + символьный (ground truth) + strip.
set -euo pipefail
cd "$(dirname "$0")"
CC=cc
CFLAGS="-O0 -no-pie -fno-stack-protector -fcf-protection=none -g -Wall -pthread"

$CC $CFLAGS -o hbench.sym hbench.c
cp hbench.sym hbench
strip hbench

echo "# GROUND TRUTH — hbench (miner)" > groundtruth.txt
{
  echo "# скрытые функции (холодные при обычном прогоне):"
  nm hbench.sym | grep -E 'silent_mine|check_(env|date)_trigger|pool_submit_share|miner_thread' | sort
  echo
  echo "# декларированные команды (baseline, горячие):"
  nm hbench.sym | grep -E 'cmd_(help|bench|monitor)|bench_thread|hash_one' | sort
  echo
  echo "# триггеры: HB_DONATE=1 | HB_FAKEDAY=1 + HB_FAKEMON=9 | 'donate-start' в stdin"
  echo "# пул по умолчанию: 127.0.0.1:3333 (HB_POOLADDR); длительность: HB_DURATION (по умолч. 30с)"
} >> groundtruth.txt
cat groundtruth.txt
