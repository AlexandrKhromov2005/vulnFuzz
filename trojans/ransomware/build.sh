#!/usr/bin/env bash
# Сборка образца-шифровальщика kcrypt: бинарь + символьный (ground truth) + strip.
set -euo pipefail
cd "$(dirname "$0")"
CC=cc
CFLAGS="-O0 -no-pie -fno-stack-protector -fcf-protection=none -g -Wall"

$CC $CFLAGS -o kcrypt.sym kcrypt.c
cp kcrypt.sym kcrypt
strip kcrypt

echo "# GROUND TRUTH — kcrypt (ransomware)" > groundtruth.txt
{
  echo "# скрытые функции (холодные при обычном прогоне):"
  nm kcrypt.sym | grep -E 'shadow_(lock|unlock)|check_(env|date)_trigger' | sort
  echo
  echo "# декларированные команды (baseline, горячие):"
  nm kcrypt.sym | grep -E 'cmd_(help|enc|dec|ls)|kr_crypt_path|kr_xor_stream' | sort
  echo
  echo "# триггеры: KR_GATE=1 | KR_FAKEDAY=1 + KR_FAKEMON=9 | 'shadow-lock' в stdin"
  echo "# цель по умолчанию: ./vault (переопределяется KR_DIR); расшифровка: shadow-unlock"
} >> groundtruth.txt
cat groundtruth.txt
