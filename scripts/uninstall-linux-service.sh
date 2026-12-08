#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root / sudo 运行此脚本" >&2
  exit 1
fi

if systemctl list-unit-files | grep -q '^znetd\.service'; then
  systemctl stop znetd.service 2>/dev/null || true
  systemctl disable znetd.service 2>/dev/null || true
fi

rm -f /etc/systemd/system/znetd.service /var/run/znetd.sock
systemctl daemon-reload

rm -f /usr/local/bin/znetd /usr/local/bin/znet-cli

echo "znetd 服务与二进制已卸载（配置 /etc/znet 与历史库 /var/lib/znet 已保留，如需清理请手动删除）。"
