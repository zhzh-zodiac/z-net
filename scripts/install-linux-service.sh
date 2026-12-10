#!/usr/bin/env bash
set -euo pipefail

# 在无 GUI Linux 服务器上安装 znetd 为 systemd 服务（组网 + 出口节点 + 监控）
# 用法: sudo ./scripts/install-linux-service.sh [--bin-dir ./target/release] [--config /etc/znet/znet.toml]

if [[ "${EUID}" -ne 0 ]]; then
  echo "请使用 root / sudo 运行此脚本" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [[ -x "${SCRIPT_DIR}/znetd" ]]; then
  BIN_DIR="${SCRIPT_DIR}"
else
  BIN_DIR="${REPO_ROOT}/target/release"
fi
CONFIG_PATH="/etc/znet/znet.toml"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir)
      BIN_DIR="$2"
      shift 2
      ;;
    --config)
      CONFIG_PATH="$2"
      shift 2
      ;;
    -h|--help)
      echo "用法: sudo $0 [--bin-dir <目录>] [--config </etc/znet/znet.toml>]"
      exit 0
      ;;
    *)
      echo "未知参数: $1" >&2
      exit 2
      ;;
  esac
done

for bin in znetd znet-cli; do
  if [[ ! -x "${BIN_DIR}/${bin}" ]]; then
    echo "未找到可执行文件 ${BIN_DIR}/${bin}，请先运行:" >&2
    echo "  cargo build --release -p znet-daemon -p znet-cli" >&2
    exit 1
  fi
  install -m 755 "${BIN_DIR}/${bin}" "/usr/local/bin/${bin}"
done

for et_bin in easytier-core easytier-cli; do
  if [[ -x "${BIN_DIR}/${et_bin}" ]]; then
    install -m 755 "${BIN_DIR}/${et_bin}" "/usr/local/bin/${et_bin}"
  fi
done

if ! command -v easytier-core >/dev/null 2>&1 && [[ ! -x /usr/local/bin/easytier-core ]]; then
  echo "提示: 尚未检测到 easytier-core。请从 EasyTier Releases 下载 Linux 版 easytier-core 和 easytier-cli 放到 /usr/local/bin/。" >&2
fi

mkdir -p "$(dirname "${CONFIG_PATH}")" /var/lib/znet
if [[ ! -f "${CONFIG_PATH}" ]]; then
  if [[ -f "${SCRIPT_DIR}/znet.linux-exit.example.toml" ]]; then
    cp "${SCRIPT_DIR}/znet.linux-exit.example.toml" "${CONFIG_PATH}"
  else
    cp "${REPO_ROOT}/examples/znet.linux-exit.example.toml" "${CONFIG_PATH}"
  fi
  chmod 600 "${CONFIG_PATH}"
  echo "已生成默认配置: ${CONFIG_PATH}（请修改 network_name / network_secret / virtual_ipv4 / peers 后再启动）"
fi

cat >/etc/systemd/system/znetd.service <<EOF
[Unit]
Description=z-net Headless Exit Node & Overlay Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
Environment=ZNET_CONTROL_UID=${SUDO_UID:-0}
ExecStart=/usr/local/bin/znetd --config ${CONFIG_PATH} --service --socket /var/run/znetd.sock
Restart=on-failure
RestartSec=3
LimitNOFILE=65536
Environment=RUST_LOG=info

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable znetd.service

echo ""
echo "安装完成！"
echo "1. 编辑配置:   sudo \$EDITOR ${CONFIG_PATH}"
echo "2. 校验配置:   znet-cli validate --config ${CONFIG_PATH}"
echo "3. 启动服务:   sudo systemctl restart znetd"
echo "4. 查看状态:   znet-cli --socket /var/run/znetd.sock status"
echo "5. 终端监控:   znet-cli --socket /var/run/znetd.sock metrics top"
