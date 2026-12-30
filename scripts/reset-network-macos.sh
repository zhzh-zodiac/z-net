#!/bin/bash
# The helper takes the machine lease before touching any recorded resources.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
if [[ $EUID -ne 0 ]]; then echo 'Administrator privileges required' >&2; exit 1; fi
helper=/usr/local/libexec/znet/znetd
# The installed binary may be absent or predate --recover-network.
bundled=/Applications/z-net.app/Contents/MacOS/znetd
can_recover() {
  [[ -f "$1" && -x "$1" && ! -L "$1" ]] &&
    "$1" --help 2>&1 | grep -q -- '--recover-network'
}
if ! can_recover "$helper"; then
  can_recover "$bundled" || { echo "找不到网络还原工具，请重新安装完整应用" >&2; exit 1; }
  helper="$bundled"
fi
result=0
/bin/launchctl print system/com.znet.daemon >/dev/null 2>&1 || result=$?
case "$result" in
  0) /bin/launchctl bootout system/com.znet.daemon ;;
  113) ;;
  *) echo "无法确认后台服务状态 ($result)" >&2; exit 1 ;;
esac
for attempt in {1..45}; do
  if "$helper" --recover-network; then exit 0; fi
  if ! pgrep -x znetd >/dev/null; then exit 1; fi
  sleep 1
done
echo 'z-net network owner has not released its lease' >&2
exit 1
