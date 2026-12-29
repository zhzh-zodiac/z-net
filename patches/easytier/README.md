# 桌面端 EasyTier 物理出口

基线为 [EasyTier 2.6.4 源码](https://github.com/EasyTier/EasyTier/tree/8428a89d2dabc94c97d370ec607c6ca142473626)。上游许可见同目录 LICENSE。underlay.patch 对固定源码作局部修改，underlay.rs 是新增的内部模块。CLI 继续使用对应官方版本。Windows 另应用 windows-msvc.patch，沿用 znetd 的原生 MSVC 目标，免去构建时下载 Windows 7 专用兼容库。

## 构建

在 macOS 或 Windows 的 Git Bash 中运行 `bash scripts/build-easytier.sh`。构建机需要 Git、Rust 1.95 以上版本、原生 C/C++ 工具链、protoc 和 libclang。Windows 使用 x64 MSVC、Windows SDK 和 LLVM。编译前请将官方 EasyTier v2.6.4 Windows x64 压缩包中的 Packet.dll 放入输出目录（默认是仓库下的 easytier/），启动自检也需要加载它。libclang 未加入搜索路径时设置 LIBCLANG_PATH。可用 EASYTIER_SOURCE 指定包含上述提交的本地 Git 仓库。构建脚本在 target 下临时检出固定提交，应用补丁，复制新增模块并以 --locked 编译。默认输出到仓库的 easytier 目录，不会安装或重启服务。

手动复核时，可在上游该提交的独立检出中执行以下命令，ZNET 指向本仓库根目录。

```bash
git apply "$ZNET/patches/easytier/underlay.patch"
# Windows x64 MSVC 还要执行 git apply "$ZNET/patches/easytier/windows-msvc.patch"
cp "$ZNET/patches/easytier/underlay.rs" easytier/src/
cargo test --locked --release -p easytier --lib -- underlay::tests physical_punch_uses_listener_port
cargo build --locked --release -p easytier --bin easytier-core
```

## 运行约束

- znetd 桌面监督器按物理默认路由选一个当前出口，传入 `--znet-underlay-index` 和 `--znet-owner-stdin`。索引只存在于本次进程参数，不从配置文件恢复。未打补丁的官方核心会拒绝此选项。Linux 及独立运行时不传这个选项。
- 启用约束后，底层主动连接始终使用已核验出口，包括旧配置将 bind_device 设为 false 的情况。只通告该接口的可用地址，另外保留 STUN 的 NAT 映射。源地址和接口索引都要绑定。空列表、地址族缺失、接口身份或地址发生变化时拒绝默认外拨。不会自动借用其他 VPN、虚拟交换机或第二张非默认网卡。
- Mac 的桌面策略接受系统选定的 en 加数字接口。Windows 要求 IP Helper 报告 HardwareInterface 且在线。物理口只有桥接或虚拟适配器的环境需要单独评估。受管核心从环境变量 `ZNET_UNDERLAY_DNS` 获取本次上游，连接地址、STUN、TXT 的 DNS 请求也绑到所选接口。没有有效服务器时不借系统 DNS 解析。未受管核心保持上游行为。
- 受管核心读取 daemon 专用的标准输入管道。管道关闭时退出，避免 daemon 被强杀后留下孤儿进程。独立启动、Linux 和本地管理不依赖该通道。
- 核心每 3 秒复查地址和身份，长时间挂起或变化会走实例退出流程。监督器收到网络事件或每 5 秒刷新并串行重建，连续启动失败沿用退避。正常固定出口下重复通知不会重启核心。短暂的系统探测失败保留一次快照，核心绑定前仍会复查。
- UDP 打洞请求经进程内弱引用找到同端口同地址族的物理监听器，复用原 socket 发包。监听器失效时返回错误。RPC 和 SOCKS 本地控制端口不应用物理网卡限制。
- 验证时同时检查 peer 的 local_addr、操作系统套接字归属、代理进程是否有同目标转发，以及实际应用连通性。无 TUN 的隔离测试不能代替系统服务接管、真实休眠或多网卡切换验收。
