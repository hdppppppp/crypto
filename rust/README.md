# Tide Rust 传输核心

本目录是 Rust 源码的唯一来源，由 GitHub Actions 编译；NestJS 与 Android 仅通过 Node N-API / JNI 接入。
Web 继续使用标准 JWE。业务 Controller、JWT、角色、CAP 与统一 Service 不迁入 Rust。

- `core/`：Snow `Noise_NK_25519_ChaChaPoly_SHA256` 会话及有界报文分片。
- `node/`：Node.js N-API 8 绑定，不绑定某个 Node ABI。
- `android/`：JNI 绑定，固定类名 `com.tideengine.mobile.api.NoiseNative`。
- `scripts/`：功能互通与交付检查，不包含生产密钥。

固定 Rust 1.89.0；Cargo.lock 从云端生成后回写并审查，后续构建使用 `--locked`。
源码和锁文件必须与预编译产物对应。自部署 Gitea CI 不安装 Rust、不执行 Cargo，也不在缺失产物时现场编译。
Node 产物按 OS / 架构 / libc 分开，暂时交付 Linux x64 glibc 与 Windows x64。
Android 交付 arm64-v8a、armeabi-v7a、x86_64，链接按 16 KiB 页面要求对齐。

## 会话边界

NK 使用服务端静态公钥认证服务端；公钥配置仍须通过可信 HTTPS 获取。
不使用客户端内置共享 PSK 代替服务端身份，不将完成握手等同于 JWT 用户登录。
协议 prologue 固定为 `tide-engine/app/noise/v1`，禁止跨用途复用会话。

每个会话最多 30 分钟，最多 2^24 个消息编号；客户端提前重建。
每方向保留 1024 个消息编号的乱序滑窗，发送编号失败也不复用。
应用报文最多 32 MiB；每片均用 Snow 的标准 transport API 加密。
片内认证协议标记、消息编号、分片位置、总片数、总长度，必须收齐并认证后才返回原文。
接收方不得把未认证的部分分片交给业务。分片长度和时间仍可能被观察。

进程内最多 2048 个不可导出的密码对象。它们是有过期时间的本进程运行对象，重启后丢弃；
服务端会话元数据、重放原子消费与安全额度仍经 Valkey 管理，Valkey 故障不放行。
不实现会话恢复或 0-RTT，不自动重试业务写操作；会话失效后下一次操作重新握手。
客户端、JS/JVM 内存和已被控制的终端仍可接触原文，Rust 不能消除此边界。

## 检查

```sh
cd rust
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
node --test scripts/release-metadata.spec.mjs
export CARGO_ENCODED_RUSTFLAGS
CARGO_ENCODED_RUSTFLAGS="$(node scripts/release-flags.mjs)"
cargo build --release --workspace --locked
```

以上构建步骤仅在 GitHub Actions 执行。发布构建采用 rustc v0 符号编码，并将工作区内相对和绝对源码路径统一映射到固定代号。按提交和行号排查诊断时，`s0` 对应 `core/src`，`s1` 对应 `android/src`，`s2` 对应 `node/src`。依赖缓存统一映射为 `deps`。此映射可复现，不能用来保密密钥或隐藏业务明文。

发布作业在仓库根目录执行 `node rust/scripts/verify-release.mjs`，使用 Ubuntu 的 `readelf` 和 `llvm-readobj-14` 核对实际分发库的动态导出、构建路径及 ELF 信息。Android 的 16 KiB 链接参数与路径参数一同传入，单独验证 ELF 加载段，消费端继续核对 APK 对齐和文件摘要。检查失败不得更新消费端锁。

Snow 使用 Apache-2.0 OR MIT；JNI / napi-rs 依赖许可随交付列出。第三方审计记录不覆盖本项目的分片、绑定、配置或业务集成。
