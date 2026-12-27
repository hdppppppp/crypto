# Tide Rust 传输核心

本目录是 Rust 源码的唯一来源，由 GitHub Actions 编译；NestJS 与 Android 仅通过 Node N-API / JNI 接入。
Web 继续使用标准 JWE，浏览器端引入独立 WASM 校验公开字段和紧凑序列化。业务 Controller、JWT、角色、CAP 与统一 Service 不迁入 Rust。

- `core/`：Snow `Noise_NK_25519_ChaChaPoly_SHA256` 会话及有界报文分片。
- `node/`：Node.js N-API 8 绑定，不绑定某个 Node ABI。
- `android/`：JNI 绑定，固定类名 `com.tideengine.mobile.api.NoiseNative`。
- `web/`：独立 workspace，固定自身 Cargo.lock，不链接 Noise、JNI 或 N-API。
- `scripts/`：功能互通与交付检查，不包含生产密钥。

固定 Rust 1.89.0；Cargo.lock 从云端生成后回写并审查，后续构建使用 `--locked`。
源码和锁文件必须与预编译产物对应。自部署 Gitea CI 不安装 Rust、不执行 Cargo，也不在缺失产物时现场编译。
Node 产物按 OS / 架构 / libc 分开，暂时交付 Linux x64 glibc 与 Windows x64。
Android 交付 arm64-v8a、armeabi-v7a、x86_64，链接按 16 KiB 页面要求对齐。

## 会话边界

Snow 0.10.3 使用官方 `ring-accelerated` 特性，ChaCha20-Poly1305 与 SHA-256 交给 ring，X25519 保留 Snow 默认实现。
这项构建选择不改变 Noise 套件、握手或分片。单元测试让默认提供器与加速提供器直接互通，消费方仍按构建逐项核对原生附件和第三方许可。

NK 使用服务端静态公钥认证服务端；公钥配置仍须通过可信 HTTPS 获取。
不使用客户端内置共享 PSK 代替服务端身份，不将完成握手等同于 JWT 用户登录。
协议 prologue 固定为 `tide-engine/app/noise/v1`，禁止跨用途复用会话。

每个会话最多 30 分钟，最多 2^24 个消息编号；客户端提前重建。
每方向保留 1024 个消息编号的乱序滑窗，发送编号失败也不复用。
应用报文最多 32 MiB；每片均用 Snow 的标准 transport API 加密。
片内认证协议标记、消息编号、分片位置、总片数、总长度，必须收齐并认证后才返回原文。
接收方不得把未认证的部分分片交给业务。分片长度和时间仍可能被观察。

注册表只用于查找、分配、释放和确认句柄仍然有效。收发分片期间仅持有当前会话的锁，等待该锁时不占用注册表。
排队的操作在获得会话锁后复核期限与归属；已释放的句柄不能继续进入处理。正在执行的报文持有独立引用，结束后释放。
每条消息复用一块可清零的分片临时区，密文直接写入最终缓冲，认证失败时销毁尚未返回的明文。

Node 的 `openAsync` 和 `sealAsync` 在入队前检查长度并复制输入，用 libuv 工作线程执行同一套核心逻辑。调用方可以立即擦除明文输入，仍须在使用后擦除解密输出。两种接口共享序号窗口，排队不延长句柄期限。参数错误可能同步抛出，后台错误通过 Promise 拒绝，禁止自动重发。消费方负责限制在途任务总量。

进程内最多 2048 个不可导出的密码对象。它们是有过期时间的本进程运行对象，重启后丢弃；
服务端会话元数据、重放原子消费与安全额度仍经 Valkey 管理，Valkey 故障不放行。
不实现会话恢复或 0-RTT，不自动重试业务写操作；会话失效后下一次操作重新握手。
客户端、JS/JVM 内存和已被控制的终端仍可接触原文，Rust 不能消除此边界。

## Web JWE

GitHub Actions 在 `rust/web/` 执行离线锁核对、格式检查、单元测试、Clippy 和带 `--locked` 的 WASM 发布构建。路径代号 `s2` 对应浏览器模块的 `src`，产物检查由 `rust/scripts/web-smoke.spec.mjs` 执行。

浏览器先检查锁定文件的长度与 SHA-256，再实例化无外部导入的模块。按 [ABI 声明](../bindings/web/tide-web-jwe.d.ts) 获取 32 KiB 固定缓冲区，仅允许写入 ASCII 公开参数和 JWE 密文。把公钥模数、声明指纹、按 RFC 7638 计算的指纹用点分隔写入，`jwe_key` 返回 384 至 512 字节的 RSA 包装密钥长度。指纹计算由浏览器的标准库完成。

请求用上述长度调用 `jwe_begin`，响应传 0。连续同步调用 `jwe_push`，末块传 1，失败或结束即释放状态，调用方清空缓冲区。不得跨异步等待共享一次校验。失败不得重发或明文降级。禁止传入业务原文、JWT、私钥或一次性响应密钥。

请求与响应的 JWE 保护头均限制在 512 个无填充 base64url 字符内，跨分块累计。该限制仅针对第一段，RSA 包装密钥段独立按公钥长度校验。

## 检查

```sh
cd rust
cargo fmt --all --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --workspace --locked
```

以上主机构建步骤仅在 GitHub Actions 执行。Linux 和 Windows 的 Node 与 JNI 主机产物沿用原编译参数。Android 作业通过 `scripts/release-flags.mjs` 为 `cargo ndk` 传入 rustc v0 符号编码、路径映射与原有 16 KiB 链接参数。按源码提交和行号排查诊断时，`s0` 对应 `core/src`，`s1` 对应 `android/src`，`deps` 对应 Cargo registry 源码目录。v0 编码可逆，路径映射不能用来保密密钥或隐藏业务明文。

Android 作业在 `rust/` 下运行 `node --test scripts/release-metadata.spec.mjs`。构建完成后、上传前运行 `node scripts/verify-release.mjs`，使用 ELF 文件头和 Ubuntu 的 `readelf` 核对三个 ABI 的架构、动态导出、调试段及加载段对齐，同时检查构建路径。App 继续校验 APK 对齐和文件摘要。检查失败不得更新 App 产物锁。

Snow 使用 Apache-2.0 OR MIT；JNI / napi-rs 依赖许可随交付列出。第三方审计记录不覆盖本项目的分片、绑定、配置或业务集成。
