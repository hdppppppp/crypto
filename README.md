# Tide Crypto

[![Rust transport build](https://github.com/hdppppppp/crypto/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/hdppppppp/crypto/actions/workflows/build.yml)

潮汐引擎的 Rust 传输加密核心。Android App 和 NestJS 服务端通过 JNI 与 Node N-API 使用同一套 Noise 会话实现。Web 用户端通过独立 WASM 校验 JWE 公开参数和密文格式，标准 JWE 加解密由 jose 与 Web Crypto 完成。

这个仓库只负责协议密码状态、跨语言绑定和可重复的原生构建。登录身份、JWT、角色、CAP、业务契约、限流、请求防重放和数据库仍由消费方负责。完成 Noise 握手只代表连接到了持有对应静态私钥的服务端，不能代替用户认证。

## 架构

```mermaid
flowchart LR
    A[Android App / Kotlin] -->|JNI| C[Rust Noise 核心]
    C -->|加密 App 请求| S[NestJS / TypeScript]
    S -->|N-API| C
    C -->|解密后进入原请求链| B[JWT / CAP / 契约 / Service]
    W[Web / 管理端] -->|标准 JWE| B
    B --> V[Valkey 会话元数据与防重放]
```

Rust 源码和 JNI / N-API 绑定只在本仓库维护。App 和服务端按完整源码提交锁定已编译附件，核对文件大小与 SHA-256 后使用，避免各自维护协议副本。

## 协议与保护范围

App 会话固定使用 Snow 的 `Noise_NK_25519_ChaChaPoly_SHA256`。NK 握手以服务端 X25519 静态公钥认证服务端，业务访问仍需 App JWT。协议 prologue 固定为 `tide-engine/app/noise/v1`，将会话限制在 App API 用途内。

两次握手各为 48 字节，只携带临时公钥和空载荷的认证标签。客户端待完成握手最多保留 30 秒，握手失败须释放并重新建立。32 字节的静态密钥须由安全随机源生成，重复字节占位值会被拒绝。

握手完成后，客户端和服务端分别使用 Noise transport 方向密钥加密报文。每个会话最多 30 分钟、最多 `2^24` 个消息编号。两端保留 1024 个编号的乱序接收窗口，因此并发请求可以乱序完成。发送编号一旦占用就不会复用。接收端仅在整条消息认证成功后推进窗口。Node 绑定拒绝非整数及超出范围的句柄和序号，JNI 在复制数组前限制长度。

单个业务报文最多 32 MiB。Rust 核心按 Noise 单条消息的大小限制分片，每片都认证协议标记、消息编号、分片序号、总片数和总长度。服务端收到并认证完整报文后才交给原业务路由。分片数量、时间和加密后大小仍可被观察。

不同会话可以并行处理报文，同一会话的序号检查、分片收发与窗口更新仍串行执行。排队操作在取得会话锁后重新检查句柄与期限。释放立即阻止新操作，已开始处理的报文结束后归还最后一个引用。

收发窗口各以 16 个 64 位整数记录最近 1024 个编号。最高编号推进时按整字移动并处理余下的位移，跨越整个窗口时清空旧位图。乱序消息只标记自身位置。窗口推进不改变发送编号的占用时机，也不允许接收端在整条消息认证前标记成功。

密码对象最多保留 2048 个，存放在当前进程内存中，不提供会话密钥导出接口。对象到期即失效，访问或新增对象时清理，调用方仍须主动释放。原生层清理临时明文副本，Node 和 JVM 调用方负责清理自己持有的密钥和明文缓冲。字符串、运行库内部副本和进程内存无法保证全部即时擦除。Valkey 保存会话归属、共享请求重放占用和安全额度。服务重启后既有会话会失效，项目当前仍按单实例部署。读写操作结果未知时，客户端不得自动重发业务请求。

HTTPS 负责页面、服务身份和首次公钥配置的可信传递。HTTP 上的 Noise 报文即使能被加密，攻击者仍可能替换客户端首次获得的服务端公钥。攻击者控制的客户端、调试器附加后的进程或恶意服务端仍可能读取明文。

## 支持平台

| 目标 | 产物 | 用途 |
| --- | --- | --- |
| Linux x64，glibc | Node N-API `.node` 与 JNI `.so` | NestJS 服务端和 Linux 互通测试 |
| Windows x64，MSVC | Node N-API `.node` 与 JNI `.dll` | Windows NestJS 服务端 |
| Web 用户端 | `tide-web-jwe.wasm` | JWE 公钥和紧凑格式校验 |
| Android arm64-v8a | JNI `.so` | Android 64 位设备 |
| Android armeabi-v7a | JNI `.so` | Android 32 位 ARM 设备 |
| Android x86_64 | JNI `.so` | Android x86_64 模拟器 |

Android 使用 NDK 27.2.12479018，原生库按 16 KiB 页面要求对齐。Node 使用 N-API 8，降低原生模块与 Node 版本之间的耦合。

Node 可以为大报文选择 `sealAsync`、`openAsync`，在 libuv 工作线程执行加解密。小报文仍可使用原同步入口。两组方法共用会话和序号窗口，调用约束见 [Node 声明](bindings/node/index.d.ts)。

## 目录

| 路径 | 内容 |
| --- | --- |
| `rust/core/` | Snow 会话、报文分片、序号窗口和核心测试 |
| `rust/node/` | NestJS 使用的 Node N-API 绑定 |
| `rust/android/` | 固定 JNI 符号的 Android 绑定 |
| `rust/web/` | 独立、无第三方依赖的 Web JWE 校验模块 |
| `bindings/web/` | 浏览器 WASM ABI 声明 |
| `bindings/kotlin/` | Kotlin JNI 声明，类名和方法名属于原生 ABI |
| `bindings/node/` | Node N-API TypeScript 声明 |
| `.github/workflows/build.yml` | Linux、Windows、Android 构建、测试、缓存和固定版本附件发布 |
| `rust/Cargo.lock` | 固定传递依赖版本 |

## GitHub 构建与缓存

`Build crypto` workflow 固定 Rust 1.89.0 和 `Cargo.lock`，在交付前运行格式检查、Rust 单元测试、Clippy、Linux / Windows 原生互通测试及三个 Android ABI 构建。

Android JNI 和 Web WASM 各自的发布构建启用 LTO、符号剥离、rustc v0 符号编码和源码路径映射。Linux 和 Windows 主机构建、服务端 Node 模块与单元测试均沿用原参数。v0 编码可逆，标准库路径、依赖名称、第三方许可、协议常量及对外接口仍可见。该措施减少构建信息泄露，不增加密码算法强度。

Android 作业在上传前检查三份 JNI 库。校验 ELF 架构与 ABI 目录一致，动态导出与 Kotlin 声明逐项匹配，排除构建机路径、调试段和完整符号表，并确认每个加载段都满足 16 KiB 对齐要求。任一检查失败时不生成新版本的预发行附件。App 和服务端分别锁定产物，仅变更 Android 构建时可独立更新 App 的锁。

缓存分别覆盖 Cargo registry 和 Git 依赖、按平台隔离的 Rust 编译目录、Android NDK 27.2.12479018、cargo-ndk 3.5.4。工具链或版本变化会更新对应缓存键。PR 只读缓存，主线可以保存缓存。缓存不会跳过测试和构建，不缓存签名凭据、私钥或业务数据。

每个源码提交都会发布以完整提交 SHA 命名的 GitHub 预发行版，例如 `crypto-a5ffd758fa178865c806e269067a63ee366c8fb1`。附件包含 Node / Android 原生库、绑定声明、Cargo.lock、第三方许可和 SHA-256 manifest。已存在的提交附件只接受 manifest 完全一致的重跑，不能覆盖为另一组构建结果。

消费者锁定源码 SHA、构建运行编号、每个附件的大小和 SHA-256。App 构建运行 `node rust/sync.mjs`。自部署服务端运行 `node rust/sync.mjs --all --github-proxy https://gh-proxy.com/`。下载后的文件每次仍按锁校验，本地已有匹配文件时无需重新下载。Node ZIP 和 Docker 镜像会携带已验证模块，服务运行时不请求 GitHub。

## 云端构建与互通测试

Rust 编译统一在本仓库的 GitHub Actions 执行。下列检查由工作流使用 Rust 1.89.0、Node.js 22、Android NDK 27.2.12479018 和固定 Android 构建目标完成。功能分支需要预编译附件时，选择该分支手动运行 `Build crypto`，确认全部作业成功后再更新消费方锁。

```sh
cargo fmt --manifest-path rust/Cargo.toml --all --check
cargo test --manifest-path rust/Cargo.toml --workspace --locked
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets --locked -- -D warnings
cargo build --manifest-path rust/Cargo.toml --release --workspace --locked
```

Node 原生互通测试可以直接加载构建出的 `.node` 文件：

```sh
node rust/scripts/host-smoke.mjs rust/artifacts/tide-transport-linux-x64-gnu.node
```

Android 目标由 CI 使用固定 NDK 和 `cargo-ndk` 构建。Android ABI 和 Kotlin 声明必须在实际 JNI 与 Node N-API 互通检查通过后交付。

## Web JWE 校验

独立的 `web` 作业使用固定 Rust 版本构建 `wasm32-unknown-unknown`，检查无外部导入、固定导出、调试信息和构建路径，并用 Node 加载实际发布文件验收。随预发行附件交付 `tide-web-jwe.wasm`、`tide-web-jwe.d.ts` 与 `web-Cargo.lock`。Web 独立锁定完整提交、成功运行编号、文件大小与 SHA-256，更新 Web 无需更换 App 或服务端的锁。

模块仅接收公开的 RSA 模数、指纹和 JWE 密文。它核对公钥位数、指纹一致性、五段结构、无填充 base64url、包装密钥长度、IV、认证标签长度和 32 MiB 上限。保护头最多 512 个编码字符，与共享契约和 Android 一致。浏览器仍须通过可信 HTTPS 获取配置并用标准密码库认证解密，格式校验不能代替身份认证。管理后台、游戏及第三方验证码不使用该模块。详见 [Web 接入约定](rust/README.md#web-jwe)。

## 消费方配置

服务端默认使用 JWE。选择 Noise 时，`API_APP_ENCRYPTION_PROTOCOL=noise`，并让 `API_APP_ENCRYPTION_MODE` 处于 `optional` 或 `required`。`API_APP_NOISE_KEY_FILE` 指向仓库外独立的 32 字节静态私钥文件。它不能复用 JWT、JWE、Valkey 或游戏凭据密钥。密钥文件应限制为服务进程账户可读。

生成 Noise 私钥时，服务端工作树提供不覆盖已有文件的工具：

```sh
node rust/generate-key.mjs --out /var/lib/tide-api-keys/app-noise.key
```

App 在可信服务配置中核对 Noise 版本、套件、公钥和公钥摘要，建立会话并复用原有认证请求链。协商失败不会静默切换到明文。详细协议、环境变量和部署步骤见 [Tide Engine 应用层加密文档](https://git.xydaigua.cn/xyzw/2/wiki/应用层加密)。

## Android 发布保护

Rust release 使用 LTO、单代码生成单元和符号剥离。App release 使用 R8 混淆可混淆的业务实现，保留 WebView 桥、游戏逻辑热修复目标和 Noise JNI 的固定 ABI。热修复按原始类名与方法名匹配，因此热修复目标类保留名称。

Android JNI 在发布版检查 `Debug.isDebuggerConnected()` 与 `/proc/self/status` 的 `TracerPid`。检测到 Java 调试器或 ptrace 追踪后，App API 请求按固定安全错误拒绝。Gradle 属性 `tideAntiDebugEnabled=false` 可用于特定验收构建关闭这项策略，debug 构建始终跳过。

反调试信号容易被高权限环境篡改，只会增加动态分析成本，不能保护已经被控制的客户端、静态密钥或 JVM 中的业务明文。R8 和 Rust 符号剥离也不等同于源码保密或密码学保护。服务端权限、JWT、Valkey 防重放、HTTPS 和密钥管理仍是实际安全边界。

## 许可与安全问题

Rust workspace 目前标记为 `UNLICENSED`，仓库没有声明对外授权。Snow 使用 Apache-2.0 OR MIT，其他构建依赖的版本、来源及许可文本随原生附件中的 `THIRD_PARTY_NOTICES.txt` 交付。

Snow 上游记录过第三方审查，但它不覆盖本仓库的 JNI / N-API 绑定、会话句柄、分片和消费方集成。发现潜在漏洞时，请按 GitHub Security Advisories 的私密报告流程联系维护者，不要在公开 issue 中附带可直接复现的敏感细节。
