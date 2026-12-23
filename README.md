# Tide Crypto

潮汐引擎的独立 Rust 传输加密核心与跨端绑定。

源码唯一保存在本仓库，App / 服务端不再保存 Rust 源码或执行 Rust 编译。
`rust/` 包含 Snow 核心、Node N-API / Android JNI 工程和 Cargo.lock，
`bindings/` 保存固定 ABI 对应的 Kotlin 与 TypeScript 声明。
实现边界、协议与本地检查见 [rust/README.md](rust/README.md)。

GitHub Actions 构建 Linux x64 glibc、Windows x64 Node 模块与 Android 三 ABI。
缓存分成四层：Cargo registry / Git 依赖、按平台隔离的 target、固定版本 cargo-ndk、固定 NDK。
缓存键包含工具链 / NDK 版本，依赖和锁文件变化会更新缓存；PR 仅读缓存，主线 / 开发分支保存。
不缓存私钥、业务数据、环境变量、签名凭据或任何生产状态。

消费方固定完整源码提交、成功的 workflow run 和产物 SHA-256；禁止使用 latest 或浮动分支。
缓存缺失时重新下载依赖并编译，不能跳过测试或校验。

初次验收：源码 `f540bd8b16fbf93fdc05075f4aa6fd28a70064a8` 的
[构建 51352300385](https://github.com/hdppppppp/crypto/actions/runs/51352300385) 通过格式、Rust 核心测试、Clippy、
Linux / Windows Node 原生互通、Android 三 ABI 与预发行交付。
日志确认四类缓存命中；热缓存下 Linux release 编译 4.70 秒、Windows 9.37 秒、Android 每 ABI 约 4–8 秒，
不含 runner、缓存恢复和上传时间。测试只使用合成负载与内存密钥，不代表真机业务验收。
