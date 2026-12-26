use jni::objects::{JByteArray, JClass};
use jni::sys::{jboolean, jbyteArray, jint, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use std::fs;
use tide_transport_core as core;
use zeroize::Zeroizing;

fn failure(env: &mut JNIEnv) {
    let _ = env.throw_new(
        "java/lang/IllegalStateException",
        "加密会话不可用，请重新建立连接",
    );
}
fn bytes(env: &mut JNIEnv, value: core::Result<Vec<u8>>) -> jbyteArray {
    match value {
        // JVM 拿到独立副本后立即擦除 Rust 侧临时缓冲，抛出 Java 异常时也走相同路径。
        Ok(value) => match env.byte_array_from_slice(&Zeroizing::new(value)) {
            Ok(array) => array.into_raw(),
            Err(_) => {
                failure(env);
                std::ptr::null_mut()
            }
        },
        Err(_) => {
            failure(env);
            std::ptr::null_mut()
        }
    }
}

fn input(env: &JNIEnv, value: &JByteArray, limit: usize) -> core::Result<Zeroizing<Vec<u8>>> {
    // 在跨 JNI 复制前限制长度，不能等 Rust 分配完整副本后再拒绝。
    let len = env.get_array_length(value).map_err(|_| core::CryptoError)?;
    if len as usize > limit {
        return Err(core::CryptoError);
    }
    env.convert_byte_array(value)
        .map(Zeroizing::new)
        .map_err(|_| core::CryptoError)
}

// JNI 类名属于 ABI；Kotlin 绑定必须保留，禁止混淆或热修插桩更改 native 方法签名。
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_clientNew(
    mut env: JNIEnv,
    _: JClass,
    public: JByteArray,
) -> jint {
    let value = input(&env, &public, 32)
        .ok()
        .and_then(|p| core::client_new(&p).ok());
    match value {
        Some(id) => id as jint,
        None => {
            failure(&mut env);
            0
        }
    }
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_clientHello(
    mut env: JNIEnv,
    _: JClass,
    id: jint,
) -> jbyteArray {
    bytes(&mut env, core::client_hello(id as u32))
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_clientFinish(
    mut env: JNIEnv,
    _: JClass,
    id: jint,
    reply: JByteArray,
) {
    let value =
        input(&env, &reply, core::HELLO_LEN).and_then(|p| core::client_finish(id as u32, &p));
    if value.is_err() {
        core::free(id as u32);
        failure(&mut env);
    }
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_seal(
    mut env: JNIEnv,
    _: JClass,
    id: jint,
    seq: jint,
    message: JByteArray,
) -> jbyteArray {
    let value = input(&env, &message, core::MAX_MESSAGE)
        .and_then(|p| core::seal(id as u32, seq as u32, &p));
    bytes(&mut env, value)
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_open(
    mut env: JNIEnv,
    _: JClass,
    id: jint,
    seq: jint,
    packet: JByteArray,
) -> jbyteArray {
    let value =
        input(&env, &packet, core::MAX_PACKET).and_then(|p| core::open(id as u32, seq as u32, &p));
    bytes(&mut env, value)
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_isDebuggerAttached(
    mut env: JNIEnv,
    _: JClass,
) -> jboolean {
    // Android 的 Java 调试器和 Linux ptrace 追踪是两种入口；该信号只用于 App 发布版的附加防护，不能替代服务端鉴权。
    let java_debugger = env
        .call_static_method("android/os/Debug", "isDebuggerConnected", "()Z", &[])
        .and_then(|value| value.z())
        .unwrap_or(false);
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    let native_debugger = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("TracerPid:")
                    .and_then(|pid| pid.trim().parse::<u32>().ok())
            })
        })
        .is_some_and(|pid| pid != 0);
    if java_debugger || native_debugger {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}
#[no_mangle]
pub extern "system" fn Java_com_tideengine_mobile_api_NoiseNative_free(
    _: JNIEnv,
    _: JClass,
    id: jint,
) {
    core::free(id as u32);
}
