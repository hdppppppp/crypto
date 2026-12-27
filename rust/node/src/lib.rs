use napi::bindgen_prelude::*;
use napi::{Env, Task};
use napi_derive::napi;
use tide_transport_core as core;
use zeroize::Zeroizing;

fn map<T>(value: core::Result<T>) -> Result<T> {
    value.map_err(|_| Error::from_reason("加密会话不可用，请重新建立连接"))
}

// JS 数字直接交给 N-API 的 uint32 转换会截断小数和高位，句柄与序号必须逐值精确。
fn number(value: f64) -> Result<u32> {
    let integer = value as u32;
    if f64::from(integer) != value {
        return map(Err(core::CryptoError));
    }
    Ok(integer)
}

#[napi(object)]
pub struct Accepted {
    pub handle: u32,
    pub reply: Buffer,
}

#[napi]
pub fn version() -> String {
    "tide-noise-v1".into()
}
#[napi]
pub fn generate_private_key() -> Result<Buffer> {
    map(core::generate_private_key()).map(Into::into)
}
#[napi]
pub fn public_key(private: Buffer) -> Result<Buffer> {
    map(core::public_key(&private)).map(Into::into)
}
#[napi]
pub fn server_accept(private: Buffer, hello: Buffer) -> Result<Accepted> {
    let (handle, reply) = map(core::server_accept(&private, &hello))?;
    Ok(Accepted {
        handle,
        reply: reply.into(),
    })
}
#[napi]
pub fn client_new(public: Buffer) -> Result<u32> {
    map(core::client_new(&public))
}
#[napi]
pub fn client_hello(handle: f64) -> Result<Buffer> {
    map(core::client_hello(number(handle)?)).map(Into::into)
}
#[napi]
pub fn client_finish(handle: f64, reply: Buffer) -> Result<()> {
    map(core::client_finish(number(handle)?, &reply))
}
#[napi]
pub fn seal(handle: f64, seq: f64, message: Buffer) -> Result<Buffer> {
    map(core::seal(number(handle)?, number(seq)?, &message)).map(Into::into)
}
#[napi]
pub fn open(handle: f64, seq: f64, packet: Buffer) -> Result<Buffer> {
    map(core::open(number(handle)?, number(seq)?, &packet)).map(Into::into)
}

type Operation = fn(u32, u32, &[u8]) -> core::Result<Vec<u8>>;

pub struct PacketTask {
    handle: u32,
    seq: u32,
    input: Zeroizing<Vec<u8>>,
    run: Operation,
}

impl Task for PacketTask {
    type Output = Zeroizing<Vec<u8>>;
    type JsValue = Buffer;

    fn compute(&mut self) -> Result<Self::Output> {
        // 只在实际执行时向核心取得句柄，排队期间被释放或过期都应失败。
        let input = std::mem::take(&mut self.input);
        map((self.run)(self.handle, self.seq, &input)).map(Zeroizing::new)
    }

    fn resolve(&mut self, _: Env, mut output: Self::Output) -> Result<Buffer> {
        // 仅在交付时转移所有权。JS 调用方负责擦除返回的明文，禁止写入日志。
        Ok(std::mem::take(&mut *output).into())
    }
}

fn schedule(
    handle: f64,
    seq: f64,
    input: &[u8],
    limit: usize,
    run: Operation,
) -> Result<AsyncTask<PacketTask>> {
    let handle = number(handle)?;
    let seq = number(seq)?;
    if handle == 0 || seq >= core::MAX_SEQUENCE || input.len() > limit {
        return map(Err(core::CryptoError));
    }
    // JS 在函数返回后可以立刻擦除或修改 Buffer，后台线程不得保留指向它的借用。
    Ok(AsyncTask::new(PacketTask {
        handle,
        seq,
        input: Zeroizing::new(input.to_vec()),
        run,
    }))
}

#[napi]
pub fn seal_async(handle: f64, seq: f64, message: Buffer) -> Result<AsyncTask<PacketTask>> {
    schedule(handle, seq, &message, core::MAX_MESSAGE, core::seal)
}

#[napi]
pub fn open_async(handle: f64, seq: f64, packet: Buffer) -> Result<AsyncTask<PacketTask>> {
    schedule(handle, seq, &packet, core::MAX_PACKET, core::open)
}

#[napi]
pub fn free(handle: f64) -> Result<()> {
    core::free(number(handle)?);
    Ok(())
}
