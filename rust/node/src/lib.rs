use napi::bindgen_prelude::*;
use napi_derive::napi;
use tide_transport_core as core;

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
#[napi]
pub fn free(handle: f64) -> Result<()> {
    core::free(number(handle)?);
    Ok(())
}
