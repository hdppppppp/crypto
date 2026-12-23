use napi::bindgen_prelude::*;
use napi_derive::napi;
use tide_transport_core as core;

fn map<T>(value: core::Result<T>) -> Result<T> {
    value.map_err(|_| Error::from_reason("加密会话不可用，请重新建立连接"))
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
pub fn client_hello(handle: u32) -> Result<Buffer> {
    map(core::client_hello(handle)).map(Into::into)
}
#[napi]
pub fn client_finish(handle: u32, reply: Buffer) -> Result<()> {
    map(core::client_finish(handle, &reply))
}
#[napi]
pub fn seal(handle: u32, seq: u32, message: Buffer) -> Result<Buffer> {
    map(core::seal(handle, seq, &message)).map(Into::into)
}
#[napi]
pub fn open(handle: u32, seq: u32, packet: Buffer) -> Result<Buffer> {
    map(core::open(handle, seq, &packet)).map(Into::into)
}
#[napi]
pub fn free(handle: u32) {
    core::free(handle);
}
