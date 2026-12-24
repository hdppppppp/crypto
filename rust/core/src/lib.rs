use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use snow::{HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

pub const SUITE: &str = "Noise_NK_25519_ChaChaPoly_SHA256";
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;
pub const MAX_SEQUENCE: u32 = 1 << 24;
const PROLOGUE: &[u8] = b"tide-engine/app/noise/v1";
const TTL: Duration = Duration::from_secs(30 * 60);
const MAX_HANDLES: usize = 2048;
const WINDOW: usize = 1024;
const HEADER: usize = 16;
const CHUNK: usize = 65535 - 16 - HEADER;

#[derive(Clone, Copy, Debug)]
pub struct CryptoError;
pub type Result<T> = std::result::Result<T, CryptoError>;

impl From<snow::Error> for CryptoError {
    fn from(_: snow::Error) -> Self {
        Self
    }
}

// 只保存进程所属的密码对象；业务鉴权、共享额度与请求原子消费仍在服务端 Valkey 中执行。
// 不实现 Debug 或密钥导出，句柄释放和到期后必须销毁对象，禁止日志记录明文或密钥。
enum State {
    Handshake(Box<HandshakeState>),
    Transport(Box<Transport>),
}
struct Entry {
    expires: Instant,
    state: State,
}
struct Registry {
    next: u32,
    entries: HashMap<u32, Entry>,
}
static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();

fn registry() -> &'static Mutex<Registry> {
    REGISTRY.get_or_init(|| {
        Mutex::new(Registry {
            next: 1,
            entries: HashMap::new(),
        })
    })
}

fn insert(state: State) -> Result<u32> {
    let mut registry = registry().lock().map_err(|_| CryptoError)?;
    registry
        .entries
        .retain(|_, entry| entry.expires > Instant::now());
    if registry.entries.len() >= MAX_HANDLES {
        return Err(CryptoError);
    }
    let id = registry.next;
    registry.next = id.checked_add(1).ok_or(CryptoError)?;
    registry.entries.insert(
        id,
        Entry {
            expires: Instant::now() + TTL,
            state,
        },
    );
    Ok(id)
}

fn with_entry<T>(id: u32, f: impl FnOnce(&mut Entry) -> Result<T>) -> Result<T> {
    let mut registry = registry().lock().map_err(|_| CryptoError)?;
    if registry
        .entries
        .get(&id)
        .is_some_and(|entry| entry.expires <= Instant::now())
    {
        registry.entries.remove(&id);
    }
    f(registry.entries.get_mut(&id).ok_or(CryptoError)?)
}

pub fn free(id: u32) {
    if let Ok(mut registry) = registry().lock() {
        registry.entries.remove(&id);
    }
}

pub fn public_key(private: &[u8]) -> Result<Vec<u8>> {
    // 公钥推导交给 Snow 的密码提供器，不在绑定层重复实现曲线运算。
    if private.len() != 32 {
        return Err(CryptoError);
    }
    let private = Zeroizing::new(private.to_vec());
    let resolver = snow::resolvers::DefaultResolver;
    let mut dh =
        snow::resolvers::CryptoResolver::resolve_dh(&resolver, &snow::params::DHChoice::Curve25519)
            .ok_or(CryptoError)?;
    dh.set(&private);
    Ok(dh.pubkey().to_vec())
}

pub fn generate_private_key() -> Result<Vec<u8>> {
    let keypair = snow::Builder::new(SUITE.parse().map_err(|_| CryptoError)?).generate_keypair()?;
    Ok(keypair.private)
}

pub fn client_new(public: &[u8]) -> Result<u32> {
    if public.len() != 32 {
        return Err(CryptoError);
    }
    let handshake = snow::Builder::new(SUITE.parse().map_err(|_| CryptoError)?)
        .prologue(PROLOGUE)?
        .remote_public_key(public)?
        .build_initiator()?;
    insert(State::Handshake(Box::new(handshake)))
}

pub fn client_hello(id: u32) -> Result<Vec<u8>> {
    with_entry(id, |entry| match &mut entry.state {
        State::Handshake(handshake) => {
            let mut message = vec![0u8; 256];
            let len = handshake.write_message(&[], &mut message)?;
            message.truncate(len);
            Ok(message)
        }
        _ => Err(CryptoError),
    })
}

pub fn client_finish(id: u32, reply: &[u8]) -> Result<()> {
    // 失败后移除握手，调用者只能重新建立会话，不能继续使用部分完成的状态。
    let mut registry = registry().lock().map_err(|_| CryptoError)?;
    let entry = registry.entries.remove(&id).ok_or(CryptoError)?;
    if entry.expires <= Instant::now() || reply.len() > 256 {
        return Err(CryptoError);
    }
    let State::Handshake(mut handshake) = entry.state else {
        return Err(CryptoError);
    };
    let mut payload = Zeroizing::new([0u8; 256]);
    if handshake.read_message(reply, &mut payload[..])? != 0 || !handshake.is_handshake_finished() {
        return Err(CryptoError);
    }
    registry.entries.insert(
        id,
        Entry {
            expires: entry.expires,
            state: State::Transport(Box::new(Transport::new(
                handshake.into_stateless_transport_mode()?,
            ))),
        },
    );
    Ok(())
}

pub fn server_accept(private: &[u8], hello: &[u8]) -> Result<(u32, Vec<u8>)> {
    if private.len() != 32 || hello.len() > 256 {
        return Err(CryptoError);
    }
    let private = Zeroizing::new(private.to_vec());
    let mut handshake = snow::Builder::new(SUITE.parse().map_err(|_| CryptoError)?)
        .prologue(PROLOGUE)?
        .local_private_key(&private)?
        .build_responder()?;
    let mut payload = Zeroizing::new([0u8; 256]);
    if handshake.read_message(hello, &mut payload[..])? != 0 {
        return Err(CryptoError);
    }
    let mut reply = vec![0u8; 256];
    let len = handshake.write_message(&[], &mut reply)?;
    reply.truncate(len);
    if !handshake.is_handshake_finished() {
        return Err(CryptoError);
    }
    let id = insert(State::Transport(Box::new(Transport::new(
        handshake.into_stateless_transport_mode()?,
    ))))?;
    Ok((id, reply))
}

#[derive(Default)]
struct Window {
    high: Option<u32>,
    bits: [u64; 16],
}

impl Window {
    fn check(&self, seq: u32) -> Result<()> {
        if seq >= MAX_SEQUENCE {
            return Err(CryptoError);
        }
        if let Some(high) = self.high {
            if seq <= high {
                let age = (high - seq) as usize;
                if age >= WINDOW || self.bits[age / 64] & (1 << (age % 64)) != 0 {
                    return Err(CryptoError);
                }
            }
        }
        Ok(())
    }

    fn mark(&mut self, seq: u32) -> Result<()> {
        self.check(seq)?;
        if let Some(high) = self.high {
            if seq > high {
                let shift = (seq - high) as usize;
                let old = self.bits;
                self.bits = [0; 16];
                if shift < WINDOW {
                    for age in 0..(WINDOW - shift) {
                        if old[age / 64] & (1 << (age % 64)) != 0 {
                            let next = age + shift;
                            self.bits[next / 64] |= 1 << (next % 64);
                        }
                    }
                }
                self.high = Some(seq);
            }
        } else {
            self.high = Some(seq);
        }
        let age = (self.high.ok_or(CryptoError)? - seq) as usize;
        self.bits[age / 64] |= 1 << (age % 64);
        Ok(())
    }
}

struct Transport {
    state: StatelessTransportState,
    sent: Window,
    received: Window,
}
impl Transport {
    fn new(state: StatelessTransportState) -> Self {
        Self {
            state,
            sent: Window::default(),
            received: Window::default(),
        }
    }
}

fn header(seq: u32, index: u16, count: u16, total: usize) -> [u8; HEADER] {
    let mut bytes = [0u8; HEADER];
    bytes[..4].copy_from_slice(b"TND1");
    bytes[4..8].copy_from_slice(&seq.to_be_bytes());
    bytes[8..10].copy_from_slice(&index.to_be_bytes());
    bytes[10..12].copy_from_slice(&count.to_be_bytes());
    bytes[12..16].copy_from_slice(&(total as u32).to_be_bytes());
    bytes
}

/** 分片只负责应用报文边界；每片均由 Snow 加密，并认证序号、位置、总片数和总长度。 */
pub fn seal(id: u32, seq: u32, message: &[u8]) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE {
        return Err(CryptoError);
    }
    with_entry(id, |entry| {
        let State::Transport(transport) = &mut entry.state else {
            return Err(CryptoError);
        };
        // 在调用密码库前烧掉发送编号；即使中途失败也不能复用同一方向的 nonce。
        transport.sent.mark(seq)?;
        let count = message.len().max(1).div_ceil(CHUNK) as u16;
        let mut packet = header(seq, 0, count, message.len()).to_vec();
        for index in 0..count {
            let start = index as usize * CHUNK;
            let end = (start + CHUNK).min(message.len());
            let mut plain = Zeroizing::new(header(seq, index, count, message.len()).to_vec());
            plain.extend_from_slice(&message[start..end]);
            let mut encrypted = vec![0u8; plain.len() + 16];
            let len = transport.state.write_message(
                u64::from(seq) * 1024 + u64::from(index),
                &plain,
                &mut encrypted,
            )?;
            packet.extend_from_slice(&(len as u16).to_be_bytes());
            packet.extend_from_slice(&encrypted[..len]);
        }
        Ok(packet)
    })
}

pub fn open(id: u32, seq: u32, packet: &[u8]) -> Result<Vec<u8>> {
    if packet.len() < HEADER || packet.len() > MAX_MESSAGE + 32768 {
        return Err(CryptoError);
    }
    let count = u16::from_be_bytes([packet[10], packet[11]]);
    let total = u32::from_be_bytes(packet[12..16].try_into().map_err(|_| CryptoError)?) as usize;
    if total > MAX_MESSAGE
        || count as usize != total.max(1).div_ceil(CHUNK)
        || packet[..HEADER] != header(seq, 0, count, total)
    {
        return Err(CryptoError);
    }
    with_entry(id, |entry| {
        let State::Transport(transport) = &mut entry.state else {
            return Err(CryptoError);
        };
        transport.received.check(seq)?;
        let mut result = Zeroizing::new(Vec::with_capacity(total));
        let mut offset = HEADER;
        for index in 0..count {
            let prefix = packet.get(offset..offset + 2).ok_or(CryptoError)?;
            let len = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
            offset += 2;
            let encrypted = packet.get(offset..offset + len).ok_or(CryptoError)?;
            offset += len;
            let expected = CHUNK.min(total.saturating_sub(index as usize * CHUNK));
            if len != HEADER + expected + 16 {
                return Err(CryptoError);
            }
            let mut plain = Zeroizing::new(vec![0u8; len]);
            let size = transport.state.read_message(
                u64::from(seq) * 1024 + u64::from(index),
                encrypted,
                &mut plain,
            )?;
            if size != HEADER + expected || plain[..HEADER] != header(seq, index, count, total) {
                return Err(CryptoError);
            }
            result.extend_from_slice(&plain[HEADER..size]);
        }
        if offset != packet.len() || result.len() != total {
            return Err(CryptoError);
        }
        transport.received.mark(seq)?;
        Ok(std::mem::take(&mut *result))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (u32, u32) {
        let private = Zeroizing::new(generate_private_key().unwrap());
        let client = client_new(&public_key(&private).unwrap()).unwrap();
        let (server, reply) = server_accept(&private, &client_hello(client).unwrap()).unwrap();
        client_finish(client, &reply).unwrap();
        (client, server)
    }

    #[test]
    fn roundtrip_parallel_order_and_large_message() {
        let (client, server) = pair();
        for size in [0, 1, CHUNK, CHUNK + 1, 8 * 1024 * 1024] {
            let message = vec![7; size];
            let seq = (size % 900) as u32;
            let wire = seal(client, seq, &message).unwrap();
            assert_eq!(open(server, seq, &wire).unwrap(), message);
            assert_eq!(
                open(client, seq, &seal(server, seq, b"reply").unwrap()).unwrap(),
                b"reply"
            );
        }
        free(client);
        free(server);
    }

    #[test]
    fn rejects_duplicate_send_receive_and_released_handle() {
        let (client, server) = pair();
        let wire = seal(client, 3, b"request").unwrap();
        assert!(seal(client, 3, b"again").is_err());
        assert_eq!(open(server, 3, &wire).unwrap(), b"request");
        assert!(open(server, 3, &wire).is_err());
        assert!(seal(client, MAX_SEQUENCE, b"limit").is_err());
        free(client);
        free(server);
        assert!(seal(client, 4, b"released").is_err());
    }

    #[test]
    fn frame_boundaries_are_part_of_the_authenticated_message() {
        let (client, server) = pair();
        let wire = seal(client, 0, &vec![9; CHUNK + 1]).unwrap();
        assert!(open(server, 1, &wire).is_err());
        assert!(open(server, 0, &wire[..wire.len() - 1]).is_err());
        assert_eq!(open(server, 0, &wire).unwrap().len(), CHUNK + 1);
        free(client);
        free(server);
    }

    #[test]
    fn encrypted_fragment_mutation_is_rejected_before_plaintext_returns() {
        let (client, server) = pair();
        let plain = vec![0x5a; CHUNK + 64];
        let mut wire = seal(client, 11, &plain).unwrap();
        *wire.last_mut().unwrap() ^= 1;
        assert!(open(server, 11, &wire).is_err());
        free(client);
        free(server);
    }
}
