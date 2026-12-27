use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use snow::{HandshakeState, StatelessTransportState};
use zeroize::Zeroizing;

pub const SUITE: &str = "Noise_NK_25519_ChaChaPoly_SHA256";
pub const MAX_MESSAGE: usize = 32 * 1024 * 1024;
pub const MAX_SEQUENCE: u32 = 1 << 24;
const PROLOGUE: &[u8] = b"tide-engine/app/noise/v1";
const TTL: Duration = Duration::from_secs(30 * 60);
const HANDSHAKE_TTL: Duration = Duration::from_secs(30);
const MAX_HANDLES: usize = 2048;
const WINDOW: usize = 1024;
const WORD_BITS: usize = u64::BITS as usize;
const HEADER: usize = 16;
const TAG: usize = 16;
const CHUNK: usize = u16::MAX as usize - TAG - HEADER;
const NONCE_STRIDE: u64 = 1024;

// Noise NK v1 两次握手都只发送临时公钥和空载荷的认证标签，不允许附带业务数据。
pub const HELLO_LEN: usize = 32 + TAG;
pub const MAX_PACKET: usize = packet_len(MAX_MESSAGE);

const fn chunk_count(total: usize) -> usize {
    if total == 0 {
        1
    } else {
        total.div_ceil(CHUNK)
    }
}

// 仅在 total 已受 MAX_MESSAGE 限制后调用。分片数不得跨进下一条消息的 nonce 区间。
const fn packet_len(total: usize) -> usize {
    HEADER + total + chunk_count(total) * (2 + HEADER + TAG)
}
const _: () = assert!(chunk_count(MAX_MESSAGE) <= NONCE_STRIDE as usize);

fn nonce(seq: u32, index: u16) -> u64 {
    u64::from(seq) * NONCE_STRIDE + u64::from(index)
}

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
    Transport(Arc<Mutex<Transport>>),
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
    let now = Instant::now();
    registry.entries.retain(|_, entry| entry.expires > now);
    if registry.entries.len() >= MAX_HANDLES {
        return Err(CryptoError);
    }
    let id = registry.next;
    registry.next = id.checked_add(1).ok_or(CryptoError)?;
    // 未完成握手只短暂占用句柄，不能长期持有临时密钥。
    let expires = now
        + match &state {
            State::Handshake(_) => HANDSHAKE_TTL,
            State::Transport(_) => TTL,
        };
    registry.entries.insert(id, Entry { expires, state });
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

fn with_transport<T>(id: u32, f: impl FnOnce(&mut Transport) -> Result<T>) -> Result<T> {
    // 不能持有注册表锁等待会话锁。不同句柄可以并行，同一会话的窗口和报文仍整体串行。
    let session = with_entry(id, |entry| match &entry.state {
        State::Transport(session) => Ok(Arc::clone(session)),
        State::Handshake(_) => Err(CryptoError),
    })?;
    let mut transport = session.lock().map_err(|_| CryptoError)?;

    // 等锁期间可能已过期或释放。编号永不复用，复查成功才算进入在途操作。
    with_entry(id, |_| Ok(()))?;
    f(&mut transport)
}

/** 从注册表撤下句柄，禁止新操作。已进入处理的报文在返回时释放最后一份引用。 */
pub fn free(id: u32) {
    if let Ok(mut registry) = registry().lock() {
        registry.entries.remove(&id);
    }
}

fn validate_key(key: &[u8]) -> Result<()> {
    // 拒绝未填充或以重复字节占位的配置，密钥仍须由系统随机源生成。
    if key.len() != 32 || key.iter().all(|byte| *byte == key[0]) {
        return Err(CryptoError);
    }
    Ok(())
}

pub fn public_key(private: &[u8]) -> Result<Vec<u8>> {
    // 公钥推导交给 Snow 的密码提供器，不在绑定层重复实现曲线运算。
    validate_key(private)?;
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
    validate_key(public)?;
    let handshake = snow::Builder::new(SUITE.parse().map_err(|_| CryptoError)?)
        .prologue(PROLOGUE)?
        .remote_public_key(public)?
        .build_initiator()?;
    insert(State::Handshake(Box::new(handshake)))
}

pub fn client_hello(id: u32) -> Result<Vec<u8>> {
    with_entry(id, |entry| match &mut entry.state {
        State::Handshake(handshake) => {
            let mut message = vec![0u8; HELLO_LEN];
            if handshake.write_message(&[], &mut message)? != HELLO_LEN {
                return Err(CryptoError);
            }
            Ok(message)
        }
        _ => Err(CryptoError),
    })
}

pub fn client_finish(id: u32, reply: &[u8]) -> Result<()> {
    // 失败后移除握手，调用者只能重新建立会话，不能继续使用部分完成的状态。
    let mut registry = registry().lock().map_err(|_| CryptoError)?;
    let entry = registry.entries.remove(&id).ok_or(CryptoError)?;
    if entry.expires <= Instant::now() || reply.len() != HELLO_LEN {
        return Err(CryptoError);
    }
    let State::Handshake(mut handshake) = entry.state else {
        return Err(CryptoError);
    };
    let mut payload = Zeroizing::new([0u8; HELLO_LEN]);
    if handshake.read_message(reply, &mut payload[..])? != 0 || !handshake.is_handshake_finished() {
        return Err(CryptoError);
    }
    registry.entries.insert(
        id,
        Entry {
            expires: Instant::now() + TTL,
            state: State::established(*handshake)?,
        },
    );
    Ok(())
}

pub fn server_accept(private: &[u8], hello: &[u8]) -> Result<(u32, Vec<u8>)> {
    validate_key(private)?;
    if hello.len() != HELLO_LEN {
        return Err(CryptoError);
    }
    let private = Zeroizing::new(private.to_vec());
    let mut handshake = snow::Builder::new(SUITE.parse().map_err(|_| CryptoError)?)
        .prologue(PROLOGUE)?
        .local_private_key(&private)?
        .build_responder()?;
    let mut payload = Zeroizing::new([0u8; HELLO_LEN]);
    if handshake.read_message(hello, &mut payload[..])? != 0 {
        return Err(CryptoError);
    }
    let mut reply = vec![0u8; HELLO_LEN];
    let len = handshake.write_message(&[], &mut reply)?;
    if len != HELLO_LEN || !handshake.is_handshake_finished() {
        return Err(CryptoError);
    }
    let id = insert(State::established(handshake)?)?;
    Ok((id, reply))
}

#[derive(Default)]
struct Window {
    high: Option<u32>,
    bits: [u64; WINDOW / WORD_BITS],
}

impl Window {
    fn check(&self, seq: u32) -> Result<()> {
        if seq >= MAX_SEQUENCE {
            return Err(CryptoError);
        }
        if let Some(high) = self.high {
            if seq <= high {
                let age = (high - seq) as usize;
                if age >= WINDOW || self.bits[age / WORD_BITS] & (1 << (age % WORD_BITS)) != 0 {
                    return Err(CryptoError);
                }
            }
        }
        Ok(())
    }

    // 位下标是距最高编号的距离。按整字移动后由低到高传递进位，避免每个小包都扫描 1024 位。
    fn advance(&mut self, shift: usize) {
        if shift >= WINDOW {
            self.bits.fill(0);
            return;
        }
        let words = shift / WORD_BITS;
        if words != 0 {
            let keep = self.bits.len() - words;
            self.bits.copy_within(..keep, words);
            self.bits[..words].fill(0);
        }
        let bits = shift % WORD_BITS;
        if bits != 0 {
            let mut carry = 0;
            for word in &mut self.bits[words..] {
                let previous = *word;
                *word = (previous << bits) | carry;
                carry = previous >> (WORD_BITS - bits);
            }
        }
    }

    fn mark(&mut self, seq: u32) -> Result<()> {
        self.check(seq)?;
        if let Some(high) = self.high {
            if seq > high {
                self.advance((seq - high) as usize);
                self.high = Some(seq);
            }
        } else {
            self.high = Some(seq);
        }
        let age = (self.high.ok_or(CryptoError)? - seq) as usize;
        self.bits[age / WORD_BITS] |= 1 << (age % WORD_BITS);
        Ok(())
    }
}

struct Transport {
    state: StatelessTransportState,
    sent: Window,
    received: Window,
}
impl State {
    fn established(handshake: HandshakeState) -> Result<Self> {
        let transport = Transport {
            state: handshake.into_stateless_transport_mode()?,
            sent: Window::default(),
            received: Window::default(),
        };
        Ok(Self::Transport(Arc::new(Mutex::new(transport))))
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
    with_transport(id, |transport| {
        // 在调用密码库前烧掉发送编号；即使中途失败也不能复用同一方向的 nonce。
        transport.sent.mark(seq)?;
        let count = chunk_count(message.len()) as u16;
        let mut packet = vec![0u8; packet_len(message.len())];
        packet[..HEADER].copy_from_slice(&header(seq, 0, count, message.len()));
        let mut offset = HEADER;

        // 每条消息只分配一块临时明文，密文直接写入最终位置。末片须按实际长度交给 Snow。
        let mut plain = Zeroizing::new(vec![0u8; HEADER + message.len().min(CHUNK)]);
        for index in 0..count {
            let start = index as usize * CHUNK;
            let end = (start + CHUNK).min(message.len());
            let size = HEADER + end - start;
            plain[..HEADER].copy_from_slice(&header(seq, index, count, message.len()));
            plain[HEADER..size].copy_from_slice(&message[start..end]);
            let len = size + TAG;
            packet[offset..offset + 2].copy_from_slice(&(len as u16).to_be_bytes());
            offset += 2;
            let written = transport.state.write_message(
                nonce(seq, index),
                &plain[..size],
                &mut packet[offset..offset + len],
            )?;
            if written != len {
                return Err(CryptoError);
            }
            offset += len;
        }
        Ok(packet)
    })
}

pub fn open(id: u32, seq: u32, packet: &[u8]) -> Result<Vec<u8>> {
    if !(HEADER..=MAX_PACKET).contains(&packet.len()) {
        return Err(CryptoError);
    }
    let count = u16::from_be_bytes([packet[10], packet[11]]);
    let total = u32::from_be_bytes(packet[12..16].try_into().map_err(|_| CryptoError)?) as usize;
    // 外层长度未经认证，必须先核对实际字节数再为明文分配空间。
    if total > MAX_MESSAGE
        || packet.len() != packet_len(total)
        || count as usize != chunk_count(total)
        || packet[..HEADER] != header(seq, 0, count, total)
    {
        return Err(CryptoError);
    }
    with_transport(id, |transport| {
        transport.received.check(seq)?;
        let state = &transport.state;
        let mut result = Zeroizing::new(Vec::with_capacity(total));
        let mut plain = Zeroizing::new(vec![0u8; HEADER + total.min(CHUNK) + TAG]);
        let mut offset = HEADER;
        for index in 0..count {
            let prefix = packet.get(offset..offset + 2).ok_or(CryptoError)?;
            let len = u16::from_be_bytes([prefix[0], prefix[1]]) as usize;
            offset += 2;
            let encrypted = packet.get(offset..offset + len).ok_or(CryptoError)?;
            offset += len;
            let expected = CHUNK.min(total.saturating_sub(index as usize * CHUNK));
            if len != HEADER + expected + TAG {
                return Err(CryptoError);
            }
            let size = state.read_message(nonce(seq, index), encrypted, &mut plain[..len])?;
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
    fn default_provider_interoperates_with_accelerated_server() {
        // 独立构建旧版客户端，避免两端同时切换提供器掩盖握手或分片兼容性差异。
        let private = Zeroizing::new(generate_private_key().unwrap());
        let public = public_key(&private).unwrap();
        let mut client = snow::Builder::with_resolver(
            SUITE.parse().unwrap(),
            Box::new(snow::resolvers::DefaultResolver),
        )
        .prologue(PROLOGUE)
        .unwrap()
        .remote_public_key(&public)
        .unwrap()
        .build_initiator()
        .unwrap();
        let mut hello = [0u8; HELLO_LEN];
        assert_eq!(client.write_message(&[], &mut hello).unwrap(), HELLO_LEN);
        let (server, reply) = server_accept(&private, &hello).unwrap();
        assert_eq!(client.read_message(&reply, &mut hello).unwrap(), 0);
        let state = State::established(client).unwrap();
        let client = insert(state).unwrap();
        for (seq, size) in [(0, 0), (2, CHUNK + 1), (1, CHUNK), (700, 256 * 1024)] {
            let message = vec![7; size];
            let request = seal(client, seq, &message).unwrap();
            assert_eq!(open(server, seq, &request).unwrap(), message);
            let response = seal(server, seq, &message).unwrap();
            assert_eq!(open(client, seq, &response).unwrap(), message);
        }
        free(client);
        free(server);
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
        // 只有认证完整报文后才能推进接收窗口。
        *wire.last_mut().unwrap() ^= 1;
        assert_eq!(open(server, 11, &wire).unwrap(), plain);
        assert!(open(server, 11, &wire).is_err());
        free(client);
        free(server);
    }

    #[test]
    fn rejects_uninitialized_keys_and_bad_handshakes() {
        for key in [&[0; 32][..], &[1; 32], &[42; 31], &[88; 33]] {
            assert!(public_key(key).is_err());
            assert!(client_new(key).is_err());
            assert!(server_accept(key, &[0; HELLO_LEN]).is_err());
        }
        let private = Zeroizing::new(generate_private_key().unwrap());
        let other = Zeroizing::new(generate_private_key().unwrap());
        let client = client_new(&public_key(&private).unwrap()).unwrap();
        let mut hello = client_hello(client).unwrap();
        assert_eq!(hello.len(), HELLO_LEN);
        assert!(server_accept(&other, &hello).is_err());
        assert!(server_accept(&private, &hello[..HELLO_LEN - 1]).is_err());
        let (server, mut reply) = server_accept(&private, &hello).unwrap();
        hello.push(0);
        assert!(server_accept(&private, &hello).is_err());
        assert_eq!(reply.len(), HELLO_LEN);
        reply[HELLO_LEN - 1] ^= 1;
        assert!(client_finish(client, &reply).is_err());
        reply[HELLO_LEN - 1] ^= 1;
        assert!(client_finish(client, &reply).is_err());
        assert!(seal(client, 0, b"request").is_err());
        free(server);
    }

    #[test]
    fn expires_pending_handshakes_and_established_sessions() {
        let private = Zeroizing::new(generate_private_key().unwrap());
        let pending = client_new(&public_key(&private).unwrap()).unwrap();
        with_entry(pending, |entry| {
            assert!(entry.expires <= Instant::now() + HANDSHAKE_TTL);
            entry.expires = Instant::now();
            Ok(())
        })
        .unwrap();
        assert!(client_hello(pending).is_err());
        let (client, server) = pair();
        let packet = seal(client, 0, b"payload").unwrap();
        for id in [client, server] {
            with_entry(id, |entry| {
                assert!(entry.expires > Instant::now() + HANDSHAKE_TTL);
                entry.expires = Instant::now();
                Ok(())
            })
            .unwrap();
        }
        assert!(open(server, 0, &packet).is_err());
        assert!(seal(client, 1, b"expired").is_err());
    }

    #[test]
    fn rejects_noncanonical_lengths_and_cross_session_frames() {
        let (client, server) = pair();
        let (other_client, other_server) = pair();
        let mut packet = seal(client, 0, b"test").unwrap();
        assert_eq!(packet.len(), packet_len(4));
        assert!(open(other_server, 0, &packet).is_err());
        assert!(open(client, 0, &packet).is_err());
        packet.push(0);
        assert!(open(server, 0, &packet).is_err());
        packet.pop();
        packet[HEADER + 1] ^= 1;
        assert!(open(server, 0, &packet).is_err());
        packet[HEADER + 1] ^= 1;
        assert_eq!(open(server, 0, &packet).unwrap(), b"test");
        let max_count = chunk_count(MAX_MESSAGE) as u16;
        let short = header(1, 0, max_count, MAX_MESSAGE);
        assert!(open(server, 1, &short).is_err());
        assert!(nonce(0, max_count - 1) < nonce(1, 0));
        free(other_client);
        free(other_server);
        free(client);
        free(server);
    }

    #[test]
    fn unrelated_sessions_progress_while_one_message_is_in_flight() {
        use std::sync::mpsc;

        let (client, server) = pair();
        let (other, peer) = pair();
        let (entered, started) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let (done, completed) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                with_transport(client, |_| {
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                    Ok(())
                })
                .unwrap();
            });
            started.recv().unwrap();
            scope.spawn(move || {
                let wire = seal(other, 0, b"independent").unwrap();
                assert_eq!(open(peer, 0, &wire).unwrap(), b"independent");
                free(client);
                done.send(()).unwrap();
            });
            let result = completed.recv_timeout(Duration::from_secs(5));
            release.send(()).unwrap();
            result.unwrap();
        });
        assert!(seal(client, 0, b"after free").is_err());
        free(server);
        free(other);
        free(peer);
    }

    #[test]
    fn concurrent_calls_consume_each_sequence_once() {
        let (client, server) = pair();
        let race = |work: &(dyn Fn() -> Result<Vec<u8>> + Sync)| {
            std::thread::scope(|scope| {
                let first = scope.spawn(work);
                let second = work();
                let first = first.join().unwrap();
                assert_ne!(first.is_ok(), second.is_ok());
                first.or(second).unwrap()
            })
        };
        let payload = vec![0x35; CHUNK * 2 + 1];
        let packet = race(&|| seal(client, 0, &payload));
        assert_eq!(race(&|| open(server, 0, &packet)), payload);
        free(client);
        free(server);
    }

    #[test]
    fn every_window_shift_matches_sequence_membership() {
        // 直接按编号集合推导预期值，覆盖每种跨字进位、整窗淘汰和窗口左侧的第一个过期编号。
        let high = WINDOW as u32;
        let seen = |seq: u32| seq == high || seq % 7 == 2 || seq % 13 == 5;
        for shift in 1..=high + 1 {
            let mut window = Window::default();
            for seq in (1..=high).rev().filter(|&seq| seen(seq)) {
                window.mark(seq).unwrap();
            }
            let next = high + shift;
            window.mark(next).unwrap();
            for seq in shift..=next + 1 {
                let expired = seq <= shift;
                let duplicate = seq == next || (seq <= high && seen(seq));
                assert_eq!(
                    window.check(seq).is_ok(),
                    !expired && !duplicate,
                    "shift={shift}, seq={seq}"
                );
            }
        }
    }

    #[test]
    fn window_rejects_reuse_across_word_and_window_boundaries() {
        let mut window = Window::default();
        for seq in [0, 63, 64, 1023, 65] {
            window.mark(seq).unwrap();
        }
        for seen in [0, 63, 64, 65, 1023] {
            assert!(window.mark(seen).is_err());
        }
        window.mark(1024).unwrap();
        assert!(window.mark(0).is_err());
        window.mark(1).unwrap();
        window.mark(MAX_SEQUENCE - 1).unwrap();
        assert!(window.mark(1025).is_err());
        assert!(window.mark(MAX_SEQUENCE).is_err());
    }
}
