//! Web JWE 的公开参数和紧凑序列化校验。加解密、随机数和指纹计算仍由 jose 与 Web Crypto 完成。
//! 这里只接收公钥参数和密文，禁止传入业务明文、JWT、私钥或一次性响应密钥。

use std::cell::RefCell;

const BUFFER_SIZE: usize = 32 * 1024;
const MAX_WIRE: usize = 32 * 1024 * 1024;
// 与共享契约和 Android 的 JWE Compact 校验一致，按第一段编码后的字符数计。
const MAX_HEADER: usize = 512;

fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

// RFC 4648 §3.5 的尾部空位必须为零，避免同一串字节拥有多种线上表示。
fn byte_count(chars: usize, last: u8) -> Option<usize> {
    match chars % 4 {
        1 => None,
        2 if last & 15 != 0 => None,
        3 if last & 3 != 0 => None,
        _ => Some(chars * 6 / 8),
    }
}

fn decoded_len(input: &[u8]) -> Option<usize> {
    let last = input.iter().try_fold(0, |_, &byte| sextet(byte))?;
    byte_count(input.len(), last)
}

// 输入为 JWK 的 n、kid 和 Web Crypto 计算的 RFC 7638 指纹，用点分隔。
// 公钥指纹一致只表示配置内部自洽，首次取得配置仍须依赖可信 HTTPS。
fn public_key(input: &[u8]) -> Option<usize> {
    let mut fields = input.split(|&b| b == b'.');
    let n = fields.next()?;
    let kid = fields.next()?;
    let actual = fields.next()?;
    if fields.next().is_some() || kid != actual || decoded_len(kid)? != 32 {
        return None;
    }
    let bytes = decoded_len(n)?;
    if !(384..=512).contains(&bytes) {
        return None;
    }

    // Base64urlUInt 必须是最短无符号表示。384 字节的首位必须为 1 才达到 3072 位。
    let first = (sextet(n[0])? << 2) | (sextet(n[1])? >> 4);
    if first == 0 || (bytes == 384 && first < 128) {
        return None;
    }
    Some(bytes)
}

#[derive(Default)]
struct Frame {
    wrapped_key_bytes: usize,
    total: usize,
    part: u8,
    chars: usize,
    last: u8,
}

impl Frame {
    // RFC 7516 紧凑格式共有五段。响应使用 dir，第二段必须为空。
    fn valid_part(&self) -> bool {
        let Some(bytes) = byte_count(self.chars, self.last) else {
            return false;
        };
        match self.part {
            0 => bytes > 0 && self.chars <= MAX_HEADER,
            1 => bytes == self.wrapped_key_bytes,
            2 => bytes == 12,
            3 => bytes > 0,
            4 => bytes == 16,
            _ => false,
        }
    }

    fn push(&mut self, input: &[u8], end: bool) -> bool {
        if input.is_empty() || input.len() > MAX_WIRE - self.total {
            return false;
        }
        self.total += input.len();
        for &byte in input {
            if byte == b'.' {
                if self.part == 4 || !self.valid_part() {
                    return false;
                }
                self.part += 1;
                self.chars = 0;
                self.last = 0;
            } else if let Some(value) = sextet(byte) {
                self.chars += 1;
                self.last = value;
                if self.part == 0 && self.chars > MAX_HEADER {
                    return false;
                }
            } else {
                return false;
            }
        }
        !end || (self.part == 4 && self.valid_part())
    }
}

thread_local! {
    // 每个 WASM 实例同步校验一条报文，不能跨 await 持有校验状态。
    // 浏览器只写固定缓冲区，Rust 不接收外部指针或按报文长度分配内存。
    static BUFFER: RefCell<[u8; BUFFER_SIZE]> = const { RefCell::new([0; BUFFER_SIZE]) };
    static CURRENT: RefCell<Option<Frame>> = const { RefCell::new(None) };
}

#[no_mangle]
pub extern "C" fn jwe_buffer() -> *mut u8 {
    BUFFER.with(|buffer| buffer.as_ptr().cast())
}

#[no_mangle]
pub extern "C" fn jwe_capacity() -> usize {
    BUFFER_SIZE
}

#[no_mangle]
pub extern "C" fn jwe_key(len: usize) -> usize {
    BUFFER.with(|buffer| {
        buffer
            .borrow()
            .get(..len)
            .and_then(public_key)
            .unwrap_or_default()
    })
}

#[no_mangle]
pub extern "C" fn jwe_begin(wrapped_key_bytes: usize) -> bool {
    let valid = matches!(wrapped_key_bytes, 0 | 384..=512);
    CURRENT.with(|current| {
        *current.borrow_mut() = valid.then_some(Frame {
            wrapped_key_bytes,
            ..Frame::default()
        });
    });
    valid
}

#[no_mangle]
pub extern "C" fn jwe_push(len: usize, end: u32) -> bool {
    CURRENT.with(|current| {
        // 失败、结束或非法入参都会消费当前状态，避免下一次调用把残片拼到新报文。
        let Some(mut frame) = current.take() else {
            return false;
        };
        let valid = end <= 1
            && BUFFER.with(|buffer| {
                buffer
                    .borrow()
                    .get(..len)
                    .is_some_and(|input| frame.push(input, end == 1))
            });
        if valid && end == 0 {
            *current.borrow_mut() = Some(frame);
        }
        valid
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: &str) -> Option<usize> {
        let kid = "A".repeat(43);
        public_key(format!("{n}.{kid}.{kid}").as_bytes())
    }

    #[test]
    fn canonical_key_bounds() {
        assert_eq!(key(&format!("g{}", "A".repeat(511))), Some(384));
        assert_eq!(key(&format!("g{}", "A".repeat(682))), Some(512));
        assert_eq!(key(&format!("AQ{}", "A".repeat(512))), Some(385));
        for n in ["f".repeat(512), "A".repeat(683), "g".repeat(684)] {
            assert_eq!(key(&n), None);
        }
    }

    #[test]
    fn canonical_tail() {
        assert_eq!(decoded_len(b"AA"), Some(1));
        assert_eq!(decoded_len(b"AAA"), Some(2));
        assert_eq!(decoded_len(b"____"), Some(3));
        for invalid in ["A", "AB", "AAB", "AA=", "AA+", "AA/", "A A"] {
            assert_eq!(decoded_len(invalid.as_bytes()), None);
        }
    }

    #[test]
    fn split_at_every_byte() {
        let text = b"e30..AAAAAAAAAAAAAAAA.AA.AAAAAAAAAAAAAAAAAAAAAA";
        for pos in 1..text.len() {
            let mut frame = Frame::default();
            assert!(frame.push(&text[..pos], false));
            assert!(frame.push(&text[pos..], true));
        }
    }

    #[test]
    fn protected_header_limit_survives_chunk_boundaries() {
        let mut frame = Frame::default();
        assert!(frame.push(&[b'A'; 512], false));
        assert!(frame.push(b"..AAAAAAAAAAAAAAAA.AA.AAAAAAAAAAAAAAAAAAAAAA", true));
        let mut frame = Frame::default();
        assert!(frame.push(&[b'A'; 512], false));
        assert!(!frame.push(b"AA", false));
    }

    #[test]
    fn total_wire_bound() {
        let mut frame = Frame {
            total: MAX_WIRE - 1,
            part: 3,
            ..Frame::default()
        };
        assert!(frame.push(b"A", false));
        assert!(!frame.push(b"A", false));
    }
}
