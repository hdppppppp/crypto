/** 只处理公开 JWK 字段和紧凑 JWE 密文。调用方须同步写入和校验，用后清空缓冲区。 */
export interface WebJwe extends WebAssembly.Exports {
  memory: WebAssembly.Memory;
  jwe_buffer(): number;
  jwe_capacity(): number;
  /** 写入 n.kid.thumbprint 后返回 RSA 密文长度（字节），无效时为 0。 */
  jwe_key(length: number): number;
  /** 请求传入已校验的 RSA 字节数，dir 响应传 0。返回 1 表示已就绪。 */
  jwe_begin(wrappedKeyBytes: number): number;
  /** 逐段同步输入，最后一次 end 为 1。返回 0 表示错误，本次状态立即失效。 */
  jwe_push(length: number, end: 0 | 1): number;
}
