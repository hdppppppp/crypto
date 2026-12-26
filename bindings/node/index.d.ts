/** 原生密码对象仅属于本进程。句柄与序号必须是精确整数，序号范围为 0 到 2^24−1。
 * 调用方负责释放句柄、清理返回的私钥和明文缓冲区、共享额度与业务鉴权。
 */
export interface NoiseNative {
  version(): string;
  generatePrivateKey(): Buffer;
  publicKey(privateKey: Buffer): Buffer;
  serverAccept(privateKey: Buffer, hello: Buffer): { handle: number; reply: Buffer };
  clientNew(publicKey: Buffer): number;
  clientHello(handle: number): Buffer;
  clientFinish(handle: number, reply: Buffer): void;
  seal(handle: number, seq: number, message: Buffer): Buffer;
  open(handle: number, seq: number, packet: Buffer): Buffer;
  free(handle: number): void;
}
