/** 原生密码对象仅属于本进程；调用方必须管理到期、释放、共享额度与业务鉴权。 */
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
