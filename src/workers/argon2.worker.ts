import { argon2id } from 'hash-wasm';

type Params = {
  parallelism: number;
  iterations: number;
  memorySize: number;
  hashLength: number;
};

addEventListener('message', async (e: MessageEvent<{ password: string; salt: number[]; params: Params }>) => {
  try {
    const { password, salt, params } = e.data;
    const result = await argon2id({
      password,
      salt: new Uint8Array(salt),
      parallelism: params.parallelism,
      iterations: params.iterations,
      memorySize: params.memorySize,
      hashLength: params.hashLength,
      outputType: 'binary',
    });
    self.postMessage({ success: true, hash: result.buffer });
  } catch (err) {
    self.postMessage({ success: false, error: err instanceof Error ? err.message : String(err) });
  }
});
