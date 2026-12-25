// Browsers offer their own SHA-256 only on HTTPS pages, and many people open
// Snaphound over plain HTTP in their own network. It also wants the whole
// file in memory, while this one reads piece by piece.

const K = new Uint32Array(64);
const H = new Uint32Array(8);
{
  const frac = (x: number) => ((x - Math.floor(x)) * 2 ** 32) | 0;
  let n = 0;
  for (let c = 2; n < 64; c++) {
    let prime = true;
    for (let d = 2; d * d <= c; d++) if (c % d === 0) prime = false;
    if (!prime) continue;
    if (n < 8) H[n] = frac(Math.sqrt(c));
    K[n++] = frac(Math.cbrt(c));
  }
}

const rotate = (x: number, n: number) => (x >>> n) | (x << (32 - n));

export class Sha256 {
  private state = H.slice();
  private words = new Uint32Array(64);
  private tail = new Uint8Array(64);
  private filled = 0;
  private length = 0;

  private block(data: Uint8Array, at: number) {
    const w = this.words;
    for (let i = 0; i < 16; i++, at += 4) w[i] = (data[at]! << 24) | (data[at + 1]! << 16) | (data[at + 2]! << 8) | data[at + 3]!;
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15]!;
      const y = w[i - 2]!;
      w[i] = w[i - 16]! + (rotate(x, 7) ^ rotate(x, 18) ^ (x >>> 3)) + w[i - 7]! + (rotate(y, 17) ^ rotate(y, 19) ^ (y >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = this.state as unknown as [number, number, number, number, number, number, number, number];
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rotate(e, 6) ^ rotate(e, 11) ^ rotate(e, 25)) + ((e & f) ^ (~e & g)) + K[i]! + w[i]!) | 0;
      const t2 = ((rotate(a, 2) ^ rotate(a, 13) ^ rotate(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    const s = this.state;
    [a, b, c, d, e, f, g, h].forEach((v, i) => (s[i] = s[i]! + v));
  }

  update(data: Uint8Array): this {
    this.length += data.length;
    let at = 0;
    if (this.filled > 0) {
      at = Math.min(64 - this.filled, data.length);
      this.tail.set(data.subarray(0, at), this.filled);
      this.filled += at;
      if (this.filled < 64) return this;
      this.block(this.tail, 0);
      this.filled = 0;
    }
    for (; at + 64 <= data.length; at += 64) this.block(data, at);
    this.tail.set(data.subarray(at));
    this.filled = data.length - at;
    return this;
  }

  hex(): string {
    const { length } = this;
    const pad = new Uint8Array((this.filled < 56 ? 64 : 128) - this.filled);
    pad[0] = 0x80;
    const view = new DataView(pad.buffer);
    view.setUint32(pad.length - 8, Math.floor(length / 2 ** 29));
    view.setUint32(pad.length - 4, (length * 8) >>> 0);
    this.update(pad);
    return Array.from(this.state, (v) => v.toString(16).padStart(8, '0')).join('');
  }
}

/** Computes the hash of a file on this computer. The file is not uploaded. */
export async function hashFile(file: File, onProgress: (share: number) => void, signal: AbortSignal): Promise<string> {
  const hash = new Sha256();
  const step = 4 << 20;
  for (let at = 0; at < file.size; at += step) {
    const piece = await file.slice(at, at + step).arrayBuffer();
    signal.throwIfAborted();
    hash.update(new Uint8Array(piece));
    onProgress(Math.min(1, (at + step) / file.size));
  }
  return hash.hex();
}
