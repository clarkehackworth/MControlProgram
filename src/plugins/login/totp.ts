/** Time-based one-time passwords (RFC 6238). */
import { createHmac } from 'node:crypto';

export interface TotpSpec { key: Buffer; algorithm: 'sha1' | 'sha256' | 'sha512'; digits: number; period: number }

function base32(s: string): Buffer {
  const clean = s.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (!clean || /[^A-Z2-7]/.test(clean)) throw new Error('the TOTP secret is not valid base32 (letters A-Z and digits 2-7)');
  const out: number[] = [];
  let bits = 0, value = 0;
  for (const c of clean) {
    value = ((value << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c)) & 0xfff;
    if ((bits += 5) >= 8) out.push((value >> (bits -= 8)) & 0xff);
  }
  return Buffer.from(out);
}

/** A base32 secret, or the whole `otpauth://totp/…` address behind a QR code. */
export function parseTotp(secret: string): TotpSpec {
  if (!/^otpauth:/i.test(secret.trim())) return { key: base32(secret), algorithm: 'sha1', digits: 6, period: 30 };
  const u = new URL(secret.trim());
  if (u.hostname.toLowerCase() !== 'totp') throw new Error('only time-based codes (otpauth://totp/…) are supported');
  const algorithm = (u.searchParams.get('algorithm') ?? 'sha1').toLowerCase().replace('-', '') as TotpSpec['algorithm'];
  const digits = Number(u.searchParams.get('digits') ?? 6), period = Number(u.searchParams.get('period') ?? 30);
  if (!['sha1', 'sha256', 'sha512'].includes(algorithm) || !(digits >= 6 && digits <= 8) || !(period >= 10 && period <= 300)) throw new Error('unsupported TOTP settings in the otpauth address');
  return { key: base32(u.searchParams.get('secret') ?? ''), algorithm, digits, period };
}

export function totpAt(t: TotpSpec, ms: number): string {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(ms / 1000 / t.period)));
  const h = createHmac(t.algorithm, t.key).update(counter).digest();
  const n = h.readUInt32BE(h[h.length - 1]! & 15) & 0x7fffffff;
  return String(n % 10 ** t.digits).padStart(t.digits, '0');
}

const lastStep = new Map<string, number>(); // secret → last time step used: sites refuse a code twice
/** How long to wait before a code is unused and valid long enough to be typed and sent. */
export function totpWaitMs(secret: string, t: TotpSpec, now = Date.now()): number {
  const len = t.period * 1000, step = Math.floor(now / len), left = len - (now % len);
  return lastStep.get(secret) === step || left < 4_000 ? left + 250 : 0;
}
/** The current code; wait `totpWaitMs` first. */
export function nextTotp(secret: string, t: TotpSpec, now = Date.now()): string {
  lastStep.set(secret, Math.floor(now / 1000 / t.period));
  return totpAt(t, now);
}
