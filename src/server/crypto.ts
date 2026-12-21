import { blake3 } from '@noble/hashes/blake3';
import { utf8ToBase64 } from '../shared/subscription.ts';

export function randomAlphaNum(length: number, lowerOnly = false): string {
  const alphabet = lowerOnly
    ? 'abcdefghijklmnopqrstuvwxyz0123456789'
    : 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  let out = '';
  for (let i = 0; i < length; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

export function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function jsEscape(value: string): string {
  return String(value || '')
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "\\'")
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '');
}

/**
 * Official Cloudflare Wrangler Pages Direct Upload asset hash:
 * blake3(base64(file_bytes) + extensionWithoutDot).slice(0, 32)
 */
export function computePagesAssetHash(
  textContent: string,
  extWithoutDot: string
): { base64Value: string; hashHex: string } {
  const base64Value = utf8ToBase64(textContent);
  const inputBytes = new TextEncoder().encode(base64Value + extWithoutDot);
  const digest = blake3(inputBytes, { dkLen: 32 });
  const fullHex = Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
  return { base64Value, hashHex: fullHex.slice(0, 32) };
}
