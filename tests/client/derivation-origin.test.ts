import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  parseDerivationOriginFile,
  readDeclaredDerivationOrigin,
} from '../../src/client/derivation-origin.ts';

describe('parseDerivationOriginFile', () => {
  it.each([
    ['https://example.com', 'https://example.com'],
    ['https://example.com/', 'https://example.com'],
    ['  https://example.com\n', 'https://example.com'],
    ['https://example.com:8443', 'https://example.com:8443'],
  ])('declares the origin in %j', (text, expectedOrigin) => {
    expect(parseDerivationOriginFile(text)).toBe(expectedOrigin);
  });

  it.each([
    [''],
    ['example.com'],
    ['https://example.com/path'],
    ['https://example.com/a/..'],
    ['https://example.com?query=1'],
    ['https://example.com#fragment'],
    ['https://@example.com'],
    ['https://example.com\nhttps://other.example.com'],
    ['<!doctype html><html></html>'],
  ])('declares nothing in %j', (text) => {
    expect(parseDerivationOriginFile(text)).toBeUndefined();
  });
});

describe('readDeclaredDerivationOrigin', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('gives up on a read after 3 seconds and declares nothing', async () => {
    vi.useFakeTimers();
    let signal: AbortSignal | undefined;
    vi.stubGlobal('fetch', (_url: URL, init: RequestInit) => {
      signal = init.signal ?? undefined;
      return new Promise((_resolve, reject) => {
        signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
      });
    });

    const declaredOrigin = readDeclaredDerivationOrigin();
    await vi.advanceTimersByTimeAsync(2_999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(signal?.aborted).toBe(true);

    await expect(declaredOrigin).resolves.toBeUndefined();
  });

  it('returns the value of a finished read directly instead of a promise', async () => {
    await readDeclaredDerivationOrigin();

    expect(readDeclaredDerivationOrigin()).not.toBeInstanceOf(Promise);
  });
});
