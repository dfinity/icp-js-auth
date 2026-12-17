import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { parseDerivationOriginFile } from '../../src/client/derivation-origin.ts';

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
  const CACHE_KEY = 'icp-sdk-auth:declared-derivation-origin';

  /** A fresh copy of the module, so each test starts without a read on the page. */
  const freshRead = async () => {
    vi.resetModules();
    const { readDeclaredDerivationOrigin } = await import('../../src/client/derivation-origin.ts');
    return readDeclaredDerivationOrigin;
  };

  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('waits for the file on a first visit and caches what it declares', async () => {
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('https://declared.example.com\n')));
    const read = await freshRead();

    const declaredOrigin = read();

    expect(declaredOrigin).toBeInstanceOf(Promise);
    await expect(declaredOrigin).resolves.toBe('https://declared.example.com');
    expect(localStorage.getItem(CACHE_KEY)).toBe('https://declared.example.com');
  });

  it('uses a cached declaration at once and refreshes the cache for the next page load', async () => {
    localStorage.setItem(CACHE_KEY, 'https://cached.example.com');
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('https://declared.example.com\n')));
    const read = await freshRead();

    expect(read()).toBe('https://cached.example.com');
    await vi.waitFor(() =>
      expect(localStorage.getItem(CACHE_KEY)).toBe('https://declared.example.com'),
    );
    expect(read()).toBe('https://cached.example.com');
  });

  it('caches that a missing file declares nothing', async () => {
    localStorage.setItem(CACHE_KEY, 'https://cached.example.com');
    vi.stubGlobal('fetch', () => Promise.resolve(new Response(null, { status: 404 })));
    const read = await freshRead();

    read();

    await vi.waitFor(() => expect(localStorage.getItem(CACHE_KEY)).toBe(''));
  });

  it.each([
    ['a failed request', () => Promise.reject(new TypeError('Failed to fetch'))],
    ['a 503', () => Promise.resolve(new Response(null, { status: 503 }))],
    ['a 429', () => Promise.resolve(new Response(null, { status: 429 }))],
  ])('keeps the cache after %s', async (_, respond) => {
    localStorage.setItem(CACHE_KEY, 'https://cached.example.com');
    const fetchFile = vi.fn(respond);
    vi.stubGlobal('fetch', fetchFile);
    const read = await freshRead();

    expect(read()).toBe('https://cached.example.com');
    await vi.waitFor(() => expect(fetchFile).toHaveBeenCalled());
    await Promise.resolve();

    expect(localStorage.getItem(CACHE_KEY)).toBe('https://cached.example.com');
  });

  it('warns on a short body that is not an origin, and declares nothing', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('https://EXAMPLE.com\n')));
    const read = await freshRead();

    await expect(read()).resolves.toBeUndefined();

    expect(warn).toHaveBeenCalledWith(expect.stringContaining('"https://EXAMPLE.com"'));
    expect(localStorage.getItem(CACHE_KEY)).toBe('');
    warn.mockRestore();
  });

  it('declares nothing without a warning when an html page is served', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('<!doctype html><html></html>')));
    const read = await freshRead();

    await expect(read()).resolves.toBeUndefined();

    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it('stops reading a body past 512 bytes and declares nothing', async () => {
    let pulls = 0;
    const body = new ReadableStream<Uint8Array>({
      pull: (controller) => {
        pulls++;
        controller.enqueue(new Uint8Array(400));
      },
    });
    vi.stubGlobal('fetch', () => Promise.resolve(new Response(body)));
    const read = await freshRead();

    await expect(read()).resolves.toBeUndefined();
    expect(pulls).toBeLessThan(10);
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
    const read = await freshRead();

    const declaredOrigin = read();
    await vi.advanceTimersByTimeAsync(2_999);
    expect(signal?.aborted).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(signal?.aborted).toBe(true);

    await expect(declaredOrigin).resolves.toBeUndefined();
  });

  it('returns the value of a finished read directly instead of a promise', async () => {
    vi.stubGlobal('fetch', () => Promise.resolve(new Response(null, { status: 404 })));
    const read = await freshRead();

    await read();

    expect(read()).not.toBeInstanceOf(Promise);
  });
});
