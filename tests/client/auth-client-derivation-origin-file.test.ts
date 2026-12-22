import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthClient } from '../../src/client/auth-client.ts';

vi.mock('@icp-sdk/signer/web', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@icp-sdk/signer/web')>();
  const { FakeTransport } = await import('./fake-transport.ts');
  return { ...actual, PostMessageTransport: FakeTransport };
});

const CACHE_KEY = 'icp-sdk-auth:declared-derivation-origin';

/**
 * Fresh copies of the modules, so each test starts without a read of the
 * derivation origin file on the page.
 */
const freshModules = async () => {
  vi.resetModules();
  const { AuthClient } = await import('../../src/client/auth-client.ts');
  const { DerivationOriginNotDeclaredError } = await import('../../src/client/index.ts');
  const web = await import('@icp-sdk/signer/web');
  const FakeTransport =
    web.PostMessageTransport as unknown as typeof import('./fake-transport.ts').FakeTransport;
  return { AuthClient, DerivationOriginNotDeclaredError, FakeTransport };
};

describe('AuthClient derivationOriginFile', () => {
  const clients: { dispose(): void }[] = [];

  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    for (const client of clients.splice(0)) client.dispose();
    vi.unstubAllGlobals();
  });

  it("should wait for the file in 'required' mode where an earlier load cached no declaration", async () => {
    localStorage.setItem(CACHE_KEY, '');
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('https://declared.example.com\n')));
    const { AuthClient, FakeTransport } = await freshModules();
    const client = new AuthClient({ derivationOriginFile: 'required' });
    clients.push(client);
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);

    await vi.waitFor(() =>
      expect(transport.requests[0]?.params?.icrc95DerivationOrigin).toBe(
        'https://declared.example.com',
      ),
    );
  });

  it("should use a cached declaration at once in 'required' mode", async () => {
    localStorage.setItem(CACHE_KEY, 'https://cached.example.com');
    vi.stubGlobal('fetch', () => new Promise<Response>(() => undefined));
    const { AuthClient, FakeTransport } = await freshModules();
    const client = new AuthClient({ derivationOriginFile: 'required' });
    clients.push(client);
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);

    await vi.waitFor(() =>
      expect(transport.requests[0]?.params?.icrc95DerivationOrigin).toBe(
        'https://cached.example.com',
      ),
    );
  });

  it.each([
    ['a missing file', () => Promise.resolve(new Response(null, { status: 404 }))],
    ['a failed read', () => Promise.reject(new TypeError('Failed to fetch'))],
  ])(
    "should reject a sign-in in 'required' mode after %s, and read again on the next",
    async (_, respond) => {
      const fetchFile = vi.fn(respond);
      vi.stubGlobal('fetch', fetchFile);
      const { AuthClient, DerivationOriginNotDeclaredError, FakeTransport } = await freshModules();
      const client = new AuthClient({ derivationOriginFile: 'required' });
      clients.push(client);
      const transport = FakeTransport.last();

      await expect(client.signIn()).rejects.toBeInstanceOf(DerivationOriginNotDeclaredError);
      await expect(transport.options.url).rejects.toBeInstanceOf(DerivationOriginNotDeclaredError);
      expect(transport.requests).toHaveLength(0);

      fetchFile.mockImplementation(() =>
        Promise.resolve(new Response('https://declared.example.com\n')),
      );
      void client.signIn().catch(() => undefined);

      const retried = FakeTransport.last();
      expect(retried).not.toBe(transport);
      await vi.waitFor(() =>
        expect(retried.requests[0]?.params?.icrc95DerivationOrigin).toBe(
          'https://declared.example.com',
        ),
      );
    },
  );

  it("should not read the file in 'ignored' mode and send no derivation origin", async () => {
    localStorage.setItem(CACHE_KEY, 'https://cached.example.com');
    const fetchFile = vi.fn(() => Promise.resolve(new Response('https://declared.example.com\n')));
    vi.stubGlobal('fetch', fetchFile);
    const { AuthClient, FakeTransport } = await freshModules();
    const client = new AuthClient({ derivationOriginFile: 'ignored' });
    clients.push(client);
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);

    await vi.waitFor(() => expect(transport.requests).toHaveLength(1));
    expect(transport.requests[0]?.params).not.toHaveProperty('icrc95DerivationOrigin');
    expect(fetchFile).not.toHaveBeenCalled();
  });

  it.each(['required', 'ignored'] as const)(
    "should throw when derivationOrigin is combined with '%s'",
    (mode) => {
      expect(
        () =>
          new AuthClient({
            derivationOrigin: 'https://example.com',
            // @ts-expect-error derivationOrigin takes the place of the file
            derivationOriginFile: mode,
          }),
      ).toThrow('mutually exclusive');
    },
  );
});
