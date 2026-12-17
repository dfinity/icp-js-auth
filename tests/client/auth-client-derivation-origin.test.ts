import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuthClient } from '../../src/client/auth-client.ts';
import { FakeTransport } from './fake-transport.ts';

vi.mock('@icp-sdk/signer/web', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@icp-sdk/signer/web')>();
  const { FakeTransport } = await import('./fake-transport.ts');
  return { ...actual, PostMessageTransport: FakeTransport };
});

/**
 * Clients on a page share one read of the derivation origin file for the
 * module's lifetime, so these tests run in a file of their own, where the page
 * declares an origin from the first read on.
 */
describe('AuthClient with a declared derivation origin', () => {
  const fetchFile = vi.fn((url: URL) =>
    Promise.resolve(
      url.pathname === '/.well-known/ii-derivation-origin'
        ? new Response('https://declared.example.com\n')
        : new Response(null, { status: 404 }),
    ),
  );
  const clients: AuthClient[] = [];
  const open = (options?: ConstructorParameters<typeof AuthClient>[0]): AuthClient => {
    const client = new AuthClient(options);
    clients.push(client);
    return client;
  };

  beforeAll(() => {
    vi.stubGlobal('fetch', fetchFile);
  });

  afterEach(() => {
    for (const client of clients.splice(0)) client.dispose();
  });

  it('should read the file once for every client on the page', async () => {
    open();
    open({ ssoDomain: 'dfinity.org' });
    await FakeTransport.last().options.url;

    expect(fetchFile).toHaveBeenCalledOnce();
  });

  it('should send the derivation origin the page declares where none is given', async () => {
    const client = open();
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);

    await vi.waitFor(() =>
      expect(transport.requests[0]?.params?.icrc95DerivationOrigin).toBe(
        'https://declared.example.com',
      ),
    );
  });

  it('should pass the declared derivation origin as a search param alongside sso', async () => {
    open({ ssoDomain: 'dfinity.org' });

    const url = new URL((await FakeTransport.last().options.url) ?? '');

    expect(url.searchParams.get('derivationOrigin')).toBe('https://declared.example.com');
  });
});
