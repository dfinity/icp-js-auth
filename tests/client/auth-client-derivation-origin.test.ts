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
    localStorage.clear();
    vi.stubGlobal('fetch', fetchFile);
  });

  afterEach(() => {
    for (const client of clients.splice(0)) client.dispose();
  });

  // Runs first: once any client has started the shared read, it no longer
  // shows whether a client with a given origin starts one.
  it('should not read the file for a client given a derivation origin', async () => {
    const client = open({ derivationOrigin: 'https://example.com' });
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);

    await vi.waitFor(() =>
      expect(transport.requests[0]?.params?.icrc95DerivationOrigin).toBe('https://example.com'),
    );
    expect(fetchFile).not.toHaveBeenCalled();
  });

  // Runs before any read has finished, so the sign-in meets a pending one.
  it('should hold a sign-in until the declared origin is read, then send it', async () => {
    let finishRead!: () => void;
    fetchFile.mockImplementationOnce(
      () =>
        new Promise<Response>((resolve) => {
          finishRead = () => resolve(new Response('https://declared.example.com\n'));
        }),
    );
    const client = open();
    const transport = FakeTransport.last();

    void client.signIn().catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(transport.requests).toHaveLength(0);

    finishRead();

    await vi.waitFor(() =>
      expect(transport.requests[0]?.params?.icrc95DerivationOrigin).toBe(
        'https://declared.example.com',
      ),
    );
  });

  // Runs after a client has read the file: later clients on the page share it.
  it('should not read the file again for later clients on the page', async () => {
    const readsBefore = fetchFile.mock.calls.length;

    open();
    open({ ssoDomain: 'dfinity.org' });
    await FakeTransport.last().options.url;

    expect(fetchFile).toHaveBeenCalledTimes(readsBefore);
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
