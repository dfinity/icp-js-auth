import type { PublicKey, SignIdentity } from '@icp-sdk/core/agent';
import { DelegationChain, Ed25519KeyIdentity } from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthClient, type AuthClientCreateOptions } from '../../src/client/auth-client.ts';
import { MemoryCredentialStorage } from '../../src/client/credentials/memory-credential-storage.ts';
import { slotsFor } from '../../src/client/slots.ts';
import { MemoryStateStorage } from '../../src/client/state/memory-state-storage.ts';

// Against the real `PostMessageTransport`, because what matters here is the URL
// the window ends up at and that it opens within the click.

const SLOTS = slotsFor();

const account = vi.hoisted(() => ({ key: undefined as SignIdentity | undefined }));

vi.mock('../../src/client/session/session-minter.ts', async () => {
  const { DelegationChain: Chain } = await import('@icp-sdk/core/identity');
  return {
    SessionMinter: {
      create: async () => ({
        mint: async (appPublicKey: Uint8Array) =>
          Chain.create(
            account.key as SignIdentity,
            { toDer: () => appPublicKey } as unknown as PublicKey,
            new Date(Date.now() + 5 * 60 * 1000),
          ),
        revoke: async () => {},
      }),
    },
  };
});

const principalOf = (key: SignIdentity): Principal =>
  Principal.selfAuthenticating(new Uint8Array(key.getPublicKey().toDer()));

const inAnHour = () => BigInt(Date.now() + 60 * 60 * 1000) * 1_000_000n;

function stubWindowOpen() {
  const popup = {
    closed: false,
    close: () => {
      popup.closed = true;
    },
    focus: vi.fn(),
    postMessage: vi.fn(),
    location: { replace: vi.fn<(url: string) => void>() },
  };
  const open = vi.fn<(url: string) => unknown>(() => popup);
  vi.stubGlobal('open', open);
  return {
    open,
    popup,
    /** The URL the window is at once the caller's code has run. */
    async url(): Promise<URL> {
      await new Promise((resolve) => setTimeout(resolve, 0));
      const url = popup.location.replace.mock.lastCall?.[0] ?? open.mock.lastCall?.[0];
      return new URL(url as string);
    },
  };
}

/** Runs `handler` in a click, outside which the transport opens no window. */
function click(handler: () => Promise<unknown>[]): void {
  const button = document.createElement('button');
  document.body.append(button);
  button.addEventListener('click', () => {
    for (const promise of handler()) promise.catch(() => undefined);
  });
  button.click();
  button.remove();
}

const consent = (client: AuthClient) => client.requestNotificationConsent();
const attributes = (client: AuthClient) =>
  client.requestAttributes({ keys: ['email'], nonce: async () => new Uint8Array(32) });

describe('AuthClient account hint', () => {
  const clients: AuthClient[] = [];
  let browser: ReturnType<typeof stubWindowOpen>;

  beforeEach(() => {
    localStorage.clear();
    account.key = Ed25519KeyIdentity.generate();
    browser = stubWindowOpen();
  });

  afterEach(() => {
    browser.popup.close();
    for (const client of clients.splice(0)) client.dispose();
    vi.unstubAllGlobals();
  });

  async function signedIn(options: AuthClientCreateOptions = {}) {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const session = await credentialStorage.create();
    const chain = await DelegationChain.create(
      session,
      session.getPublicKey(),
      new Date(Date.now() + 60 * 60 * 1000),
    );
    await credentialStorage.set(SLOTS.session, { identity: session, chain });
    const principal = principalOf(account.key as SignIdentity);
    stateStorage.set(SLOTS.state, { principal, expiration: inAnHour() });
    const client = new AuthClient({ credentialStorage, stateStorage, ...options });
    clients.push(client);
    await client.ready();
    expect(client.getPrincipal()?.toText()).toBe(principal.toText());
    return { client, stateStorage, principal };
  }

  it.each([
    ['requestNotificationConsent', consent],
    ['requestAttributes', attributes],
  ])('should open %s on the signed-in account, within the click', async (_name, ask) => {
    const { client, principal } = await signedIn();

    click(() => {
      const asking = ask(client);
      expect(browser.open).toHaveBeenCalledOnce();
      return [asking];
    });

    const url = await browser.url();
    expect(url.searchParams.get('hint')).toBe(principal.toText());
    expect(url.origin + url.pathname).toBe('https://id.ai/authorize');
  });

  it('should open one window for two questions asked together', async () => {
    const { client, principal } = await signedIn();

    click(() => [consent(client), attributes(client)]);

    expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
    expect(browser.open).toHaveBeenCalledOnce();
  });

  it('should send the hint option instead where one is given', async () => {
    const hint = Principal.fromText('2vxsx-fae');
    const { client } = await signedIn({ hint });

    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.get('hint')).toBe('2vxsx-fae');
  });

  it('should send no hint where nobody is signed in', async () => {
    const client = new AuthClient({ stateStorage: new MemoryStateStorage() });
    clients.push(client);
    await client.ready();

    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it('should add no hint of its own under prompt none', async () => {
    const { client } = await signedIn({ prompt: 'none' });

    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it.each<[string, (client: AuthClient) => Promise<unknown>[]]>([
    ['alone', (client) => [client.signIn()]],
    ['with a question after it', (client) => [client.signIn(), consent(client)]],
    ['with a question before it', (client) => [consent(client), client.signIn()]],
  ])('should send no hint for a sign-in %s', async (_name, ask) => {
    const { client } = await signedIn();

    click(() => ask(client));

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
    expect(browser.open).toHaveBeenCalledOnce();
  });

  it('should follow the account signed in when the window opens', async () => {
    const { client, stateStorage, principal } = await signedIn();

    // What a sign-in in another tab leaves for this client.
    account.key = Ed25519KeyIdentity.generate();
    const next = principalOf(account.key);
    stateStorage.set(SLOTS.state, { principal: next, expiration: inAnHour() });
    await client.getIdentity();
    click(() => [consent(client)]);

    expect(next.toText()).not.toBe(principal.toText());
    expect((await browser.url()).searchParams.get('hint')).toBe(next.toText());
  });

  it('should send no hint after a sign-out', async () => {
    const { client } = await signedIn();

    await client.signOut();
    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });
});
