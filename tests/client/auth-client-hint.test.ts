import type { PublicKey, SignIdentity } from '@icp-sdk/core/agent';
import { DelegationChain, Ed25519KeyIdentity } from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthClient, type AuthClientCreateOptions } from '../../src/client/auth-client.ts';
import { MemoryCredentialStorage } from '../../src/client/credentials/memory-credential-storage.ts';
import { slotsFor } from '../../src/client/slots.ts';
import { CookieStateStorage } from '../../src/client/state/cookie-state-storage.ts';
import { MemoryStateStorage } from '../../src/client/state/memory-state-storage.ts';
import { answer, type Request } from './signer-answer.ts';

// Against the real `PostMessageTransport`, because what matters here is the URL
// the window ends up at.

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
    /** The URL the window opened at, or was sent to after opening blank. */
    url: async () => {
      const openedUrl = open.mock.lastCall?.[0] as string;
      if (openedUrl !== 'about:blank') return new URL(openedUrl);
      await vi.waitFor(() => expect(popup.location.replace).toHaveBeenCalled());
      return new URL(popup.location.replace.mock.lastCall?.[0] as string);
    },
  };
}

const openSignerWindows: { closed: boolean }[] = [];

/** Opens windows that connect, and answer a request when the test says so. */
function stubSignerWindows() {
  const popups: { closed: boolean; close: () => void }[] = [];
  const hints: (string | null)[] = [];
  const requests: { method: string; answer: () => Promise<void> }[] = [];
  vi.stubGlobal('open', (url: string) => {
    const respond = (data: unknown) => {
      const event = new MessageEvent('message', { data, origin: 'https://id.ai' });
      Object.defineProperty(event, 'source', { value: popup });
      window.dispatchEvent(event);
    };
    const popup = {
      closed: false,
      close: () => {
        popup.closed = true;
      },
      focus: () => {},
      postMessage: (request: Request) => {
        if (popup.closed) return;
        const { id, method } = request;
        if (method === 'icrc29_status') {
          queueMicrotask(() => respond({ jsonrpc: '2.0', id, result: 'ready' }));
          return;
        }
        requests.push({ method, answer: async () => respond(await answer(request)) });
      },
    };
    popups.push(popup);
    openSignerWindows.push(popup);
    hints.push(new URL(url).searchParams.get('hint'));
    return popup;
  });
  return {
    popups,
    hints,
    /** Waits for the request at `index`, counted over all windows. */
    request: (index: number) =>
      vi.waitFor(() => {
        const request = requests.at(index);
        if (request === undefined) throw new Error(`No request ${index}`);
        return request;
      }),
  };
}

/** Longer than a signer window stays open after the last answer. */
const windowCloses = () => new Promise((resolve) => setTimeout(resolve, 300));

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
    for (const popup of openSignerWindows.splice(0)) popup.closed = true;
    for (const client of clients.splice(0)) client.dispose();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function signedIn(options: AuthClientCreateOptions = {}) {
    const credentialStorage = options.credentialStorage ?? new MemoryCredentialStorage();
    const stateStorage = options.stateStorage ?? new MemoryStateStorage();
    const session = await credentialStorage.create();
    const chain = await DelegationChain.create(
      session,
      session.getPublicKey(),
      new Date(Date.now() + 60 * 60 * 1000),
    );
    await credentialStorage.set(SLOTS.session, { identity: session, chain });
    const principal = principalOf(account.key as SignIdentity);
    stateStorage.set(SLOTS.state, { principal, expiration: inAnHour() });
    const client = new AuthClient({ ...options, credentialStorage, stateStorage });
    clients.push(client);
    await client.ready();
    expect(client.getPrincipal()?.toText()).toBe(principal.toText());
    return { client, credentialStorage, stateStorage, principal };
  }

  it.each<[string, (client: AuthClient) => Promise<unknown>[]]>([
    ['a notification consent', (client) => [consent(client)]],
    ['an attribute request', (client) => [attributes(client)]],
    ['a sign-in', (client) => [client.signIn()]],
    ['a sign-in with a question after it', (client) => [client.signIn(), consent(client)]],
    ['a sign-in with a question before it', (client) => [consent(client), client.signIn()]],
  ])('should name the signed-in account for %s', async (_name, ask) => {
    const { client, principal } = await signedIn();

    click(() => ask(client));

    const url = await browser.url();
    expect(url.origin + url.pathname).toBe('https://id.ai/authorize');
    expect(url.searchParams.get('hint')).toBe(principal.toText());
    expect(browser.open).toHaveBeenCalledOnce();
  });

  it('should name the signed-in account for an SSO client that read its derivation origin', async () => {
    const { client, principal } = await signedIn({ ssoDomain: 'dfinity.org' });
    await new Promise((resolve) => setTimeout(resolve, 0));

    click(() => [client.signIn()]);

    expect((await browser.url()).searchParams.get('sso')).toBe('dfinity.org');
    expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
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

  /** A client created where the stored session has already expired. */
  async function expired(options: AuthClientCreateOptions = {}) {
    const stateStorage = options.stateStorage ?? new MemoryStateStorage();
    const principal = principalOf(account.key as SignIdentity);
    stateStorage.set(SLOTS.state, { principal, expiration: 1n });
    const client = new AuthClient({
      ...options,
      credentialStorage: new MemoryCredentialStorage(),
      stateStorage,
    });
    clients.push(client);
    await client.ready();
    expect(client.getStatus().state).toBe('expired');
    return { client, principal };
  }

  it.each<[string, (client: AuthClient) => Promise<unknown>]>([
    ['a sign-in', (client) => client.signIn()],
    ['a notification consent', consent],
    ['an attribute request', attributes],
  ])('should name the account of a session that had expired on load for %s', async (_name, ask) => {
    const { client, principal } = await expired();

    click(() => [ask(client)]);

    expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
  });

  it('should add no hint of its own for an expired session under prompt none', async () => {
    const { client } = await expired({ prompt: 'none' });

    click(() => [client.signIn()]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it('should send no hint after a sign-out of a session that had expired on load', async () => {
    const { client } = await expired();

    await client.signOut();
    expect(client.getStatus().state).toBe('signed-out');
    click(() => [client.signIn()]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it('should keep the hint when the session is ended while the client is open', async () => {
    const { client, stateStorage, principal } = await signedIn();

    stateStorage.set(SLOTS.state, { principal, expiration: 1n });
    expect(client.getStatus().state).toBe('expired');
    click(() => [client.signIn()]);

    expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
  });

  describe('where sibling subdomains share the sign-in', () => {
    let stateStorage: CookieStateStorage;

    beforeEach(() => {
      stateStorage = new CookieStateStorage({ domain: 'localhost' });
    });

    afterEach(() => {
      stateStorage.remove(SLOTS.state);
    });

    it.each([
      ['signed-in-elsewhere', inAnHour()],
      ['expired', 1n],
    ])(
      'should send no hint for a sign-in made only on a sibling that is %s',
      async (state, expiration) => {
        const principal = principalOf(account.key as SignIdentity);
        stateStorage.set(SLOTS.state, { principal, expiration });
        localStorage.clear();
        const client = new AuthClient({
          credentialStorage: new MemoryCredentialStorage(),
          stateStorage,
        });
        clients.push(client);
        await client.ready();
        expect(client.getStatus().state).toBe(state);

        click(() => [client.signIn()]);

        expect((await browser.url()).searchParams.has('hint')).toBe(false);
      },
    );

    it('should name the account of an expired session this origin signed in to', async () => {
      const { client, principal } = await expired({ stateStorage });

      click(() => [client.signIn()]);

      expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
    });
  });

  it('should add no hint of its own under prompt none', async () => {
    const { client } = await signedIn({ prompt: 'none' });

    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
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

  it('should follow a sign-in by another client', async () => {
    const storage = {
      credentialStorage: new MemoryCredentialStorage(),
      stateStorage: new MemoryStateStorage(),
    };
    const client = new AuthClient(storage);
    clients.push(client);
    await client.ready();
    expect(client.isAuthenticated()).toBe(false);

    const { principal } = await signedIn(storage);
    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.get('hint')).toBe(principal.toText());
  });

  it('should send no hint after a sign-out by another client', async () => {
    const { client, stateStorage, credentialStorage } = await signedIn();
    const otherClient = new AuthClient({ stateStorage, credentialStorage });
    clients.push(otherClient);
    await otherClient.ready();

    await otherClient.signOut();
    expect(client.isAuthenticated()).toBe(false);
    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it('should send no hint after a sign-out', async () => {
    const { client } = await signedIn();

    await client.signOut();
    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  it('should send no hint after a sign-out that follows an expired session', async () => {
    const { client } = await signedIn();
    const now = Date.now();
    vi.spyOn(Date, 'now').mockReturnValue(now + 2 * 60 * 60 * 1000);
    expect(client.getStatus().state).toBe('expired');

    await client.signOut();
    expect(client.getStatus().state).toBe('signed-out');
    click(() => [consent(client)]);

    expect((await browser.url()).searchParams.has('hint')).toBe(false);
  });

  describe('where the account changes during a request', () => {
    /** Signed in, with a request running in a window and another account since. */
    async function changedAccount() {
      const windows = stubSignerWindows();
      const { client, stateStorage, principal } = await signedIn();
      const next = principalOf(Ed25519KeyIdentity.generate());
      const become = (to: Principal) =>
        stateStorage.set(SLOTS.state, { principal: to, expiration: inAnHour() });

      let running: Promise<unknown> = Promise.resolve();
      click(() => {
        running = attributes(client);
        return [running];
      });
      const { answer } = await windows.request(0);
      become(next);
      return { ...windows, client, principal, next, become, running, answer };
    }

    it('should ask after a sign-in from the same click, and name the new account later', async () => {
      const { popups, hints, request } = stubSignerWindows();
      const client = new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
        stateStorage: new MemoryStateStorage(),
      });
      clients.push(client);
      await client.ready();

      let asked: Promise<unknown> = Promise.resolve();
      click(() => {
        asked = client.signIn().then(() => attributes(client));
        return [asked];
      });
      await (await request(0)).answer();
      await (await request(1)).answer();
      await asked;
      expect(popups).toHaveLength(1);

      await windowCloses();
      click(() => [attributes(client)]);
      expect(hints).toEqual([null, client.getPrincipal()?.toText()]);
    });

    it('should replace the signer only after a request that starts before its window closes', async () => {
      const { client, popups, hints, request, running, answer, principal, next } =
        await changedAccount();
      await answer();
      await running;

      const second = attributes(client);
      const { answer: answerSecond } = await request(1);
      await windowCloses();
      const third = attributes(client);
      const { answer: answerThird } = await request(2);
      await answerSecond();
      await answerThird();
      await Promise.all([second, third]);
      expect(popups).toHaveLength(1);

      await windowCloses();
      click(() => [attributes(client)]);
      expect(hints).toEqual([principal.toText(), next.toText()]);
    });

    it('should name the original account after a change back before the window closes', async () => {
      const { client, hints, running, answer, principal, become } = await changedAccount();
      await answer();
      await running;

      become(principal);
      click(() => [attributes(client)]);
      expect(hints).toEqual([principal.toText(), principal.toText()]);
    });

    it('should send no hint after a sign-out before the window closes', async () => {
      const { client, hints, running, answer, principal } = await changedAccount();
      await answer();
      await running;

      await client.signOut();
      await windowCloses();
      click(() => [attributes(client)]);
      expect(hints).toEqual([principal.toText(), null]);
    });

    it('should close the window of a request that fails in the app, and name the new account next', async () => {
      const { popups, hints } = stubSignerWindows();
      const { client, stateStorage, principal } = await signedIn();
      const next = principalOf(Ed25519KeyIdentity.generate());

      let rejectNonce: (error: Error) => void = () => {};
      let failing: Promise<unknown> = Promise.resolve();
      click(() => {
        failing = client.requestAttributes({
          keys: ['email'],
          nonce: () => new Promise((_resolve, reject) => (rejectNonce = reject)),
        });
        return [failing];
      });
      await vi.waitFor(() => expect(popups).toHaveLength(1));
      await new Promise((resolve) => setTimeout(resolve, 20));
      stateStorage.set(SLOTS.state, { principal: next, expiration: inAnHour() });

      rejectNonce(new Error('nonce failed'));
      await expect(failing).rejects.toThrow('nonce failed');
      await windowCloses();
      expect(popups.map(({ closed }) => closed)).toEqual([true]);

      click(() => [attributes(client)]);
      expect(popups).toHaveLength(2);
      expect(hints).toEqual([principal.toText(), next.toText()]);
    });

    it('should close the window of the request on dispose', async () => {
      const { client, popups, running } = await changedAccount();

      client.dispose();

      await expect(running).rejects.toThrow('Channel was closed');
      expect(popups.map(({ closed }) => closed)).toEqual([true]);
    });

    it('should close the window of all requests when another client takes the channel', async () => {
      let loseLock: () => void = () => {};
      vi.stubGlobal('navigator', {
        locks: {
          request: (name: string) =>
            new Promise((_resolve, reject) => {
              if (name !== 'ic-auth-signer-channel') return;
              loseLock = () => reject(new DOMException('stolen', 'AbortError'));
            }),
        },
      });
      const { client, popups, request, running } = await changedAccount();
      let second: Promise<unknown> = Promise.resolve();
      click(() => {
        second = attributes(client);
        return [second];
      });
      await request(1);

      loseLock();

      await expect(running).rejects.toThrow('Channel was closed');
      await expect(second).rejects.toThrow('Channel was closed');
      expect(popups.map(({ closed }) => closed)).toEqual([true]);
    });
  });
});
