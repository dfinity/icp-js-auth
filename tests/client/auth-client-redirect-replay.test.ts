import type { PublicKey } from '@icp-sdk/core/agent';
import { DelegationChain, Ed25519KeyIdentity } from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AuthClient } from '../../src/client/auth-client.ts';
import { LocalCredentialStorage } from '../../src/client/credentials/local-credential-storage.ts';

// Against the real `UrlTransport`, whose journal replays requests by the slot
// they were sent from: the fake used elsewhere does not model slots.

const II_CANISTER = Principal.fromText('rdmx6-jaaaa-aaaaa-aaadq-cai');

vi.mock('../../src/client/session/session-minter.ts', async () => {
  const { DelegationChain: Chain, Ed25519KeyIdentity: Key } = await import(
    '@icp-sdk/core/identity'
  );
  const accountKey = Key.generate();
  return {
    SessionMinter: {
      create: async () => ({
        mint: async (appPublicKey: Uint8Array) =>
          Chain.create(
            accountKey,
            { toDer: () => appPublicKey } as unknown as PublicKey,
            new Date(Date.now() + 5 * 60 * 1000),
          ),
        revoke: async () => {},
      }),
    },
  };
});

const ORIGIN = 'https://relying.example.com';
const PATH = '/connect';

const toBase64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));
const fromBase64 = (value: string): Uint8Array =>
  Uint8Array.from(atob(value), (char) => char.charCodeAt(0));

const flush = async () => {
  for (let i = 0; i < 15; i++) await new Promise((r) => setTimeout(r, 0));
};

function stubLoad(hash: string) {
  const location = {
    origin: ORIGIN,
    pathname: PATH,
    search: '',
    hash,
    href: `${ORIGIN}${PATH}${hash}`,
    assign: vi.fn<(url: string) => void>(),
    replace: vi.fn<(url: string) => void>(),
  };
  vi.stubGlobal('location', location);
  vi.stubGlobal('history', {
    state: null,
    replaceState: (_state: unknown, _title: string, url: string) => {
      location.hash = new URL(url, ORIGIN).hash;
    },
  });
  return location;
}

type Request = { id: string; method: string; params: Record<string, unknown> };

async function answer(request: Request) {
  if (request.method === 'ii-icrc3-attributes') {
    return {
      jsonrpc: '2.0',
      id: request.id,
      result: { data: btoa('attributes'), signature: btoa('signature') },
    };
  }
  const sessionKey = fromBase64(request.params.sessionPublicKey as string);
  const chain = await DelegationChain.create(
    Ed25519KeyIdentity.generate(),
    { toDer: () => sessionKey } as unknown as PublicKey,
    new Date(Date.now() + 3.6e6),
    { targets: [II_CANISTER] },
  );
  return {
    jsonrpc: '2.0',
    id: request.id,
    result: {
      publicKey: toBase64(new Uint8Array(chain.publicKey)),
      signerDelegation: chain.delegations.map((sd) => ({
        delegation: {
          pubkey: toBase64(new Uint8Array(sd.delegation.pubkey)),
          expiration: sd.delegation.expiration.toString(),
          targets: sd.delegation.targets?.map((t) => t.toText()),
        },
        signature: toBase64(new Uint8Array(sd.signature)),
      })),
    },
  };
}

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('AuthClient redirect replay (real UrlTransport)', () => {
  it.each([
    ['signIn first', true],
    ['requestAttributes first', false],
  ])(
    'completes signIn and requestAttributes issued together, %s, when the nonce is slow only on the first load',
    async (_, signInFirst) => {
      const credentialStorage = new LocalCredentialStorage();
      const keys = ['name', 'verified_email'];
      const run = (client: AuthClient, nonce: () => Promise<Uint8Array>) => {
        if (signInFirst) {
          const identity = client.signIn();
          return Promise.all([identity, client.requestAttributes({ keys, nonce })]);
        }
        const attributes = client.requestAttributes({ keys, nonce });
        return Promise.all([client.signIn(), attributes]);
      };

      // First load: the nonce arrives after the delegation request is ready.
      const first = stubLoad('');
      const client1 = new AuthClient({ transport: 'redirect', credentialStorage });
      let releaseNonce!: () => void;
      const nonce = new Promise<Uint8Array>((resolve) => {
        releaseNonce = () => resolve(new Uint8Array(32).fill(7));
      });
      void run(client1, () => nonce).catch(() => undefined);
      await flush();
      releaseNonce();
      await flush();
      expect(first.assign).toHaveBeenCalledOnce();

      const fragment = new URLSearchParams(first.assign.mock.calls[0][0].split('#')[1]);
      const sent = JSON.parse(fragment.get('message') as string) as Request | Request[];
      const responses = await Promise.all((Array.isArray(sent) ? sent : [sent]).map(answer));
      client1.dispose();

      // Return load: the nonce replays from the journal at once.
      stubLoad(
        `#${new URLSearchParams({ message: JSON.stringify(responses), state: fragment.get('state') as string })}`,
      );
      const client2 = new AuthClient({ transport: 'redirect', credentialStorage });
      const fetchAgain = vi.fn<() => Promise<Uint8Array>>();
      const [identity, attributes] = await run(client2, fetchAgain);

      expect(fetchAgain).not.toHaveBeenCalled();
      expect(identity.getPrincipal().isAnonymous()).toBe(false);
      expect(new TextDecoder().decode(attributes.data)).toBe('attributes');
      client2.dispose();
    },
  );

  it("keeps 'ignored' across the redirect where the return load is built with default options", async () => {
    vi.stubGlobal('fetch', () => Promise.resolve(new Response('https://declared.example.com\n')));
    vi.resetModules();
    const { AuthClient } = await import('../../src/client/auth-client.ts');
    const credentialStorage = new LocalCredentialStorage();
    const nonce = vi.fn(async () => new Uint8Array(32).fill(7));
    const run = (client: InstanceType<typeof AuthClient>) =>
      Promise.all([client.requestAttributes({ keys: ['email'], nonce }), client.signIn()]);

    const first = stubLoad('');
    const client1 = new AuthClient({
      transport: 'redirect',
      credentialStorage,
      derivationOriginFile: 'ignored',
    });
    void run(client1).catch(() => undefined);
    await vi.waitFor(() => expect(first.assign).toHaveBeenCalledOnce());
    client1.dispose();

    const fragment = new URLSearchParams(first.assign.mock.calls[0][0].split('#')[1]);
    const sent = JSON.parse(fragment.get('message') as string) as Request[];
    expect(sent).toHaveLength(2);
    for (const { params } of sent) expect(params).not.toHaveProperty('icrc95DerivationOrigin');
    const responses = await Promise.all(sent.map(answer));

    stubLoad(
      `#${new URLSearchParams({ message: JSON.stringify(responses), state: fragment.get('state') as string })}`,
    );
    const client2 = new AuthClient({ transport: 'redirect', credentialStorage });
    const [attributes, identity] = await run(client2);

    expect(nonce).toHaveBeenCalledOnce();
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(new TextDecoder().decode(attributes.data)).toBe('attributes');
    client2.dispose();
  });

  it("replays memoized values in order after a 'required' file read failed and a later sign-in succeeded", async () => {
    const fetchFile = vi.fn(() => Promise.resolve(new Response(null, { status: 404 })));
    vi.stubGlobal('fetch', fetchFile);
    vi.resetModules();
    const { AuthClient } = await import('../../src/client/auth-client.ts');
    const { DerivationOriginNotDeclaredError } = await import('../../src/client/index.ts');
    const credentialStorage = new LocalCredentialStorage();

    const first = stubLoad('');
    const client1 = new AuthClient({
      transport: 'redirect',
      credentialStorage,
      derivationOriginFile: 'required',
    });
    expect(client1.memoize(() => '/inbox')).toBe('/inbox');
    expect(await client1.memoize(async () => 'draft-1')).toBe('draft-1');
    await expect(client1.signIn()).rejects.toBeInstanceOf(DerivationOriginNotDeclaredError);
    expect(first.assign).not.toHaveBeenCalled();

    fetchFile.mockImplementation(() =>
      Promise.resolve(new Response('https://declared.example.com\n')),
    );
    void client1.signIn().catch(() => undefined);
    await vi.waitFor(() => expect(first.assign).toHaveBeenCalledOnce());
    client1.dispose();

    const fragment = new URLSearchParams(first.assign.mock.calls[0][0].split('#')[1]);
    const sent = JSON.parse(fragment.get('message') as string) as Request;
    expect(sent.params.icrc95DerivationOrigin).toBe('https://declared.example.com');

    stubLoad(
      `#${new URLSearchParams({ message: JSON.stringify(await answer(sent)), state: fragment.get('state') as string })}`,
    );
    const client2 = new AuthClient({ transport: 'redirect', credentialStorage });
    const produceAgain = vi.fn(() => '/elsewhere');
    const produceAgainAsync = vi.fn(async () => 'draft-2');

    expect(client2.memoize(produceAgain)).toBe('/inbox');
    expect(await client2.memoize(produceAgainAsync)).toBe('draft-1');
    const identity = await client2.signIn();

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(produceAgain).not.toHaveBeenCalled();
    expect(produceAgainAsync).not.toHaveBeenCalled();
    client2.dispose();
  });
});
