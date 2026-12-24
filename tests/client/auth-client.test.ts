import {
  AnonymousIdentity,
  type Identity,
  type PublicKey,
  type SignIdentity,
} from '@icp-sdk/core/agent';
import {
  DelegationChain,
  type DelegationIdentity,
  Ed25519KeyIdentity,
} from '@icp-sdk/core/identity';
import { Principal } from '@icp-sdk/core/principal';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  AuthClient,
  type AuthClientCreateOptions,
  SessionNotHeldError,
  SupersededError,
  scopedKeys,
} from '../../src/client/auth-client.ts';
import type {
  Credential,
  CredentialStorage,
} from '../../src/client/credentials/credential-storage.ts';
import { IdbCredentialStorage } from '../../src/client/credentials/idb-credential-storage.ts';
import { MemoryCredentialStorage } from '../../src/client/credentials/memory-credential-storage.ts';
import { IdbKeyVal } from '../../src/client/db.ts';
import { NotificationsUnsupportedError } from '../../src/client/notifications/notification-consent.ts';
import {
  type DeviceNotificationStatus,
  NotificationsNotAllowedError,
  PwaNotifications,
  type SubscriptionStatus,
  savedVapidKey,
  saveVapidKey,
} from '../../src/client/notifications/pwa-notifications.ts';
import { SessionGoneError } from '../../src/client/session/app-delegation-source.ts';
import { stealLock } from '../../src/client/session/app-lock.ts';
import { InteractionRequiredError } from '../../src/client/session/session-delegation.ts';
import type { SessionIdentity } from '../../src/client/session/session-identity.ts';
import { slotsFor } from '../../src/client/slots.ts';
import { CookieStateStorage } from '../../src/client/state/cookie-state-storage.ts';
import { LocalStateStorage } from '../../src/client/state/local-state-storage.ts';
import { MemoryStateStorage } from '../../src/client/state/memory-state-storage.ts';
import { FakeTransport } from './fake-transport.ts';

/** The bare names, which is what a client with no namespace writes under. */
const SLOTS = slotsFor();

const II_CANISTER = Principal.fromText('rdmx6-jaaaa-aaaaa-aaadq-cai');

// Minting is a canister call, so the source is replaced rather than the network.
// The timing it drives is covered in session-identity.test.ts; what matters here
// is that AuthClient mints at sign-in and stores what came back. The mock fills
// in `minted.accountKey` so assertions can name the principal it roots at.
const minted = vi.hoisted(() => ({
  accountKey: undefined as SignIdentity | undefined,
  createdWith: [] as { canisterId?: unknown; agentOptions?: unknown }[],
  count: 0,
  revoked: 0,
  refuse: false,
  refuseRevoke: false,
  onMint: undefined as (() => Promise<void>) | undefined,
}));

vi.mock('../../src/client/session/session-minter.ts', async () => {
  const { DelegationChain: Chain, Ed25519KeyIdentity: Key } = await import(
    '@icp-sdk/core/identity'
  );
  minted.accountKey = Key.generate();
  return {
    SessionMinter: {
      create: async (options: { canisterId?: unknown; agentOptions?: unknown }) => ({
        mint: async (appPublicKey: Uint8Array) => {
          minted.createdWith.push({
            canisterId: options.canisterId,
            agentOptions: options.agentOptions,
          });
          minted.count += 1;
          if (minted.onMint) await minted.onMint();
          if (minted.refuse) {
            const { SessionGoneError } = await import(
              '../../src/client/session/app-delegation-source.ts'
            );
            throw new SessionGoneError();
          }
          return Chain.create(
            minted.accountKey as SignIdentity,
            { toDer: () => appPublicKey } as unknown as PublicKey,
            new Date(Date.now() + 5 * 60 * 1000),
          );
        },
        revoke: async () => {
          minted.revoked += 1;
          if (minted.refuseRevoke) throw new Error('the canister could not write');
        },
      }),
    },
  };
});

// The SSO domain check calls Internet Identity, so its service is replaced and
// the real checker runs against it. Its timing is covered in sso.test.ts.
const ssoService = vi.hoisted(() => ({
  created: [] as { canisterId?: unknown; agentOptions?: unknown }[],
  answer: { Pending: null } as
    | { Available: { name: [] | [string] } }
    | { Pending: null }
    | { Unavailable: { retry_after: [] | [bigint]; reason: [] | [string] } },
  checks: [] as string[],
}));

vi.mock('../../src/client/sso.ts', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../src/client/sso.ts')>();
  return {
    ...actual,
    createSsoDomainService: async (options: { canisterId?: unknown; agentOptions?: unknown }) => {
      ssoService.created.push(options);
      return {
        app_sso_domain_check: async (domain: string) => {
          ssoService.checks.push(domain);
        },
        app_sso_domain_status: async () => ssoService.answer,
      };
    },
  };
});

// Swap `PostMessageTransport` for `FakeTransport` so `AuthClient` uses the real
// `Signer` over an in-memory transport — no window is opened and nothing about
// the signer's JSON-RPC correlation is faked. `UrlTransport` is kept as the
// real export so the constructor's `instanceof UrlTransport` transport-select
// check behaves; redirect-flow tests replace it separately.
vi.mock('@icp-sdk/signer/web', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@icp-sdk/signer/web')>();
  const { FakeTransport } = await import('./fake-transport.ts');
  return { ...actual, PostMessageTransport: FakeTransport };
});

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function fromBase64(value: string): Uint8Array {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// A credential store backed by memory, with every call recorded, so a test can
// assert what was written without reaching into an implementation's internals.
function spyStorage(seed?: Credential): CredentialStorage & {
  writes: { slot: string; credential: Credential }[];
} {
  const inner = new MemoryCredentialStorage();
  const writes: { slot: string; credential: Credential }[] = [];
  const storage = {
    shared: inner.shared,
    durable: inner.durable,
    writes,
    create: () => inner.create(),
    get: (slot: string) => inner.get(slot),
    set: vi.fn(async (slot: string, credential: Credential) => {
      writes.push({ slot, credential });
      await inner.set(slot, credential as never);
    }),
    remove: vi.fn((slot: string) => inner.remove(slot)),
  };
  if (seed) void inner.set(SLOTS.session, seed as never);
  return storage;
}

// The state a stored chain puts an origin in, so a test that seeds storage
// directly seeds what AuthClient reads to decide it is signed in.
function stateFor(chain: DelegationChain): MemoryStateStorage {
  const storage = new MemoryStateStorage();
  storage.set(SLOTS.state, {
    // The account is what a mint reports, not the session chain's root — that is
    // the session's own key. The fake minter roots every app delegation here.
    principal: Principal.selfAuthenticating(
      new Uint8Array(minted.accountKey!.getPublicKey().toDer()),
    ),
    expiration: chain.delegations[0]!.delegation.expiration,
  });
  return storage;
}

async function createTestDelegation(key: Ed25519KeyIdentity, expiration?: Date) {
  const exp = expiration ?? new Date(Date.now() + 24 * 60 * 60 * 1000); // 1 day from now
  return DelegationChain.create(key, key.getPublicKey(), exp);
}

function encodeDelegationChainResponse(chain: DelegationChain) {
  return {
    publicKey: toBase64(new Uint8Array(chain.publicKey)),
    signerDelegation: chain.delegations.map((sd) => ({
      delegation: {
        pubkey: toBase64(new Uint8Array(sd.delegation.pubkey)),
        expiration: sd.delegation.expiration.toString(),
        targets: sd.delegation.targets?.map((t) => t.toText()),
      },
      signature: toBase64(new Uint8Array(sd.signature)),
    })),
  };
}

type JsonRpcBody =
  | { result: unknown }
  | { error: { code: number; message: string; data?: unknown } };

const DEFAULT_REQUEST_ATTRIBUTES_BODY: JsonRpcBody = {
  result: { data: btoa('hello'), signature: btoa('sig') },
};

// A session-chain response as Internet Identity builds it: a chain to the
// requested session key, restricted to the Internet Identity canister, and
// lasting as long as the session the user consented to.
async function conformantSignInBody(params: {
  sessionPublicKey: string;
  maxTimeToLive?: string;
  maxTimeToIdle?: string;
}): Promise<JsonRpcBody> {
  const to = { toDer: () => fromBase64(params.sessionPublicKey) } as unknown as PublicKey;
  const ttlMs =
    params.maxTimeToLive !== undefined
      ? Number(BigInt(params.maxTimeToLive) / 1_000_000n)
      : 60 * 60 * 1000;
  const chain = await DelegationChain.create(
    Ed25519KeyIdentity.generate(),
    to,
    new Date(Date.now() + ttlMs),
    { targets: [II_CANISTER] },
  );
  return { result: encodeDelegationChainResponse(chain) };
}

/**
 * Registers an `ii_session_delegation` handler. By default it returns a session
 * chain to the requested key; pass `body` to force a specific response.
 */
function handleSignIn(transport: FakeTransport, body?: JsonRpcBody): void {
  transport.onRequest(async (req) => {
    if (req.method !== 'ii_session_delegation') return;
    if (req.id === undefined || req.id === null) return;
    const resolved = body ?? (await conformantSignInBody(req.params as never));
    return { jsonrpc: '2.0', id: req.id, ...resolved };
  });
}

/**
 * Registers an `ii-icrc3-attributes` handler that returns the given body.
 * Defaults to a valid success response with placeholder data and signature.
 */
function handleRequestAttributes(
  transport: FakeTransport,
  body: JsonRpcBody = DEFAULT_REQUEST_ATTRIBUTES_BODY,
): void {
  transport.onRequest((req) => {
    if (req.method !== 'ii-icrc3-attributes') return;
    if (req.id === undefined || req.id === null) return;
    return { jsonrpc: '2.0', id: req.id, ...body };
  });
}

/** Registers an `ii_notification_consent` handler that returns the given body. */
function handleNotificationConsent(
  transport: FakeTransport,
  body: JsonRpcBody = { result: { granted: true } },
): void {
  transport.onRequest((req) => {
    if (req.method !== 'ii_notification_consent') return;
    if (req.id === undefined || req.id === null) return;
    return { jsonrpc: '2.0', id: req.id, ...body };
  });
}

beforeEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
  localStorage.clear();
  FakeTransport.reset();
  ssoService.created = [];
  ssoService.checks = [];
  ssoService.answer = { Pending: null };
});

// A client hooks DOM listeners and a subscription to its state store, so one
// left behind reacts to what later tests do — restoring, and minting into the
// counter they assert on. Every client a test builds is tracked here and
// released afterwards.
const built: { dispose(): void }[] = [];
const track = <T extends { dispose(): void }>(client: T): T => {
  built.push(client);
  return client;
};

afterEach(async () => {
  while (built.length > 0) {
    try {
      built.pop()?.dispose();
    } catch {
      // A client that never finished constructing has nothing to release.
    }
  }
  await new Promise((r) => setTimeout(r, 0));
  localStorage.clear();
});

/**
 * jsdom has no Web Locks, so stand one in — the same model
 * `app-lock.test.ts` uses: a steal rejects the incumbent's `request` promise
 * while its callback goes on running, and becomes the holder in its turn.
 */
function stubLocks(): void {
  const holders = new Map<string, { reject: (error: Error) => void }[]>();
  const become = (name: string, run: () => unknown): Promise<unknown> =>
    new Promise((resolve, reject) => {
      const entry = { reject };
      holders.set(name, [...(holders.get(name) ?? []), entry]);
      void Promise.resolve()
        .then(run)
        .then(resolve, reject)
        .finally(() => {
          holders.set(
            name,
            (holders.get(name) ?? []).filter((held) => held !== entry),
          );
        });
    });

  vi.stubGlobal('navigator', {
    locks: {
      request: async (
        name: string,
        optionsOrRun: { steal?: boolean } | (() => unknown),
        maybeRun?: () => unknown,
      ) => {
        const options = typeof optionsOrRun === 'function' ? {} : optionsOrRun;
        const run = (typeof optionsOrRun === 'function' ? optionsOrRun : maybeRun) as () => unknown;
        if (options.steal === true) {
          for (const holder of holders.get(name) ?? []) {
            holder.reject(new DOMException('lock stolen', 'AbortError'));
          }
          holders.set(name, []);
        }
        return await become(name, run);
      },
    },
  });
}

describe('AuthClient', () => {
  it('should initialize with an AnonymousIdentity', async () => {
    const client = track(new AuthClient());
    expect(client.isAuthenticated()).toBe(false);
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
  });

  it('stops claiming a sign-in it has nothing left to restore', async () => {
    // A record naming a sign-in with nothing behind it: a credential store
    // cleared on its own, or one that does not survive a reload paired with a
    // state that does.
    const stateStorage = new MemoryStateStorage();
    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([1, 2, 3])),
      expiration: (BigInt(Date.now()) + 3_600_000n) * 1_000_000n,
    });
    const client = track(new AuthClient({ credentialStorage: spyStorage(), stateStorage }));
    await client.getIdentity();

    // Saying "signed in" with nothing to act with is what the state leading forbids.
    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(client.isAuthenticated()).toBe(false);
  });

  it.each([
    ['signed-out', null, false],
    ['signed-in', { held: true, ms: 3_600_000 }, true],
    ['signed-in-elsewhere', { held: false, ms: 3_600_000 }, false],
    ['expired', { held: true, ms: -1000 }, false],
  ] as const)('reports %s', (expected, shape, authenticated) => {
    const principal = Principal.selfAuthenticating(new Uint8Array([1, 2, 3]));
    const stateStorage = {
      get: () =>
        shape === null
          ? null
          : {
              principal,
              expiration: (BigInt(Date.now()) + BigInt(shape.ms)) * 1_000_000n,
              held: shape.held,
            },
      set: vi.fn(),
      remove: vi.fn(),
      discard: vi.fn(),
      // A store the client subscribes to; this one never reports a change, so
      // what is being read here is the record as given.
      subscribe: () => () => {},
    };

    const client = track(new AuthClient({ stateStorage }));

    expect(client.getStatus().state).toBe(expected);
    // The predicate is the same rule, so the two can never disagree.
    expect(client.isAuthenticated()).toBe(authenticated);
  });

  // The client reads the expiry to decide `expired`, so an application counting
  // down to the end of a sign-in should not have to reach into the store for it
  // — which would mean naming the record, and which key a store answers for is
  // the client's to know.
  it('carries when the sign-in ends, in every case where a record exists', () => {
    const principal = Principal.selfAuthenticating(new Uint8Array([1, 2, 3]));
    const store = (held: boolean, expiration: bigint) => ({
      get: () => ({ principal, expiration, held }),
      set: vi.fn(),
      remove: vi.fn(),
      discard: vi.fn(),
      subscribe: () => () => {},
    });

    for (const [held, ms] of [
      ['signed-in', 3_600_000n],
      ['signed-in-elsewhere', 3_600_000n],
      ['expired', -1000n],
    ] as const) {
      const expiration = (BigInt(Date.now()) + ms) * 1_000_000n;
      const status = track(
        new AuthClient({
          stateStorage: store(held === 'signed-in', expiration),
        }),
      ).getStatus();

      expect(status.state).toBe(held);
      expect(status.state === 'signed-out' ? undefined : status.expiresAtMs).toBe(
        Number(expiration / 1_000_000n),
      );
    }

    // Nothing to carry where nothing is signed in.
    const signedOut = track(
      new AuthClient({
        stateStorage: {
          get: () => null,
          set: vi.fn(),
          remove: vi.fn(),
          discard: vi.fn(),
          subscribe: () => () => {},
        },
      }),
    ).getStatus();
    expect(signedOut).toEqual({ state: 'signed-out' });
  });

  it('carries the account in every case where a record exists', () => {
    const principal = Principal.selfAuthenticating(new Uint8Array([1, 2, 3]));
    const stateStorage = {
      get: () => ({
        principal,
        expiration: (BigInt(Date.now()) - 1_000n) * 1_000_000n,
        held: false,
      }),
      set: vi.fn(),
      remove: vi.fn(),
      discard: vi.fn(),
      subscribe: () => () => {},
    };

    const status = track(new AuthClient({ stateStorage })).getStatus();

    // A silent re-issue needs it to name the account, so the type carries it
    // wherever there is one to carry.
    expect(status.state === 'signed-out' ? null : status.principal).toEqual(principal);
  });

  it('is not authenticated by a record this origin does not hold', async () => {
    // What a store whose record reaches further than one origin reports on an
    // origin that has not acquired a credential of its own.
    const stateStorage = {
      get: (_key: string) => ({
        principal: Principal.selfAuthenticating(new Uint8Array([1, 2, 3])),
        expiration: (BigInt(Date.now()) + 3_600_000n) * 1_000_000n,
        held: false,
      }),
      set: vi.fn(),
      remove: vi.fn(),
      discard: vi.fn(),
      subscribe: () => () => {},
    };

    const client = track(new AuthClient({ stateStorage }));

    // Someone is signed in within that store's reach; this origin cannot act.
    expect(stateStorage.get(SLOTS.state)).not.toBeNull();
    expect(client.isAuthenticated()).toBe(false);
  });

  it('keeps two clients under one origin apart when they are namespaced', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const first = track(new AuthClient({ credentialStorage, namespace: 'one' }));
    handleSignIn(FakeTransport.last());
    await first.signIn();

    // Same store, different namespace: the second client writes elsewhere and
    // finds nothing of the first's.
    const second = track(new AuthClient({ credentialStorage, namespace: 'two' }));
    const identity = await second.getIdentity();

    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(await credentialStorage.get('one:session')).not.toBeNull();
    expect(await credentialStorage.get('two:session')).toBeNull();
    // The record of who is signed in moves with the slots. Leaving it fixed gave
    // two namespaced clients their own credentials and one shared answer to who
    // was signed in, which is the half a namespace exists to prevent.
    expect(localStorage.getItem('one:ic-session-state')).not.toBeNull();
    expect(localStorage.getItem('ic-session-state')).toBeNull();
  });

  it('keeps a namespaced sign-in wholly inside its namespace', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const client = track(
      new AuthClient({
        credentialStorage,
        namespace: 'one',
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();

    // Every name the sign-in touches carries the prefix. A bare one left behind
    // is a credential the client never reads and never clears: the identity
    // would mint again on the next load, and sign-out would miss it.
    expect(await credentialStorage.get('one:session')).not.toBeNull();
    expect(await credentialStorage.get('one:app')).not.toBeNull();
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();

    await client.signOut();

    expect(await credentialStorage.get('one:session')).toBeNull();
    expect(await credentialStorage.get('one:app')).toBeNull();
  });

  it('reports a denied silent request as one needing a ceremony', async () => {
    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
        prompt: 'none',
      }),
    );
    FakeTransport.last().onRequest((request) => ({
      jsonrpc: '2.0',
      id: request.id ?? null,
      error: { code: 3002, message: 'interaction required', data: { reason: 'login_required' } },
    }));

    // A denial, not a failure: 3002 is in ICRC-25's user-action range, which is
    // the whole point of the code — a caller that cannot tell this apart from a
    // transport error has no way to decide between signing in and retrying.
    const error = await client.signIn().catch((thrown: unknown) => thrown);
    expect(error).toBeInstanceOf(InteractionRequiredError);
    expect((error as InteractionRequiredError).reason).toBe('login_required');
  });

  it('leaves any other denial an ordinary error', async () => {
    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );
    FakeTransport.last().onRequest((request) => ({
      jsonrpc: '2.0',
      id: request.id ?? null,
      error: { code: 4000, message: 'user cancelled' },
    }));

    // Everything else stays what it was. Reading `interaction_required` into a
    // cancelled ceremony would have an app skip the sign-in the user asked to
    // abandon.
    const error = await client.signIn().catch((thrown: unknown) => thrown);
    expect(error).not.toBeInstanceOf(InteractionRequiredError);
    expect((error as Error).message).toBe('user cancelled');
  });

  it('refuses half of an identity provider, which would mint against mainnet', () => {
    expect(() =>
      track(
        new AuthClient({
          // @ts-expect-error the URL and the canister are named together
          identityProvider: { authorizeUrl: 'https://id.ai/authorize' },
        }),
      ),
    ).toThrow('together, or neither');
    expect(() =>
      track(
        new AuthClient({
          // @ts-expect-error the URL and the canister are named together
          identityProvider: { canisterId: 'rdmx6-jaaaa-aaaaa-aaadq-cai' },
        }),
      ),
    ).toThrow('together, or neither');
  });

  it('refuses the identity provider as a bare URL, which it used to be', () => {
    // Silently ignored would mean both halves falling back to mainnet.
    expect(() =>
      track(new AuthClient({ identityProvider: 'https://id.ai/authorize' as never })),
    ).toThrow(TypeError);
    expect(() =>
      track(new AuthClient({ identityProvider: new URL('https://id.ai/authorize') as never })),
    ).toThrow(TypeError);
  });

  // A restore reaches the network, so it can fail for a reason that has nothing
  // to do with this browser's state. Caching that failure would leave every
  // later call replaying it for the life of the page, with no way to retry.
  it('restores again after a failed restore, rather than replaying the failure', async () => {
    const inner = new MemoryCredentialStorage();
    let failed = false;
    const credentialStorage = {
      shared: inner.shared,
      durable: inner.durable,
      create: () => inner.create(),
      get: vi.fn(async (slot: string) => {
        if (!failed) {
          failed = true;
          throw new Error('the store was unreachable');
        }
        return await inner.get(slot);
      }),
      set: (slot: string, credential: Parameters<typeof inner.set>[1]) =>
        inner.set(slot, credential),
      remove: (slot: string) => inner.remove(slot),
    };
    const client = track(new AuthClient({ credentialStorage }));

    await expect(client.getIdentity()).rejects.toThrow('the store was unreachable');

    // The second call reads the store again instead of handing back the first
    // call's rejection.
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(credentialStorage.get.mock.calls.length).toBeGreaterThan(1);
    client.dispose();
  });

  it('releases the identity it replaces, so a discarded one stops minting', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    handleSignIn(FakeTransport.last());
    const first = (await client.signIn()) as SessionIdentity;
    const released = vi.spyOn(first, 'dispose');

    handleSignIn(FakeTransport.last());
    const second = await client.signIn();

    // The replaced identity has a rotation scheduled against a slot this client
    // no longer writes for the same account, so letting it go unreleased leaves
    // a timer minting for a sign-in that has been superseded.
    expect(second).not.toBe(first);
    expect(released).toHaveBeenCalled();
  });

  it('names no session bounds of its own', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn();

    // How long a sign-in lasts is the provider's policy. A number invented here
    // would be a fourth opinion, after the provider, the user at consent, and an
    // organization's cap.
    expect(transport.requests[0].params).not.toHaveProperty('maxTimeToLive');
    expect(transport.requests[0].params).not.toHaveProperty('maxTimeToIdle');
  });

  it('should sign users out', async () => {
    const client = track(new AuthClient());
    await client.signOut();
    expect(client.isAuthenticated()).toBe(false);
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
  });

  it('navigates to a same-origin returnTo once the sign-in is stored', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();

    // Captured at the moment of navigation rather than after it. This leaves the
    // page, so what matters is that the sign-in was already stored when it did —
    // asserting on the state afterwards would pass whatever the order was.
    // Every call, not the last one: a flow that navigated early and again at the
    // end would leave a final `true` behind and look correct.
    const storedAtEachNavigation: boolean[] = [];
    const replace = vi.fn(() => {
      storedAtEachNavigation.push(stateStorage.get(SLOTS.state) !== null);
    });
    vi.stubGlobal('location', {
      replace,
      reload: vi.fn(),
      href: 'http://localhost/sign-in',
      origin: 'http://localhost',
    });

    const client = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());

    await client.signIn({ returnTo: '/app' });

    // Replaced, not pushed: the sign-in page and the redirect chain that led
    // through it are not somewhere a back button should return to.
    expect(replace).toHaveBeenCalledWith('http://localhost/app');
    expect(storedAtEachNavigation).toEqual([true]);
    expect(await credentialStorage.get(SLOTS.session)).not.toBeNull();
  });

  it('ignores a cross-origin or javascript: returnTo on sign in', async () => {
    const replace = vi.fn();
    vi.stubGlobal('location', {
      replace,
      reload: vi.fn(),
      href: 'http://localhost/sign-in',
      origin: 'http://localhost',
    });

    for (const returnTo of [
      'https://evil.example/app',
      '//evil.example/app',
      'javascript:alert(1)',
    ]) {
      const client = track(
        new AuthClient({
          credentialStorage: new MemoryCredentialStorage(),
        }),
      );
      handleSignIn(FakeTransport.last());

      // Ignored rather than refused: a returnTo is a convenience, and failing the
      // sign-in over one would be worse than landing where the caller started.
      await expect(client.signIn({ returnTo })).resolves.toBeDefined();
    }

    expect(replace).not.toHaveBeenCalled();
  });

  it('does not navigate when no returnTo was given', async () => {
    const replace = vi.fn();
    vi.stubGlobal('location', {
      replace,
      reload: vi.fn(),
      href: 'http://localhost/app',
      origin: 'http://localhost',
    });
    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );
    handleSignIn(FakeTransport.last());

    await client.signIn();

    expect(replace).not.toHaveBeenCalled();
  });

  it('navigates to a same-origin returnTo on sign out', async () => {
    const assign = vi.fn();
    vi.stubGlobal('location', {
      reload: vi.fn(),
      assign,
      href: 'http://localhost/app',
      origin: 'http://localhost',
    });
    const client = track(new AuthClient());
    await client.signOut({ returnTo: '/logged-out' });
    expect(assign).toHaveBeenCalledWith('http://localhost/logged-out');
  });

  // A `pushState` would leave the document as it is, and it fires no `popstate`,
  // so an application routing off history would keep the signed-in view on
  // screen under a signed-out URL.
  it('leaves the history alone rather than rewriting the URL in place', async () => {
    vi.stubGlobal('location', {
      reload: vi.fn(),
      assign: vi.fn(),
      href: 'http://localhost/app',
      origin: 'http://localhost',
    });
    const client = track(new AuthClient());
    const pushState = vi.spyOn(window.history, 'pushState').mockImplementation(() => {});
    await client.signOut({ returnTo: '/logged-out' });
    expect(pushState).not.toHaveBeenCalled();
    pushState.mockRestore();
  });

  it('refuses a cross-origin, protocol-relative, or javascript: returnTo', async () => {
    // A concrete same-origin location so `//evil.example` resolves (to
    // http://evil.example/) and is rejected on the origin check — not because
    // the base is undefined.
    vi.stubGlobal('location', {
      reload: vi.fn(),
      assign: vi.fn(),
      href: 'http://localhost/app',
      origin: 'http://localhost',
    });
    const client = track(new AuthClient());
    for (const returnTo of [
      'https://evil.example/phish',
      '//evil.example',
      'javascript:fetch("https://evil.example/" + document.cookie)',
    ]) {
      await client.signOut({ returnTo });
    }
    // The sink is never reached, so nothing navigated away from this page.
    expect(window.location.assign).not.toHaveBeenCalled();
    expect(window.location.href).toBe('http://localhost/app');
  });

  it.each([
    ['google', 'https://accounts.google.com'],
    ['apple', 'https://appleid.apple.com'],
    ['microsoft', 'https://login.microsoftonline.com/{tid}/v2.0'],
  ] as const)('should pass openid=%s search param to the transport', (provider, expectedUrl) => {
    track(new AuthClient({ openIdProvider: provider }));
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.get('openid')).toBe(expectedUrl);
  });

  it('should not include openid search param when openIdProvider is not set', () => {
    track(new AuthClient());
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.has('openid')).toBe(false);
  });

  it.each(['none', 'login'] as const)(
    'should pass prompt=%s search param to the transport',
    (prompt) => {
      track(new AuthClient({ prompt }));
      const url = new URL(FakeTransport.last().options.url ?? '');
      expect(url.searchParams.get('prompt')).toBe(prompt);
    },
  );

  it('should pass the hint principal as text in the search param', () => {
    track(new AuthClient({ hint: Principal.fromText('2vxsx-fae') }));
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.get('hint')).toBe('2vxsx-fae');
  });

  it('asks for the sign-in to be kept where the store is one siblings read', () => {
    track(new AuthClient({ stateStorage: new CookieStateStorage({ domain: 'localhost' }) }));

    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.get('resumable')).toBe('true');
  });

  it('asks for nothing to be kept for a store only this origin reads', () => {
    track(new AuthClient({ stateStorage: new MemoryStateStorage() }));

    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.has('resumable')).toBe(false);
  });

  it.each([
    ['on', true, 'true'],
    ['off', false, null],
  ] as const)('lets the option turn it %s over the store', (_name, resumable, expected) => {
    // A cross-origin arrangement that is not sibling subdomains opts in by hand;
    // siblings that should each sign in properly force it off.
    track(
      new AuthClient({
        resumable,
        stateStorage: resumable
          ? new MemoryStateStorage()
          : new CookieStateStorage({ domain: 'localhost' }),
      }),
    );

    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.get('resumable')).toBe(expected);
  });

  it('should include neither prompt nor hint when they are not set', () => {
    track(new AuthClient());
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.has('prompt')).toBe(false);
    expect(url.searchParams.has('hint')).toBe(false);
  });

  it('acquires silently for the account the state names, without a ceremony', async () => {
    // What a sibling subdomain's sign-in leaves for this origin: a shared state
    // naming an account, and no credentials of its own.
    const stateStorage = new MemoryStateStorage();
    const signedIn = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());
    await signedIn.signIn();
    const account = stateStorage.get(SLOTS.state)?.principal;

    const sibling = track(
      new AuthClient({
        stateStorage,
        credentialStorage: new MemoryCredentialStorage(),
        prompt: 'none',
        hint: account,
      }),
    );
    const transport = FakeTransport.last();
    handleSignIn(transport);
    const identity = await sibling.signIn();

    const url = new URL(transport.options.url ?? '');
    expect(url.searchParams.get('prompt')).toBe('none');
    expect(url.searchParams.get('hint')).toBe(account?.toText());
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
  });

  it('should name the account of its own latest sign-in as the hint', async () => {
    const client = track(new AuthClient());
    handleSignIn(FakeTransport.last());
    const hint = () => new URL(FakeTransport.last().options.url ?? '').searchParams.get('hint');
    expect(hint()).toBeNull();

    const first = (await client.signIn()).getPrincipal().toText();
    await vi.waitFor(() => expect(hint()).toBe(first));

    minted.accountKey = Ed25519KeyIdentity.generate();
    const second = (await client.signIn()).getPrincipal().toText();
    expect(second).not.toBe(first);
    await vi.waitFor(() => expect(hint()).toBe(second));
  });

  it('should not replace its signer once disposed', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn();
    client.dispose();
    await new Promise((resolve) => setTimeout(resolve, 300));

    expect(FakeTransport.last()).toBe(transport);
  });

  it('should not replace its signer when another client disposes it in the same change', async () => {
    const stateStorage = new MemoryStateStorage();
    const first = track(new AuthClient({ stateStorage }));
    const second = track(new AuthClient({ stateStorage }));
    first.subscribe(() => second.dispose());
    const created = FakeTransport.instances.length;

    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([1, 2, 3])),
      expiration: BigInt(Date.now() + 60_000) * 1_000_000n,
    });

    expect(FakeTransport.instances.length).toBe(created + 1);
  });

  it('should pass a normalized sso search param to the transport', async () => {
    track(new AuthClient({ ssoDomain: ' DFINITY.org ' }));
    const url = new URL((await FakeTransport.last().options.url) ?? '');
    expect(url.searchParams.get('sso')).toBe('dfinity.org');
  });

  it('should not include sso search param when ssoDomain is not set', () => {
    track(new AuthClient());
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.has('sso')).toBe(false);
  });

  it('should report an ssoDomain that is not a bare domain as invalid, and pass it on as typed', async () => {
    const client = track(new AuthClient({ ssoDomain: ' https://dfinity.org ' }));
    expect(client.getSsoStatus()).toEqual({
      state: 'invalid',
      reason: 'ssoDomain "https://dfinity.org" has a scheme',
    });
    const url = new URL((await FakeTransport.last().options.url) ?? '');
    expect(url.searchParams.get('sso')).toBe('https://dfinity.org');
  });

  it('should throw when both one-click entry points are set', () => {
    expect(() =>
      track(
        new AuthClient({
          openIdProvider: 'google',
          // @ts-expect-error the two entry points are mutually exclusive
          ssoDomain: 'dfinity.org',
        }),
      ),
    ).toThrow('mutually exclusive');
  });

  it('should pass derivationOrigin as a search param alongside sso', () => {
    track(
      new AuthClient({ ssoDomain: 'dfinity.org', derivationOrigin: 'https://app.example.com' }),
    );
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.get('derivationOrigin')).toBe('https://app.example.com');
  });

  it('should not pass derivationOrigin as a search param without sso', () => {
    track(new AuthClient({ derivationOrigin: 'https://app.example.com' }));
    const url = new URL(FakeTransport.last().options.url ?? '');
    expect(url.searchParams.has('derivationOrigin')).toBe(false);
  });

  it('should forward windowOpenerFeatures to the transport', () => {
    track(new AuthClient({ windowOpenerFeatures: 'width=500,height=600' }));
    expect(FakeTransport.last().options.windowOpenerFeatures).toBe('width=500,height=600');
  });

  it('memoize runs the producer and returns its value in window mode', async () => {
    const client = track(new AuthClient()); // default 'window' transport
    const produce = vi.fn(async () => 'value');

    expect(await client.memoize(produce)).toBe('value');
    expect(produce).toHaveBeenCalledOnce();
  });
});

describe('AuthClient signIn', () => {
  it('should return the authenticated identity', async () => {
    const client = track(new AuthClient());
    handleSignIn(FakeTransport.last());
    const identity = await client.signIn();
    expect(identity.getPrincipal().toString()).toBeTruthy();
  });

  it('should propagate signer errors from the delegation request', async () => {
    const client = track(new AuthClient());
    handleSignIn(FakeTransport.last(), {
      error: { code: -1, message: 'connection failed' },
    });
    await expect(client.signIn()).rejects.toThrow('connection failed');
  });

  it('fails the sign-in when the session granted has nothing left to mint against', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());

    // One millisecond of session: the fixture takes the chain's life from the
    // requested ceiling. Nothing can be minted against it, so an identity built
    // around it could never sign.
    await expect(client.signIn({ maxTimeToLive: 1_000_000n })).rejects.toThrow(SessionGoneError);

    // And nothing is recorded. Reporting a sign-in that cannot make a call would
    // have the application render a signed-in page and fail on its first request,
    // which is the outcome this refusal exists to avoid.
    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
  });

  it('asks for a session, carrying maxTimeToLive and no targets', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    // An hour, in nanoseconds. The value only has to survive onto the wire, but
    // the fixture derives the session's own life from it — so a token number here
    // would build a session already too short to mint against, which is a
    // different outcome and not the one this test is about.
    await client.signIn({ maxTimeToLive: 3_600_000_000_000n });

    const req = transport.requests[0];
    expect(req.method).toBe('ii_session_delegation');
    expect(req.params?.sessionPublicKey).toEqual(expect.any(String));
    expect(req.params?.maxTimeToLive).toBe('3600000000000');
    // A session chain is restricted to Internet Identity, so an application has
    // no targets to ask for: what it may call is decided by the delegations
    // minted from the session, not by the session itself.
    expect(req.params?.targets).toBeUndefined();
  });

  it('carries maxTimeToIdle where the application asked for one', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn({ maxTimeToLive: 3_600_000_000_000n, maxTimeToIdle: 600_000_000_000n });

    expect(transport.requests[0].params?.maxTimeToIdle).toBe('600000000000');
    client.dispose();
  });

  it('omits maxTimeToIdle where it did not, leaving the provider its own default', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn({ maxTimeToLive: 3_600_000_000_000n });

    // Absent rather than a number this library picked: the bound belongs to the
    // canister, and sending one here would quietly override its default.
    expect(transport.requests[0].params).not.toHaveProperty('maxTimeToIdle');
    client.dispose();
  });

  it('should forward derivationOrigin on every request as icrc95DerivationOrigin', async () => {
    const client = track(new AuthClient({ derivationOrigin: 'https://example.com' }));
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn();

    expect(transport.requests[0].params?.icrc95DerivationOrigin).toBe('https://example.com');
  });

  it('should send no derivation origin where the page declares none', async () => {
    vi.stubGlobal('fetch', () => Promise.resolve(new Response(null, { status: 404 })));
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn();

    expect(transport.requests[0].params).not.toHaveProperty('icrc95DerivationOrigin');
  });

  it('should say so where it signs in as an installed web app of Safari', async () => {
    Object.defineProperty(navigator, 'standalone', { configurable: true, value: true });
    try {
      const client = track(new AuthClient());
      const transport = FakeTransport.last();
      handleSignIn(transport);

      await client.signIn();

      expect(transport.requests[0].params?.installedApp).toBe(true);
    } finally {
      Reflect.deleteProperty(navigator, 'standalone');
    }
  });

  it('should omit installedApp where it signs in from the browser', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);

    await client.signIn();

    expect(transport.requests[0].params).not.toHaveProperty('installedApp');
  });

  it('should persist the key and its delegation as one record after sign-in', async () => {
    const storage = spyStorage();
    const client = track(new AuthClient({ credentialStorage: storage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();

    const session = storage.writes.filter((write) => write.slot === SLOTS.session);
    expect(session).toHaveLength(1);
    expect(session[0]?.credential.identity).toBeDefined();
    expect(session[0]?.credential.chain).toBeDefined();
  });

  it('should generate a fresh key for each sign-in', async () => {
    const storage = spyStorage();
    const client = track(new AuthClient({ credentialStorage: storage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    await client.signIn();

    const keys = storage.writes
      .filter((write) => write.slot === SLOTS.session)
      .map((write) => write.credential.identity.getPublicKey().toDer().toString());
    expect(keys).toHaveLength(2);
    expect(keys[0]).not.toEqual(keys[1]);
  });

  it('should report the user as authenticated after sign-in', async () => {
    const client = track(new AuthClient({}));
    handleSignIn(FakeTransport.last());
    expect(client.isAuthenticated()).toBe(false);
    await client.signIn();
    expect(client.isAuthenticated()).toBe(true);
  });

  // Clients that bring no state store share one, so another client in the page
  // is told of a sign-in as it happens rather than when a message arrives.
  it('reports a sign-in to another default client in the page at once', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const client = track(new AuthClient({ credentialStorage }));
    handleSignIn(FakeTransport.last());
    const other = track(new AuthClient({ credentialStorage }));
    const told = vi.fn();
    other.subscribe(told);

    await client.signIn();

    expect(other.isAuthenticated()).toBe(true);
    expect(told).toHaveBeenCalled();
  });

  it('should report the user as not authenticated after sign-out', async () => {
    const client = track(new AuthClient({}));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    expect(client.isAuthenticated()).toBe(true);
    await client.signOut();
    expect(client.isAuthenticated()).toBe(false);
  });

  it('records the account and the expiry in the supplied state storage', async () => {
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();

    const state = stateStorage.get(SLOTS.state);
    const identity = await client.getIdentity();
    expect(state?.principal.toText()).toBe(identity.getPrincipal().toText());
    expect(state?.expiration).toBeGreaterThan(BigInt(Date.now()) * BigInt(1_000_000));
  });

  it('names who is signed in synchronously, from the state', () => {
    const stateStorage = new MemoryStateStorage();
    const principal = Principal.selfAuthenticating(new Uint8Array([1, 2, 3]));
    stateStorage.set(SLOTS.state, {
      principal,
      expiration: BigInt(Date.now() + 60_000) * 1_000_000n,
    });
    const client = track(new AuthClient({ stateStorage }));

    // No await, no store opened, no mint: this is the answer a page renders on.
    expect(client.getPrincipal()?.toText()).toBe(principal.toText());
  });

  it('names nobody when no record exists', () => {
    const client = track(
      new AuthClient({
        stateStorage: new MemoryStateStorage(),
      }),
    );
    expect(client.getPrincipal()).toBeUndefined();
  });

  it('names nobody for a session that has expired, and agrees with isAuthenticated', () => {
    const stateStorage = new MemoryStateStorage();
    const principal = Principal.selfAuthenticating(new Uint8Array([4, 5, 6]));
    stateStorage.set(SLOTS.state, {
      principal,
      expiration: BigInt(Date.now() - 60_000) * 1_000_000n,
    });
    const client = track(new AuthClient({ stateStorage }));

    // A principal here means calls made as it will be accepted. `if
    // (getPrincipal())` is the check an application reaches for, so answering for
    // a session that has ended would have it act on one.
    expect(client.getPrincipal()).toBeUndefined();
    expect(client.isAuthenticated()).toBe(false);

    // Nothing is lost: getStatus() carries the account, with the status attached
    // so it cannot be mistaken for permission to act.
    const status = client.getStatus();
    expect(status.state).toBe('expired');
    expect(status.state !== 'signed-out' && status.principal.toText()).toBe(principal.toText());
  });

  it('never disagrees with isAuthenticated', () => {
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ stateStorage }));
    const principal = Principal.selfAuthenticating(new Uint8Array([7, 8, 9]));

    for (const expiration of [
      BigInt(Date.now() + 60_000) * 1_000_000n,
      BigInt(Date.now() - 60_000) * 1_000_000n,
    ]) {
      stateStorage.set(SLOTS.state, { principal, expiration });
      // One predicate, two return types. They are the same question, so an
      // application cannot get a principal it is not allowed to act as.
      expect(client.getPrincipal() !== undefined).toBe(client.isAuthenticated());
    }

    stateStorage.remove(SLOTS.state);
    expect(client.getPrincipal() !== undefined).toBe(client.isAuthenticated());
  });

  it('answers isAuthenticated from the state storage and not from the delegation', async () => {
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    expect(client.isAuthenticated()).toBe(true);

    // The delegation is untouched; only the state is gone.
    stateStorage.remove(SLOTS.state);

    expect(client.isAuthenticated()).toBe(false);
  });

  it('restores a session and adopts the app credential rather than minting again', async () => {
    const credentialStorage = new IdbCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await first.signIn();
    const after = minted.count;

    const second = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    const identity = await second.getIdentity();

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(minted.count).toBe(after); // what was stored was enough
  });

  it('mints on a load that finds no app credential, which is where the account comes from', async () => {
    const credentialStorage = new IdbCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await first.signIn();

    // Put the store in the state a spent delegation leaves it in. The removal
    // itself is TAB-5's, covered in session-identity.test.ts; here it is setup
    // for what a load does when it finds no app credential.
    await credentialStorage.remove(SLOTS.app);
    const after = minted.count;

    const second = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    const identity = await second.getIdentity();

    expect(minted.count).toBe(after + 1);
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
  });

  it('drops a session the state no longer names, as a sibling signing in elsewhere leaves it', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await first.signIn();

    // What a sibling subdomain signing in as someone else leaves behind: the
    // shared record names another account, while this origin's credentials do not.
    const other = stateStorage.get(SLOTS.state);
    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([9, 9, 9])),
      expiration: other?.expiration ?? 0n,
    });

    const second = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    const identity = await second.getIdentity();

    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
  });

  it('does not restore a session the state does not back, and drops it', async () => {
    const credentialStorage = new IdbCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await first.signIn();
    expect(await credentialStorage.get(SLOTS.session)).not.toBeNull();

    // Only the state goes; the credential is left exactly where it was.
    stateStorage.remove(SLOTS.state);

    const second = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    const identity = await second.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
  });

  it('mints inside the ceremony, so the identity it returns already holds one', async () => {
    const storage = spyStorage();
    const client = track(
      new AuthClient({
        credentialStorage: storage,
      }),
    );
    handleSignIn(FakeTransport.last());

    const before = minted.count;
    const identity = (await client.signIn()) as DelegationIdentity;

    // A delta: the counter is shared across this file, so an absolute number
    // would pass on mints another test made.
    expect(minted.count).toBe(before + 1);
    expect(identity.getDelegation().delegations).toHaveLength(1);
    expect(await storage.get(SLOTS.app)).not.toBeNull();
  });

  it('records the account the mint reported, not the session chain it was signed with', async () => {
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());

    const identity = await client.signIn();

    // The session chain is rooted at the session's own key; only a mint reports
    // the key an application's canisters see.
    const accountDer = minted.accountKey?.getPublicKey().toDer();
    const account = Principal.selfAuthenticating(new Uint8Array(accountDer ?? []));
    expect(stateStorage.get(SLOTS.state)?.principal.toText()).toBe(account.toText());
    expect(identity.getPrincipal().toText()).toBe(account.toText());
  });

  it('refuses a session chain issued to a different key', async () => {
    const client = track(new AuthClient({}));
    const other = Ed25519KeyIdentity.generate();
    handleSignIn(FakeTransport.last(), {
      result: encodeDelegationChainResponse(
        await DelegationChain.create(
          Ed25519KeyIdentity.generate(),
          other.getPublicKey(),
          new Date(Date.now() + 3.6e6),
          { targets: [II_CANISTER] },
        ),
      ),
    });

    await expect(client.signIn()).rejects.toThrow(/does not delegate to the key/);
  });

  it('replaces the app credential rather than clearing it while signing in', async () => {
    const storage = spyStorage();
    const client = track(
      new AuthClient({
        credentialStorage: storage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();
    const first = await storage.get(SLOTS.app);

    handleSignIn(FakeTransport.last());
    await client.signIn();

    // The slot every tab of this origin reads is never emptied: a ceremony mints
    // into its own slot and the promotion overwrites, so a sign-in that failed
    // would have cost the other tabs nothing.
    expect(storage.remove).not.toHaveBeenCalledWith(SLOTS.app);
    expect((await storage.get(SLOTS.app))?.chain?.toJSON()).not.toEqual(first?.chain?.toJSON());
    // And the ceremony's own slot does not outlive it.
    expect(await storage.get(SLOTS.appPending)).toBeNull();
  });

  it('leaves the shared app credential alone when a ceremony fails', async () => {
    const storage = spyStorage();
    const client = track(
      new AuthClient({
        credentialStorage: storage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();
    const before = await storage.get(SLOTS.app);

    // A ceremony that never resolves: nothing shared may change on its account.
    minted.refuse = true;
    await expect(client.signIn()).rejects.toThrow();
    minted.refuse = false;

    expect((await storage.get(SLOTS.app))?.chain?.toJSON()).toEqual(before?.chain?.toJSON());
  });

  it('ends the session at the canister when signing out', async () => {
    const client = track(new AuthClient({}));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    const before = minted.revoked;

    await client.signOut();

    expect(minted.revoked).toBe(before + 1);
  });

  // A popup may only be opened from the task the click started, so `signIn` must
  // ask the browser for nothing before the window is opened — two lock requests
  // in front of it were enough for Chromium to refuse the window, and the
  // ceremony then failed with a message about the channel having been taken.
  it('asks for no lock before the signer window is open', async () => {
    const opened = vi.spyOn(FakeTransport.prototype, 'establishChannel');
    const openedFirst: boolean[] = [];
    const request = vi.fn(async (_name: string, _options: unknown, run: () => unknown) => {
      openedFirst.push(opened.mock.calls.length > 0);
      return run();
    });
    vi.stubGlobal('navigator', { locks: { request } });
    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );

    // Not awaited: this is what runs in the click's own task. The window is
    // opened in it, and every lock is asked for after that.
    const signingIn = client.signIn();
    expect(opened).toHaveBeenCalledOnce();

    handleSignIn(FakeTransport.last());
    await signingIn;
    opened.mockRestore();

    expect(openedFirst).not.toContain(false);

    // Taken once the ceremony was under way, so the exclusivity is not given up
    // for the sake of the ordering.
    const names = request.mock.calls.map(([name]) => name);
    expect(names).toContain('ic-auth-signer-channel');
    expect(names).toContain(`${SLOTS.state}:sign-in`);
  });

  // The device has to end up signed out whatever the canister did, and the
  // application has to be able to find out that the apps were not signed out.
  // Swallowing the failure gives up the second; failing before the wipe gives up
  // the first.
  it('signs the device out and still raises a revoke the canister refused', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();
    minted.refuseRevoke = true;

    try {
      await expect(client.signOut()).rejects.toThrow('the canister could not write');
    } finally {
      minted.refuseRevoke = false;
      // A sign-out that throws still leaves a client holding listeners, and at
      // this layer those mint.
      client.dispose();
    }

    // Wiped regardless, and wiped before the throw rather than after it.
    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
    expect(client.isAuthenticated()).toBe(false);
  });

  it('carries the configured canister and agent options to the minter', async () => {
    const canisterId = Principal.fromText('aaaaa-aa');
    const agentOptions = { host: 'https://example.test' };
    const client = track(
      new AuthClient({
        identityProvider: { authorizeUrl: 'https://id.ai/authorize', canisterId },
        agentOptions,
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();

    expect(minted.createdWith.at(-1)).toEqual({ canisterId, agentOptions });
  });

  it('takes the mint lock away on sign-out instead of queueing on it', async () => {
    const stolen: { name: string; steal: boolean }[] = [];
    const request = vi.fn(async (name: string, optionsOrRun: unknown, maybeRun?: () => unknown) => {
      const options = (typeof optionsOrRun === 'function' ? {} : optionsOrRun) as {
        steal?: boolean;
      };
      const run = (typeof optionsOrRun === 'function' ? optionsOrRun : maybeRun) as () => unknown;
      stolen.push({ name, steal: options.steal === true });
      return run();
    });
    vi.stubGlobal('navigator', { locks: { request } });

    const credentialStorage = new IdbCredentialStorage(); // shared === true
    const client = track(
      new AuthClient({
        credentialStorage,
        namespace: 'one',
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();

    await client.signOut();

    // Stolen, not queued: a sign-out must not wait on another tab's canister
    // call. And named from the namespace, like everything else the client writes.
    expect(stolen).toContainEqual({ name: 'one:app', steal: true });
  });

  it('does not touch the mint lock on sign-out where no other tab can read the store', async () => {
    const request = vi.fn(async (_name: string, _options: unknown, run: () => unknown) => run());
    vi.stubGlobal('navigator', { locks: { request } });

    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(), // shared === false,
      }),
    );
    handleSignIn(FakeTransport.last());
    await client.signIn();
    request.mockClear();

    await client.signOut();

    // Nothing else can be holding the app slot, so there is nothing to take away.
    const names = request.mock.calls.map(([name]) => name);
    expect(names).not.toContain(SLOTS.app);
    // The sign-in itself is still exclusive: the state record is shared between
    // clients whatever the credential store does, so a sign-out taking over from
    // a sign-in is not about what a second tab can read.
    expect(names).toContain(`${SLOTS.state}:sign-in`);
  });

  // The ceremony's own mint and its four writes run outside the mint lock, on
  // purpose, so a sign-out stealing that lock never reached them: the sign-out
  // revoked and wiped, and then the sign-in wrote the session, the state record
  // and the app credential straight back. The user was signed in again after
  // asking to be signed out.
  it('a sign-out is not undone by the sign-in it interrupted', async () => {
    stubLocks();
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );

    // Hold the ceremony open at its last call, so the sign-out lands while the
    // writes are still ahead of it.
    let releaseMint: () => void = () => {};
    const mintReached = new Promise<void>((reached) => {
      minted.onMint = () => {
        reached();
        return new Promise<void>((done) => {
          releaseMint = done;
        });
      };
    });

    handleSignIn(FakeTransport.last());
    const signingIn = client.signIn();
    try {
      await mintReached;
    } finally {
      minted.onMint = undefined;
    }

    await client.signOut();
    releaseMint();

    await expect(signingIn).rejects.toBeInstanceOf(SupersededError);
    // Nothing the ceremony had assembled reached a shared slot.
    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
    expect(client.isAuthenticated()).toBe(false);
  });

  // Disposing is "stop using this client", so the ceremony it was running stops
  // too — and stops before its writes, since another instance may be acting on
  // those same slots.
  it('a disposed client finishes no ceremony and writes nothing', async () => {
    stubLocks();
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));

    let releaseMint: () => void = () => {};
    const mintReached = new Promise<void>((reached) => {
      minted.onMint = () => {
        reached();
        return new Promise<void>((done) => {
          releaseMint = done;
        });
      };
    });

    handleSignIn(FakeTransport.last());
    const signingIn = client.signIn();
    try {
      await mintReached;
    } finally {
      minted.onMint = undefined;
    }

    client.dispose();
    releaseMint();

    await expect(signingIn).rejects.toBeInstanceOf(SupersededError);
    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
  });

  // What it must not do is reach anything it does not own.
  it('disposing releases the locks it holds rather than taking any', async () => {
    stubLocks();
    const held = stealLock('ic-auth-signer-channel');
    await Promise.resolve();

    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    client.dispose();
    await Promise.resolve();
    await Promise.resolve();

    // A client that never started an interaction holds no lock, so there was
    // nothing of anyone else's to give up.
    expect(held.stolen.aborted).toBe(false);
    held.release();
  });

  it('supersedes the earlier of two sign-ins on one client', async () => {
    stubLocks();
    const client = track(
      new AuthClient({
        credentialStorage: new MemoryCredentialStorage(),
        stateStorage: new MemoryStateStorage(),
      }),
    );

    let releaseMint: () => void = () => {};
    const mintReached = new Promise<void>((reached) => {
      minted.onMint = () => {
        reached();
        return new Promise<void>((done) => {
          releaseMint = done;
        });
      };
    });

    handleSignIn(FakeTransport.last());
    const earlier = client.signIn();
    await mintReached;
    minted.onMint = undefined;

    // The double click, on the same client. Both calls used to write one field,
    // so the first checked the second's lock and carried on writing.
    handleSignIn(FakeTransport.last());
    const later = client.signIn();
    releaseMint();

    await expect(earlier).rejects.toBeInstanceOf(SupersededError);
    await expect(later).resolves.toBeDefined();
  });

  it('the later of two sign-ins wins, and the earlier writes nothing', async () => {
    stubLocks();
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const shared = { credentialStorage, stateStorage };

    let releaseMint: () => void = () => {};
    const mintReached = new Promise<void>((reached) => {
      minted.onMint = () => {
        reached();
        return new Promise<void>((done) => {
          releaseMint = done;
        });
      };
    });

    let earlier: Promise<unknown> = Promise.resolve();
    try {
      const first = track(new AuthClient(shared));
      handleSignIn(FakeTransport.last());
      earlier = first.signIn();
      await mintReached;
    } finally {
      // Only the first ceremony is held; the second must be free to finish.
      minted.onMint = undefined;
    }

    // The second press is the one the user means.
    const second = track(new AuthClient(shared));
    handleSignIn(FakeTransport.last());
    await second.signIn();
    releaseMint();

    await expect(earlier).rejects.toBeInstanceOf(SupersededError);
    expect(second.isAuthenticated()).toBe(true);
  });

  it('clears both credentials on sign-out, not just the session', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const client = track(new AuthClient({ credentialStorage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    expect(await credentialStorage.get(SLOTS.app)).not.toBeNull();

    await client.signOut();

    // Teardown covers every slot rather than whichever one a caller names, so a
    // delegation cannot outlive the sign-in it was minted under.
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
  });

  it('mints on the page load that restores a session, before any request', async () => {
    // Memory-backed: these tests move a fake clock, and IndexedDB does not
    // settle while one is installed.
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    await first.signIn();
    first.dispose();

    // Put the store in the state a spent delegation leaves it in, so this load is
    // due a mint. The removal is TAB-5's own, covered in session-identity.test.ts.
    await credentialStorage.remove(SLOTS.app);
    minted.count = 0;
    const restored = track(new AuthClient({ credentialStorage, stateStorage }));

    // `pageshow` fires as part of the load, which is before the asynchronous
    // restore has produced an identity. The refresh has to wait for it, or the
    // load mints nothing and the first user action pays for the round trip.
    globalThis.dispatchEvent(new Event('pageshow'));
    for (let i = 0; i < 200 && minted.count === 0; i++) {
      await new Promise((resolve) => setTimeout(resolve, 5));
    }

    expect(minted.count).toBeGreaterThan(0);
    restored.dispose();
  });

  it('mints when the tab comes back, if one is due', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    // The clock moves while the tab is in the background; its own timers do not
    // run, which is the case this trigger exists for.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    document.dispatchEvent(new Event('visibilitychange'));
    for (let turn = 0; turn < 100 && identity.getDelegation() === held; turn++) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    vi.useRealTimers();

    expect(identity.getDelegation()).not.toBe(held);
    client.dispose();
  });

  it('mints when the user does something, if one is due', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    // A user reading rather than clicking still keeps the session alive, which is
    // what a bound on how long it goes unminted needs in order to be safe.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    document.dispatchEvent(new Event('mousemove'));
    for (let turn = 0; turn < 100 && identity.getDelegation() === held; turn++) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    vi.useRealTimers();

    expect(identity.getDelegation()).not.toBe(held);
    client.dispose();
  });

  // The documented way to re-issue silently is a second client sharing this
  // one's stores, and populating a store reaches nothing in this client's
  // memory. Without this it answered `isAuthenticated()` true and handed back an
  // anonymous identity — calls going out unauthenticated while the client
  // reported the account's principal.
  it('picks up a sign-in a peer client made with its stores', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const watcher = track(new AuthClient({ credentialStorage, stateStorage }));
    expect((await watcher.getIdentity()).getPrincipal().isAnonymous()).toBe(true);

    const peer = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    await peer.signIn();

    const identity = await watcher.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    // The two answers agree, which is the whole point: a page renders on the
    // synchronous one and signs with the other.
    expect(watcher.isAuthenticated()).toBe(true);
    expect(watcher.getPrincipal()?.toText()).toBe(identity.getPrincipal().toText());

    watcher.dispose();
    peer.dispose();
  });

  // `getStatus()` and its neighbours are snapshots, so an application rendering
  // on them has to be told when to read again — and the record changes for
  // reasons that are nothing to do with the client holding it.
  it('does not re-hydrate off its own ceremony writes', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));

    // A same-tab write announces itself, so the ceremony's own `#persistSession`
    // would otherwise start a restore while the app slot still holds whatever
    // the previous sign-in left.
    handleSignIn(FakeTransport.last());
    const identity = await client.signIn();

    const state = stateStorage.get(SLOTS.state);
    expect(identity.getPrincipal().toText()).toBe(state?.principal.toText());
    expect(client.getStatus().state).toBe('signed-in');
  });

  it('collapses a burst of record changes into one further restore', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();

    const record = stateStorage.get(SLOTS.state);
    const reads = vi.spyOn(credentialStorage, 'get');

    // Three changes in one tick. Queueing one restore each would read the
    // session slot three times and install three identities, disposing two.
    for (const bump of [1n, 2n, 3n]) {
      stateStorage.set(SLOTS.state, {
        principal: record!.principal,
        expiration: record!.expiration + bump,
      });
    }
    await client.getIdentity();

    const passes = reads.mock.calls.filter(([slot]) => slot === SLOTS.session).length;
    expect(passes).toBe(1);
    reads.mockRestore();
  });

  it('answers with the same status object until something changes', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));

    // What `useSyncExternalStore` needs: two calls with nothing in between are
    // the same object, or a framework comparing them sees a change per render.
    const first = client.getStatus();
    expect(client.getStatus()).toBe(first);

    handleSignIn(FakeTransport.last());
    await client.signIn();

    const signedIn = client.getStatus();
    expect(signedIn).not.toBe(first);
    expect(signedIn.state).toBe('signed-in');
    expect(client.getStatus()).toBe(signedIn);
  });

  it('flips to expired without a write, and holds that answer too', async () => {
    const stateStorage = new MemoryStateStorage();
    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([1, 2, 3])),
      expiration: (BigInt(Date.now()) + 60_000n) * 1_000_000n,
    });
    const client = track(new AuthClient({ credentialStorage: spyStorage(), stateStorage }));

    expect(client.getStatus().state).toBe('signed-in');

    // Expiry is the one transition with no write behind it, so nothing announces
    // it — but the answer still has to move, and then stay put.
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 120_000));
    const expired = client.getStatus();
    expect(expired.state).toBe('expired');
    expect(client.getStatus()).toBe(expired);
    vi.useRealTimers();
  });

  it('tells a subscriber when who is signed in here changes', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    const seen: string[] = [];
    const unsubscribe = client.subscribe(() => {
      seen.push(client.getStatus().state);
    });

    const peer = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    await peer.signIn();

    // Announced once the record is readable, so the listener saw the answer it
    // was told about rather than the one before it.
    expect(seen).toContain('signed-in');

    seen.length = 0;
    await peer.signOut();
    expect(seen).toContain('signed-out');

    unsubscribe();
    seen.length = 0;
    handleSignIn(FakeTransport.last());
    await peer.signIn();
    expect(seen).toEqual([]);
  });

  it('hands a subscriber the identity of its own sign-in', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    const answers: Promise<Identity>[] = [];
    client.subscribe(() => {
      if (client.getStatus().state === 'signed-in') answers.push(client.getIdentity());
    });

    handleSignIn(FakeTransport.last());
    const identity = await client.signIn();

    expect(answers.length).toBeGreaterThan(0);
    for (const answer of answers) await expect(answer).resolves.toBe(identity);
  });

  it("hands a subscriber the identity of a peer's sign-in", async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    await client.getIdentity();
    const answers: Promise<Identity>[] = [];
    client.subscribe(() => {
      if (client.getStatus().state === 'signed-in') answers.push(client.getIdentity());
    });

    const peer = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    const signedIn = await peer.signIn();

    expect(answers.length).toBeGreaterThan(0);
    for (const answer of answers) {
      const identity = await answer;
      expect(identity.getPrincipal().toText()).toBe(signedIn.getPrincipal().toText());
    }
  });

  it('mints once for a burst of activity, not once per event', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    // A hand resting on a mouse, which is dozens of events a second.
    for (let event = 0; event < 50; event++) {
      document.dispatchEvent(new Event('mousemove'));
    }
    for (let turn = 0; turn < 100 && identity.getDelegation() === held; turn++) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    const afterBurst = identity.getDelegation();

    // The hand is still resting, and the delegation it just earned has its full
    // life left. The pre-mint threshold is the throttle: nothing further is due,
    // so the events cost nothing.
    for (let event = 0; event < 50; event++) {
      document.dispatchEvent(new Event('mousemove'));
    }
    for (let turn = 0; turn < 20; turn++) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }
    vi.useRealTimers();

    expect(afterBurst).not.toBe(held);
    expect(identity.getDelegation()).toBe(afterBurst);
    client.dispose();
  });

  it('does not refresh the identity a ceremony is in the middle of replacing', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    // Answers the first ceremony only, so the second stays in flight.
    let answered = 0;
    FakeTransport.last().onRequest(async (req) => {
      if (req.method !== 'ii_session_delegation' || req.id == null) return;
      if (answered++ > 0) return;
      return { jsonrpc: '2.0', id: req.id, ...(await conformantSignInBody(req.params as never)) };
    });
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    // A ceremony in flight. A redirect backgrounds the tab and foregrounds it
    // again on the way back, which is this event; without the guard it would
    // mint for the session the ceremony is replacing.
    const inFlight = client.signIn().catch(() => undefined);
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    document.dispatchEvent(new Event('visibilitychange'));
    for (let turn = 0; turn < 20; turn++) await new Promise((resolve) => setTimeout(resolve, 1));
    vi.useRealTimers();

    // Asserted on this client's own identity: the event reaches every client the
    // suite has left hooked to this document, so a global mint count would not
    // say which one minted.
    expect(identity.getDelegation()).toBe(held);
    client.dispose();
    void inFlight;
  });

  it('installs nothing when disposed while the restore is in flight', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    await first.signIn();
    first.dispose();

    // The constructor starts the restore without awaiting it, so this disposes
    // one that is still resolving.
    const second = track(new AuthClient({ credentialStorage, stateStorage }));
    second.dispose();
    const identity = await second.getIdentity();

    // An identity installed after dispose would schedule refreshes nothing stops.
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
  });

  // The subscription is what normally keeps this client level with its record,
  // and a store that cannot report a change leaves it behind. Handing back an
  // anonymous identity then is the answer that sends unauthenticated calls out
  // under a signed-in banner, so the backstop names the problem instead.
  it('refuses an identity rather than an anonymous one when a record it cannot act on stands', async () => {
    const principal = Principal.selfAuthenticating(new Uint8Array([7, 7, 7]));
    const stateStorage = {
      // `held` is true, as it is for every record a same-origin store keeps.
      get: () => ({
        principal,
        expiration: (BigInt(Date.now()) + 3_600_000n) * 1_000_000n,
        held: true,
      }),
      set: vi.fn(),
      remove: vi.fn(),
      discard: vi.fn(),
      // A store that never reports a change, which is what leaves this client
      // holding nothing while the record says someone is signed in.
      subscribe: () => () => {},
    };
    const client = track(
      new AuthClient({
        stateStorage,
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );

    await expect(client.getIdentity()).rejects.toBeInstanceOf(SessionNotHeldError);
    // The two answers still agree about there being a sign-in; what the client
    // refuses to do is act on one it has nothing for.
    expect(client.isAuthenticated()).toBe(true);
    client.dispose();
  });

  it('stays silent when the restore itself fails', async () => {
    const credentialStorage = spyStorage();
    credentialStorage.get = vi.fn().mockRejectedValue(new Error('storage unavailable'));
    const client = track(new AuthClient({ credentialStorage }));

    // Nothing is waiting on a foreground refresh, so a failed restore must not
    // surface as an unhandled rejection from the event handler.
    globalThis.dispatchEvent(new Event('pageshow'));
    await new Promise((resolve) => setTimeout(resolve, 10));

    expect(client.isAuthenticated()).toBe(false);
    client.dispose();
  });

  it('costs nothing to glance at a tab whose delegation is healthy', async () => {
    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    document.dispatchEvent(new Event('visibilitychange'));
    await Promise.resolve();

    expect(identity.getDelegation()).toBe(held);
    client.dispose();
  });

  it('hooks nothing when foreground refresh is turned off', async () => {
    const client = track(
      new AuthClient({
        disableBrowserActivity: true,
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const held = identity.getDelegation();

    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    document.dispatchEvent(new Event('visibilitychange'));
    for (let turn = 0; turn < 20; turn++) await new Promise((resolve) => setTimeout(resolve, 1));
    vi.useRealTimers();

    expect(identity.getDelegation()).toBe(held);
    client.dispose();
  });

  it('publishes the sign-in as ended when a refused mint finds the record naming it', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new CookieStateStorage({ domain: 'localhost' });
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;
    const account = client.getPrincipal();

    // Nothing replaced the record, so it names the session that just died — and
    // a domain has one, so it cannot be revived. Nobody can use what it names.
    minted.refuse = true;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    await identity.refresh();

    // The credentials go and the record stays, saying the session ended rather
    // than that nobody signed in — so every tab and sibling can name the account
    // it ended for. Signing out is the act that leaves nothing.
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    const status = client.getStatus();
    expect(status.state).toBe('expired');
    expect(status.state !== 'signed-out' && status.principal.toText()).toBe(account?.toText());
    vi.useRealTimers();
    minted.refuse = false;
    client.dispose();
  });

  it('leaves nothing behind when the session a ceremony obtained is refused', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());

    // A session too short to mint against: the sign-in rejects, and a record
    // saying a session ended here would describe one nobody ever used.
    await expect(client.signIn({ maxTimeToLive: 1_000_000n })).rejects.toThrow(SessionGoneError);

    expect(stateStorage.get(SLOTS.state)).toBeNull();
    expect(client.getStatus()).toEqual({ state: 'signed-out' });
  });

  it('hands back the anonymous identity for a record whose session ended', async () => {
    const stateStorage = new MemoryStateStorage();
    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([1, 2, 3])),
      expiration: BigInt(Date.now() - 60_000) * 1_000_000n,
    });
    const client = track(new AuthClient({ stateStorage }));

    // A live record this origin cannot act on means a credential to acquire, and
    // failing by name is what sends a caller to acquire one. An ended session has
    // nothing to acquire, so the anonymous identity is the honest answer.
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
  });

  it('keeps a record a sibling has moved on, and stops claiming it', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    // The distinction only exists for a record that reaches past this origin.
    const stateStorage = new CookieStateStorage({ domain: 'localhost' });
    const client = track(new AuthClient({ credentialStorage, stateStorage }));
    handleSignIn(FakeTransport.last());
    const identity = (await client.signIn()) as SessionIdentity;

    // A sibling signed in again: what it wrote outlives the session this origin
    // held, so the record is not the one this origin was operating under.
    const held = stateStorage.get(SLOTS.state);
    stateStorage.set(SLOTS.state, {
      principal: held!.principal,
      expiration: held!.expiration + 1_000_000_000n,
    });

    minted.refuse = true;
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(Date.now() + 4 * 60 * 1000 + 50_000));
    await identity.refresh();
    vi.useRealTimers();
    minted.refuse = false;

    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    // Retracting this would tell the sibling that did sign in that its session
    // is gone. It stands, and this origin simply stops claiming it.
    expect(stateStorage.get(SLOTS.state)).not.toBeNull();
    expect(stateStorage.get(SLOTS.state)?.held).toBe(false);
    expect(client.isAuthenticated()).toBe(false);
    client.dispose();
  });

  it('drops the app credential too when the state names another account', async () => {
    const credentialStorage = new MemoryCredentialStorage();
    const stateStorage = new MemoryStateStorage();
    const first = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    handleSignIn(FakeTransport.last());
    await first.signIn();

    stateStorage.set(SLOTS.state, {
      principal: Principal.selfAuthenticating(new Uint8Array([9, 9, 9])),
      expiration: (BigInt(Date.now()) + 3_600_000n) * 1_000_000n,
    });

    const second = track(
      new AuthClient({
        credentialStorage,
        stateStorage,
      }),
    );
    await second.getIdentity();

    // Restoring reads the app slot and may mint into it, so a credential rooted
    // at the account the state no longer names must not be left behind.
    expect(await credentialStorage.get(SLOTS.session)).toBeNull();
    expect(await credentialStorage.get(SLOTS.app)).toBeNull();
  });

  it('refuses to hand out an identity this origin cannot act with', async () => {
    // What a sibling subdomain has on its first load: the shared record, and no
    // credential of its own.
    const stateStorage = new CookieStateStorage({ domain: 'localhost' });
    const signedIn = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());
    await signedIn.signIn();
    signedIn.dispose();

    localStorage.clear(); // the sibling has no local record; the cookie stands
    const sibling = track(
      new AuthClient({
        stateStorage,
        credentialStorage: new MemoryCredentialStorage(),
      }),
    );

    expect(stateStorage.get(SLOTS.state)).not.toBeNull();
    expect(sibling.isAuthenticated()).toBe(false);
    // Anonymous here would send unauthenticated calls while the record says
    // someone is signed in.
    await expect(sibling.getIdentity()).rejects.toThrow(SessionNotHeldError);
    sibling.dispose();
  });

  it('clears the state storage on sign-out', async () => {
    const stateStorage = new MemoryStateStorage();
    const client = track(new AuthClient({ stateStorage }));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    expect(stateStorage.get(SLOTS.state)).not.toBeNull();

    await client.signOut();

    expect(stateStorage.get(SLOTS.state)).toBeNull();
  });
});

describe('IdbCredentialStorage', () => {
  it('should handle get and set', async () => {
    const storage = new IdbCredentialStorage();
    const identity = await storage.create();
    const chain = await createTestDelegation(Ed25519KeyIdentity.generate());
    await storage.set(SLOTS.session, { identity, chain });

    const stored = await storage.get(SLOTS.session);
    expect(stored?.identity.getPublicKey().toDer()).toEqual(identity.getPublicKey().toDer());
    expect(stored?.chain?.toJSON()).toEqual(chain.toJSON());
  });
});

/**
 * A client as a worker builds it.
 *
 * A worker loads this library itself, so the default state store it shares is
 * made where there is no `localStorage`. A fresh copy of the module, loaded and
 * used with `localStorage` hidden, starts the same way.
 */
async function openWorkerClient(options: AuthClientCreateOptions): Promise<AuthClient> {
  vi.resetModules();
  vi.stubGlobal('localStorage', undefined);
  try {
    const { AuthClient: WorkerAuthClient } = await import('../../src/client/auth-client.ts');
    return track(new WorkerAuthClient(options));
  } finally {
    vi.unstubAllGlobals();
  }
}

describe('Session restoration', () => {
  const testSecrets = [
    '302a300506032b6570032100d1fa89134802051c8b5d4e53c08b87381b87097bca4c4f348611eb8ce6c91809',
    '4bbff6b476463558d7be318aa342d1a97778d70833038680187950e9e02486c0d1fa89134802051c8b5d4e53c08b87381b87097bca4c4f348611eb8ce6c91809',
  ];

  it('should restore an existing Ed25519Key and delegation', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const expiration = new Date('2020-01-03T00:00:00.000Z');
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, expiration);

    const client = track(
      new AuthClient({
        credentialStorage: spyStorage({ identity: key, chain }),
        stateStorage: stateFor(chain),
      }),
    );
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
  });

  // A worker's store starts empty and loads from IndexedDB. Restoring before the
  // load finishes would read the session as ended and remove the credentials
  // every tab shares.
  it('restores in a worker once the state store has loaded', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    // A namespace of its own: clients other tests left behind share the state
    // database, and act on any record under the bare names.
    const namespace = 'worker-restore';
    const slots = slotsFor(namespace);
    const expiration = new Date('2020-01-03T00:00:00.000Z');
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, expiration);
    const tab = new LocalStateStorage();
    tab.set(slots.state, stateFor(chain).get(SLOTS.state)!);
    const db = await IdbKeyVal.create({ dbName: 'auth-client-state-db', storeName: 'ic-keyval' });
    await vi.waitFor(async () => expect(await db.get(slots.state)).not.toBeNull());

    const storage = spyStorage();
    await storage.set(slots.session, { identity: key, chain });
    const client = await openWorkerClient({ credentialStorage: storage, namespace });
    const identity = await client.getIdentity();

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(storage.remove).not.toHaveBeenCalledWith(slots.session);
  });

  it('reads as signed in in a worker once ready', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    // A namespace of its own, for the same reason as the test above.
    const namespace = 'worker-ready';
    const slots = slotsFor(namespace);
    const expiration = new Date('2020-01-03T00:00:00.000Z');
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, expiration);
    const tab = new LocalStateStorage();
    tab.set(slots.state, stateFor(chain).get(SLOTS.state)!);
    const db = await IdbKeyVal.create({ dbName: 'auth-client-state-db', storeName: 'ic-keyval' });
    await vi.waitFor(async () => expect(await db.get(slots.state)).not.toBeNull());

    const storage = spyStorage();
    await storage.set(slots.session, { identity: key, chain });
    const client = await openWorkerClient({ credentialStorage: storage, namespace });
    // Nothing loaded yet: the worker's copy of the state starts empty.
    expect(client.isAuthenticated()).toBe(false);

    await client.ready();

    expect(client.isAuthenticated()).toBe(true);
  });

  // A worker only reads the sign-in. Credentials with no sign-in behind them are
  // left for a page to clear: in a worker they could belong to a sign-in its
  // copy of the state has not caught up with.
  it('changes nothing shared in a worker', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const namespace = 'worker-read-only';
    const slots = slotsFor(namespace);
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, new Date('2020-01-03T00:00:00.000Z'));
    const storage = spyStorage();
    await storage.set(slots.session, { identity: key, chain });

    const client = await openWorkerClient({ credentialStorage: storage, namespace });
    await client.ready();

    expect(client.isAuthenticated()).toBe(false);
    expect(storage.remove).not.toHaveBeenCalled();
    await expect(client.signOut()).rejects.toThrow(/read-only/);
    await expect(client.signIn()).rejects.toThrow(/read-only/);
  });

  it('stops acting with a session a page ended, in a worker', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const namespace = 'worker-ended';
    const slots = slotsFor(namespace);
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, new Date('2020-01-03T00:00:00.000Z'));
    const tab = new LocalStateStorage();
    tab.set(slots.state, stateFor(chain).get(SLOTS.state)!);
    const db = await IdbKeyVal.create({ dbName: 'auth-client-state-db', storeName: 'ic-keyval' });
    await vi.waitFor(async () => expect(await db.get(slots.state)).not.toBeNull());
    const storage = spyStorage();
    await storage.set(slots.session, { identity: key, chain });
    const client = await openWorkerClient({ credentialStorage: storage, namespace });
    await client.ready();
    expect((await client.getIdentity()).getPrincipal().isAnonymous()).toBe(false);

    // The page ends the sign-in; the credentials are its to clear.
    tab.remove(slots.state);

    await vi.waitFor(async () =>
      expect((await client.getIdentity()).getPrincipal().isAnonymous()).toBe(true),
    );
    expect(client.isAuthenticated()).toBe(false);
    expect(storage.remove).not.toHaveBeenCalled();
  });

  // What a sibling subdomain signing out looks like here: the record goes, and
  // this origin's credentials are still valid.
  it('stops acting with a restored session once its record is removed', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, new Date('2020-01-03T00:00:00.000Z'));
    const stateStorage = stateFor(chain);
    const client = track(
      new AuthClient({ credentialStorage: spyStorage({ identity: key, chain }), stateStorage }),
    );
    expect((await client.getIdentity()).getPrincipal().isAnonymous()).toBe(false);

    stateStorage.remove(SLOTS.state);

    await vi.waitFor(async () =>
      expect((await client.getIdentity()).getPrincipal().isAnonymous()).toBe(true),
    );
  });

  it('should remain anonymous with a key but no delegation', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    // A record with no chain is only legal in a ceremony's own slot, so one
    // found under the session slot is not a session, and is cleared.
    const storage = spyStorage({ identity: key });
    const client = track(new AuthClient({ credentialStorage: storage }));

    const identity = await client.getIdentity();

    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(storage.remove).toHaveBeenCalledWith(SLOTS.session);
    expect(await storage.get(SLOTS.session)).toBeNull();
  });

  it('should clear storage when the delegation has expired', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const expiration = new Date('2019-12-30T00:00:00.000Z');
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(testSecrets));
    const chain = await createTestDelegation(key, expiration);

    const storage = spyStorage({ identity: key, chain });

    const client = track(new AuthClient({ credentialStorage: storage }));
    const identity = await client.getIdentity();
    expect(identity.getPrincipal().isAnonymous()).toBe(true);
    expect(storage.remove).toHaveBeenCalled();
  });
});

describe('AuthClient requestAttributes', () => {
  it('should send a JSON-RPC request and return decoded data and signature', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleRequestAttributes(transport);

    const nonce = new Uint8Array(32).fill(1);
    const result = await client.requestAttributes({
      keys: ['email', 'name'],
      nonce: () => Promise.resolve(nonce),
    });

    const sent = transport.requests[0];
    expect(sent.method).toBe('ii-icrc3-attributes');
    expect(sent.params?.keys).toEqual(['email', 'name']);
    expect(sent.params?.nonce).toBe(btoa(String.fromCharCode(...nonce)));
    expect(Array.from(result.data)).toEqual(Array.from(new TextEncoder().encode('hello')));
    expect(Array.from(result.signature)).toEqual(Array.from(new TextEncoder().encode('sig')));
  });

  it('should use a provided nonce', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleRequestAttributes(transport);

    const nonce = new Uint8Array(32).fill(42);
    await client.requestAttributes({ keys: ['email'], nonce: () => Promise.resolve(nonce) });

    expect(transport.requests[0].params?.nonce).toBe(btoa(String.fromCharCode(...nonce)));
  });

  it('should forward different nonces as distinct base64 values', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleRequestAttributes(transport);

    await client.requestAttributes({
      keys: ['email'],
      nonce: () => Promise.resolve(new Uint8Array(32).fill(1)),
    });
    await client.requestAttributes({
      keys: ['email'],
      nonce: () => Promise.resolve(new Uint8Array(32).fill(2)),
    });

    expect(transport.requests[0].params?.nonce).not.toBe(transport.requests[1].params?.nonce);
  });

  it('should throw when the response contains an error', async () => {
    const client = track(new AuthClient());
    handleRequestAttributes(FakeTransport.last(), {
      error: { code: -1, message: 'not supported' },
    });

    const nonce = new Uint8Array(32).fill(1);
    await expect(
      client.requestAttributes({ keys: ['email'], nonce: () => Promise.resolve(nonce) }),
    ).rejects.toThrow('not supported');
  });

  it('should throw when the response is missing data or signature', async () => {
    const client = track(new AuthClient());
    handleRequestAttributes(FakeTransport.last(), { result: { data: btoa('hello') } });

    const nonce = new Uint8Array(32).fill(1);
    await expect(
      client.requestAttributes({ keys: ['email'], nonce: () => Promise.resolve(nonce) }),
    ).rejects.toThrow('Invalid response: missing data or signature');
  });

  it('should accept a nonce callback returning a promise and forward the resolved value', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleRequestAttributes(transport);

    const nonceBytes = new Uint8Array(32).fill(7);
    const result = await client.requestAttributes({
      keys: ['email'],
      nonce: () => Promise.resolve(nonceBytes),
    });

    expect(transport.requests[0].params?.nonce).toBe(btoa(String.fromCharCode(...nonceBytes)));
    expect(Array.from(result.data)).toEqual(Array.from(new TextEncoder().encode('hello')));
  });

  it('should open the transport channel before awaiting a nonce promise', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleRequestAttributes(transport);

    const establishOrder: string[] = [];
    const originalEstablish = transport.establishChannel.bind(transport);
    transport.establishChannel = async () => {
      establishOrder.push('establish');
      return originalEstablish();
    };

    const nonceBytes = new Uint8Array(32).fill(9);
    const noncePromise = new Promise<Uint8Array>((resolve) => {
      // Resolving in a later microtask so the channel has time to open first.
      queueMicrotask(() => {
        establishOrder.push('resolve-nonce');
        resolve(nonceBytes);
      });
    });

    await client.requestAttributes({ keys: ['email'], nonce: () => noncePromise });

    expect(establishOrder).toEqual(['establish', 'resolve-nonce']);
    expect(transport.requests[0].params?.nonce).toBe(btoa(String.fromCharCode(...nonceBytes)));
  });

  it('should propagate rejection from a nonce promise', async () => {
    const client = track(new AuthClient());
    handleRequestAttributes(FakeTransport.last());

    await expect(
      client.requestAttributes({ keys: ['email'], nonce: () => Promise.reject(new Error('boom')) }),
    ).rejects.toThrow('boom');
  });
});

describe('AuthClient notification consent', () => {
  it('should ask the provider and report what the user allowed', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleNotificationConsent(transport);

    await expect(client.requestNotificationConsent()).resolves.toEqual({ granted: true });
    expect(transport.requests[0].method).toBe('ii_notification_consent');
    expect(transport.requests[0].params).toEqual({});
  });

  it('should ask under the derivation origin it signs in under', async () => {
    const client = track(new AuthClient({ derivationOrigin: 'https://app.example.com' }));
    const transport = FakeTransport.last();
    handleNotificationConsent(transport);

    await client.requestNotificationConsent();

    expect(transport.requests[0].params?.icrc95DerivationOrigin).toBe('https://app.example.com');
  });

  it('should say so where it runs as an installed web app of Safari', async () => {
    Object.defineProperty(navigator, 'standalone', { configurable: true, value: true });
    try {
      const client = track(new AuthClient());
      const transport = FakeTransport.last();
      handleNotificationConsent(transport);

      await client.requestNotificationConsent();

      expect(transport.requests[0].params).toEqual({ installedApp: true });
    } finally {
      Reflect.deleteProperty(navigator, 'standalone');
    }
  });

  it('should take the browser path in a Chromium installed app, whatever its display mode', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(display-mode: standalone)',
    }));
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleNotificationConsent(transport);

    await client.requestNotificationConsent();

    expect(transport.requests[0].params).toEqual({});
  });

  it('should refuse to subscribe where the browser has no Web Push, before asking for permission', async () => {
    const requestPermission = vi.fn(async () => 'granted');
    vi.stubGlobal('Notification', { requestPermission });
    const client = track(new AuthClient());

    await expect(client.subscribeToNotifications()).rejects.toThrow(NotificationsUnsupportedError);
    expect(requestPermission).not.toHaveBeenCalled();
  });

  it('should report a refusal rather than throwing', async () => {
    const client = track(new AuthClient());
    handleNotificationConsent(FakeTransport.last(), { result: { granted: false } });

    await expect(client.requestNotificationConsent()).resolves.toEqual({ granted: false });
  });

  it('should refuse to read a status without a session to read it for', async () => {
    const client = track(new AuthClient());

    await expect(client.getNotificationConsentStatus()).rejects.toThrow(SessionGoneError);
  });

  it('should refuse to withdraw without a session to withdraw for', async () => {
    const client = track(new AuthClient());

    await expect(client.revokeNotificationConsent()).rejects.toThrow(SessionGoneError);
  });

  it('should refuse a session that ran out while the page stayed open', async () => {
    vi.setSystemTime(new Date('2020-01-01T00:00:00.000Z'));

    const key = Ed25519KeyIdentity.generate();
    const chain = await createTestDelegation(key, new Date('2020-01-01T01:00:00.000Z'));
    const client = track(
      new AuthClient({
        credentialStorage: spyStorage({ identity: key, chain }),
        stateStorage: stateFor(chain),
      }),
    );
    // Held at construction, so what follows is a session going stale rather than
    // one that was never there.
    expect(await client.getIdentity()).toBeDefined();

    vi.setSystemTime(new Date('2020-01-01T02:00:00.000Z'));

    await expect(client.getNotificationConsentStatus()).rejects.toThrow(SessionGoneError);
    await expect(client.revokeNotificationConsent()).rejects.toThrow(SessionGoneError);
  });
});

describe('AuthClient signIn + requestAttributes', () => {
  it('should resolve both when issued in parallel', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);
    handleRequestAttributes(transport);

    const [identity, attributes] = await Promise.all([
      client.signIn(),
      client.requestAttributes({
        keys: ['email'],
        nonce: () => Promise.resolve(new Uint8Array(32).fill(1)),
      }),
    ]);

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(Array.from(attributes.data)).toEqual(Array.from(new TextEncoder().encode('hello')));
  });

  // Both reach `#takeChannelLock`, and a second lock request for the same name
  // would steal the first — telling whichever ceremony lost that it had been
  // superseded, when all that happened was the app asking for two things at
  // once. One lock covers the pair, and the count is what keeps it held until
  // the later of them finishes.
  it('a concurrent attributes request shares the channel lock rather than taking it', async () => {
    const request = vi.fn(async (_name: string, _options: unknown, run: () => unknown) => run());
    vi.stubGlobal('navigator', { locks: { request } });

    const client = track(new AuthClient({ credentialStorage: new MemoryCredentialStorage() }));
    const transport = FakeTransport.last();
    handleSignIn(transport);
    handleRequestAttributes(transport);

    const [identity, attributes] = await Promise.all([
      client.signIn(),
      client.requestAttributes({
        keys: ['email'],
        nonce: () => Promise.resolve(new Uint8Array(32).fill(1)),
      }),
    ]);

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(Array.from(attributes.data)).toEqual(Array.from(new TextEncoder().encode('hello')));

    // Once, however many interactions overlapped on it.
    const channelRequests = request.mock.calls.filter(
      ([name]) => name === 'ic-auth-signer-channel',
    );
    expect(channelRequests).toHaveLength(1);
  });

  it('should resolve requestAttributes after a completed signIn', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);
    handleRequestAttributes(transport);

    const identity = await client.signIn();
    const attributes = await client.requestAttributes({
      keys: ['email'],
      nonce: () => Promise.resolve(new Uint8Array(32).fill(1)),
    });

    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(Array.from(attributes.data)).toEqual(Array.from(new TextEncoder().encode('hello')));
  });

  it('should resolve signIn after a completed requestAttributes', async () => {
    const client = track(new AuthClient());
    const transport = FakeTransport.last();
    handleSignIn(transport);
    handleRequestAttributes(transport);

    const attributes = await client.requestAttributes({
      keys: ['email'],
      nonce: () => Promise.resolve(new Uint8Array(32).fill(1)),
    });
    const identity = await client.signIn();

    expect(Array.from(attributes.data)).toEqual(Array.from(new TextEncoder().encode('hello')));
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
  });
});

describe('scopedKeys', () => {
  it('should scope default keys to an OpenID provider', () => {
    expect(scopedKeys({ openIdProvider: 'google' })).toEqual([
      'openid:https://accounts.google.com:name',
      'openid:https://accounts.google.com:email',
      'openid:https://accounts.google.com:verified_email',
    ]);
  });

  it('should scope given keys to an OpenID provider', () => {
    expect(scopedKeys({ openIdProvider: 'apple', keys: ['email'] })).toEqual([
      'openid:https://appleid.apple.com:email',
    ]);
  });

  it('should scope default keys to an SSO domain', () => {
    expect(scopedKeys({ ssoDomain: 'dfinity.org' })).toEqual([
      'sso:dfinity.org:name',
      'sso:dfinity.org:email',
    ]);
  });

  it('should scope given keys to an SSO domain', () => {
    expect(scopedKeys({ ssoDomain: 'dfinity.org', keys: ['email'] })).toEqual([
      'sso:dfinity.org:email',
    ]);
  });

  it('should normalize the SSO domain', () => {
    expect(scopedKeys({ ssoDomain: ' DFINITY.org ', keys: ['email'] })).toEqual([
      'sso:dfinity.org:email',
    ]);
  });

  it('should throw for an SSO domain that is not a bare domain', () => {
    expect(() => scopedKeys({ ssoDomain: 'dfinity.org/sso' })).toThrow(
      'ssoDomain "dfinity.org/sso" has a path',
    );
  });

  it('should throw when neither entry point is given', () => {
    // @ts-expect-error one of the two entry points is required
    expect(() => scopedKeys({})).toThrow('requires either openIdProvider or ssoDomain');
  });

  it('should throw when both entry points are given', () => {
    // @ts-expect-error the two entry points are mutually exclusive
    expect(() => scopedKeys({ openIdProvider: 'google', ssoDomain: 'dfinity.org' })).toThrow(
      'mutually exclusive',
    );
  });

  it('should scope keys to the punycode form of an internationalized domain', () => {
    expect(scopedKeys({ ssoDomain: 'zürich.example', keys: ['email'] })).toEqual([
      'sso:xn--zrich-kva.example:email',
    ]);
  });
});

describe('AuthClient SSO domain status', () => {
  const settle = async (ms = 1_000) => {
    await vi.advanceTimersByTimeAsync(ms);
  };

  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('is undefined for a client built without ssoDomain, and makes no call', async () => {
    const client = track(new AuthClient());
    await settle();
    expect(client.getSsoStatus()).toBeUndefined();
    expect(ssoService.created).toEqual([]);
  });

  it('checks the normalized domain against the configured Internet Identity', async () => {
    ssoService.answer = { Available: { name: ['DFINITY'] } };
    const agentOptions = { host: 'http://localhost:8000' };
    const client = track(
      new AuthClient({
        ssoDomain: ' DFINITY.org ',
        identityProvider: {
          authorizeUrl: 'http://id.ai.localhost:8000/authorize',
          canisterId: II_CANISTER,
        },
        agentOptions,
      }),
    );
    expect(client.getSsoStatus()).toEqual({ state: 'checking' });

    await settle();
    expect(client.getSsoStatus()).toEqual({ state: 'available', name: 'DFINITY' });
    expect(ssoService.checks).toEqual(['dfinity.org']);
    expect(ssoService.created).toHaveLength(1);
    expect(String(ssoService.created[0]?.canisterId)).toBe(II_CANISTER.toText());
    expect(ssoService.created[0]?.agentOptions).toBe(agentOptions);
  });

  it('never calls Internet Identity for an invalid domain', async () => {
    const client = track(new AuthClient({ ssoDomain: 'not a domain' }));
    await settle();
    expect(client.getSsoStatus()).toEqual({
      state: 'invalid',
      reason: 'ssoDomain "not a domain" is not a domain',
    });
    expect(ssoService.created).toEqual([]);
  });

  it('tells subscribers when the SSO status changes', async () => {
    ssoService.answer = { Unavailable: { retry_after: [], reason: [] } };
    const client = track(new AuthClient({ ssoDomain: 'dfinity.org' }));
    const listener = vi.fn();
    client.subscribe(listener);

    await settle();
    expect(listener).toHaveBeenCalledOnce();
    expect(client.getSsoStatus()).toEqual({ state: 'unavailable' });
  });

  it('returns the same object until the answer changes', async () => {
    const client = track(new AuthClient({ ssoDomain: 'dfinity.org' }));
    const checking = client.getSsoStatus();
    await settle(5_000);
    expect(client.getSsoStatus()).toBe(checking);
  });

  it('checks again on refreshSsoStatus', async () => {
    ssoService.answer = { Unavailable: { retry_after: [], reason: [] } };
    const client = track(new AuthClient({ ssoDomain: 'dfinity.org' }));
    await settle();

    ssoService.answer = { Available: { name: [] } };
    client.refreshSsoStatus();
    expect(client.getSsoStatus()).toEqual({ state: 'checking' });
    await settle();
    expect(client.getSsoStatus()).toEqual({ state: 'available' });
    expect(ssoService.checks).toEqual(['dfinity.org', 'dfinity.org']);
  });

  it('stops checking once disposed', async () => {
    const client = track(new AuthClient({ ssoDomain: 'dfinity.org' }));
    client.dispose();
    await settle(60_000);
    expect(ssoService.checks).toEqual([]);
  });

  it.each([
    ['invalid', 'dfinity.org/sso', { Pending: null } as const, 0],
    ['checking', 'dfinity.org', { Pending: null } as const, 0],
    ['available', 'dfinity.org', { Available: { name: [] as [] } }, 1_000],
    [
      'unavailable',
      'dfinity.org',
      { Unavailable: { retry_after: [] as [], reason: [] as [] } },
      1_000,
    ],
  ])('signs in normally while %s', async (state, ssoDomain, answer, wait) => {
    vi.useRealTimers();
    ssoService.answer = answer;
    const client = track(new AuthClient({ ssoDomain }));
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    expect(client.getSsoStatus()?.state).toBe(state);

    const transport = FakeTransport.last();
    handleSignIn(transport);
    const identity = await client.signIn();
    expect(identity.getPrincipal().isAnonymous()).toBe(false);
    expect(transport.requests.some((r) => r.method === 'ii_session_delegation')).toBe(true);
  });
});

describe("AuthClient and this origin's push subscription", () => {
  const VAPID = new Uint8Array([4, 1, 2, 3]);

  /**
   * A page whose service worker holds a subscription made with II's key, and
   * whose notification permission is `permission`.
   */
  function serviceWorker(permission: NotificationPermission, applicationServerKey = VAPID) {
    const requestPermission = vi.fn(async () => permission);
    vi.stubGlobal('Notification', { permission, requestPermission });
    vi.stubGlobal('PushManager', class {});
    const subscription = {
      endpoint: 'https://push.example/1',
      options: { applicationServerKey: applicationServerKey.buffer },
      getKey: (name: string) =>
        name === 'p256dh' ? new Uint8Array(65).buffer : new Uint8Array(16).buffer,
      unsubscribe: vi.fn(async () => true),
    };
    const subscribe = vi.fn(async () => ({
      ...subscription,
      endpoint: 'https://push.example/fresh',
      options: { applicationServerKey: VAPID.buffer },
    }));
    const getSubscription = vi.fn(async (): Promise<typeof subscription | null> => subscription);
    const permissionState = vi.fn(
      async (): Promise<PermissionState> => (permission === 'default' ? 'prompt' : permission),
    );
    const registration = { pushManager: { getSubscription, subscribe, permissionState } };
    const getRegistration = vi.fn(async () => registration);
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      value: { getRegistration },
    });
    return {
      requestPermission,
      subscription,
      subscribe,
      getSubscription,
      getRegistration,
      registration,
    };
  }

  /** Runs what follows as a service worker whose own registration is `registration`. */
  function inAServiceWorker(registration: unknown) {
    vi.stubGlobal(
      'ServiceWorkerGlobalScope',
      class {
        static [Symbol.hasInstance]() {
          return true;
        }
      },
    );
    vi.stubGlobal('registration', registration);
  }

  /**
   * Internet Identity's subscription calls, holding `registered` to begin with,
   * with pushes to it unanswered past the limit where `isPastLimit` is set.
   */
  function fakeCalls(registered?: string, isPastLimit = false) {
    // Reports what the last set registered, as the canister does.
    let held = registered;
    const set = vi.fn(async (subscription: { endpoint: string } | null) => {
      held = subscription?.endpoint;
      return undefined;
    });
    const prepare = vi.fn(async () => {
      const transport = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        true,
        ['deriveBits'],
      );
      return {
        vapidPublicKey: VAPID,
        transportPublicKey: new Uint8Array(
          await crypto.subtle.exportKey('raw', transport.publicKey),
        ),
      };
    });
    const registeredSubscription = vi.fn(async () =>
      held === undefined
        ? undefined
        : { endpoint: held, isPastLimit: isPastLimit && held === registered },
    );
    const subscriptionStatus = vi.fn(async (): Promise<SubscriptionStatus> => {
      const subscription = await registeredSubscription();
      return subscription === undefined
        ? { kind: 'not-subscribed' }
        : { kind: 'subscribed', subscription };
    });
    const disable = vi.fn(async () => undefined);
    const create = vi.spyOn(PwaNotifications, 'create').mockResolvedValue({
      prepare,
      set,
      registeredSubscription,
      subscriptionStatus,
      disable,
    } as unknown as PwaNotifications);
    return { set, prepare, registeredSubscription, subscriptionStatus, disable, create };
  }

  /**
   * A client signed in under a namespace of its own, so no client an earlier test
   * left restores this session. Tests save a key only after it, so the sign-in
   * itself subscribes nothing.
   */
  async function signedIn(namespace: string) {
    const client = track(new AuthClient({ namespace }));
    handleSignIn(FakeTransport.last());
    await client.signIn();
    return client;
  }

  afterEach(() => {
    Reflect.deleteProperty(navigator, 'serviceWorker');
    vi.restoreAllMocks();
  });

  describe('subscribeToNotifications', () => {
    it('asks for permission, registers the subscription, and saves the VAPID key', async () => {
      const { requestPermission } = serviceWorker('granted');
      const client = await signedIn('subscribes-on-a-tap');
      const { set } = fakeCalls();

      await expect(client.subscribeToNotifications()).resolves.toBe('granted');

      expect(requestPermission).toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/1' }),
      );
      await expect(savedVapidKey()).resolves.toEqual(VAPID);
    });

    it('replaces a push subscription under another key', async () => {
      const { subscription, subscribe } = serviceWorker('granted', new Uint8Array([4, 7, 7, 7]));
      const client = await signedIn('replaces-the-apps-own-subscription');
      const { set } = fakeCalls();

      await client.subscribeToNotifications();

      expect(subscription.unsubscribe).toHaveBeenCalled();
      expect(subscribe).toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/fresh' }),
      );
    });

    it('subscribes nothing where permission is refused', async () => {
      serviceWorker('denied');
      const client = await signedIn('refused-permission');
      const { create } = fakeCalls();

      await expect(client.subscribeToNotifications()).resolves.toBe('denied');

      expect(create).not.toHaveBeenCalled();
      await expect(savedVapidKey()).resolves.toBeUndefined();
    });

    it('runs one subscribe at a time', async () => {
      serviceWorker('granted');
      const client = await signedIn('one-subscribe-at-a-time');
      const { prepare } = fakeCalls();
      let running = 0;
      let most = 0;
      const keys = prepare.getMockImplementation();
      prepare.mockImplementation(async () => {
        running++;
        most = Math.max(most, running);
        await new Promise((resolve) => setTimeout(resolve, 5));
        running--;
        return (await keys?.()) as Awaited<ReturnType<NonNullable<typeof keys>>>;
      });

      await Promise.all([client.subscribeToNotifications(), client.subscribeToNotifications()]);

      expect(prepare).toHaveBeenCalledTimes(2);
      expect(most).toBe(1);
    });

    it('refuses to prompt from a service worker', async () => {
      const { registration, requestPermission } = serviceWorker('granted');
      inAServiceWorker(registration);
      const client = track(new AuthClient({ namespace: 'prompts-from-a-worker' }));

      await expect(client.subscribeToNotifications()).rejects.toThrow('interactive: false');
      expect(requestPermission).not.toHaveBeenCalled();
    });
  });

  describe('unsubscribeFromNotifications', () => {
    it('disables this device at Internet Identity, unsubscribes it, and forgets the VAPID key', async () => {
      const { subscription } = serviceWorker('granted');
      const client = await signedIn('unsubscribes');
      await saveVapidKey(VAPID);
      const { disable, set } = fakeCalls('https://push.example/1');

      await client.unsubscribeFromNotifications();

      expect(disable).toHaveBeenCalledTimes(1);
      expect(set).not.toHaveBeenCalled();
      expect(subscription.unsubscribe).toHaveBeenCalled();
      await expect(savedVapidKey()).resolves.toBeUndefined();
    });

    it('changes nothing on this device where Internet Identity refuses', async () => {
      const { subscription } = serviceWorker('granted');
      const client = await signedIn('unsubscribe-refused');
      await saveVapidKey(VAPID);
      const { disable } = fakeCalls('https://push.example/1');
      disable.mockRejectedValue(new SessionGoneError());

      await expect(client.unsubscribeFromNotifications()).rejects.toThrow(SessionGoneError);

      expect(subscription.unsubscribe).not.toHaveBeenCalled();
      await expect(savedVapidKey()).resolves.toEqual(VAPID);
    });

    it('forgets the VAPID key where unsubscribing the browser fails after Internet Identity disabled it', async () => {
      const { subscription } = serviceWorker('granted');
      const client = await signedIn('unsubscribe-browser-fails');
      await saveVapidKey(VAPID);
      fakeCalls('https://push.example/1');
      subscription.unsubscribe.mockRejectedValue(new Error('unsubscribe failed'));

      await expect(client.unsubscribeFromNotifications()).rejects.toThrow('unsubscribe failed');

      await expect(savedVapidKey()).resolves.toBeUndefined();
    });

    it('throws SessionGoneError where this origin holds no session', async () => {
      serviceWorker('granted');
      const client = track(new AuthClient({ namespace: 'unsubscribe-signed-out' }));
      const { disable } = fakeCalls();

      await expect(client.unsubscribeFromNotifications()).rejects.toThrow(SessionGoneError);
      expect(disable).not.toHaveBeenCalled();
    });

    it('is not undone by the pushsubscriptionchange listener', async () => {
      const { getSubscription } = serviceWorker('granted');
      const client = await signedIn('unsubscribe-then-subscription-change');
      await saveVapidKey(VAPID);
      const { create } = fakeCalls('https://push.example/1');
      await client.unsubscribeFromNotifications();
      getSubscription.mockResolvedValue(null);
      create.mockClear();

      await client.subscribeToNotifications({ interactive: false });

      expect(create).not.toHaveBeenCalled();
    });

    it('is not undone by a later sign-in', async () => {
      const { subscribe } = serviceWorker('granted');
      const client = await signedIn('unsubscribe-then-sign-in');
      await saveVapidKey(VAPID);
      const { create, set } = fakeCalls('https://push.example/1');
      await client.unsubscribeFromNotifications();
      create.mockClear();

      await signedIn('unsubscribe-then-sign-in-again');
      await new Promise((resolve) => setTimeout(resolve, 0));

      expect(create).not.toHaveBeenCalled();
      expect(subscribe).not.toHaveBeenCalled();
      expect(set).not.toHaveBeenCalled();
    });

    it('is undone by a tap on subscribeToNotifications', async () => {
      serviceWorker('granted');
      const client = await signedIn('unsubscribe-then-subscribe');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/1');
      await client.unsubscribeFromNotifications();

      await expect(client.subscribeToNotifications()).resolves.toBe('granted');

      expect(set).toHaveBeenCalledTimes(1);
      await expect(savedVapidKey()).resolves.toEqual(VAPID);
    });
  });

  describe('subscribeToNotifications with interactive: false', () => {
    it('never prompts, and does nothing while permission is undecided', async () => {
      const { requestPermission } = serviceWorker('default');
      const client = await signedIn('silent-undecided');
      await saveVapidKey(VAPID);
      const { create } = fakeCalls();

      await expect(client.subscribeToNotifications({ interactive: false })).resolves.toBe(
        'default',
      );

      expect(requestPermission).not.toHaveBeenCalled();
      expect(create).not.toHaveBeenCalled();
    });

    it('calls nothing where no subscribe saved a key on this origin', async () => {
      serviceWorker('granted');
      const client = await signedIn('silent-without-a-key');
      const { create } = fakeCalls('https://push.example/old');

      await expect(client.subscribeToNotifications({ interactive: false })).resolves.toBe(
        'granted',
      );

      expect(create).not.toHaveBeenCalled();
    });

    it('registers this device again where Internet Identity holds another endpoint', async () => {
      const { requestPermission } = serviceWorker('granted');
      const client = await signedIn('silent-registers-again');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/old');

      await client.subscribeToNotifications({ interactive: false });

      expect(requestPermission).not.toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/1' }),
      );
    });

    it('subscribes again where the service worker holds no subscription', async () => {
      const { getSubscription, subscribe } = serviceWorker('granted');
      getSubscription.mockResolvedValue(null);
      const client = await signedIn('silent-subscribes-again');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/1');

      await client.subscribeToNotifications({ interactive: false });

      expect(subscribe).toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/fresh' }),
      );
    });

    it('registers nothing where Internet Identity already delivers to this endpoint', async () => {
      serviceWorker('granted');
      const client = await signedIn('silent-already-registered');
      await saveVapidKey(VAPID);
      const { prepare, set } = fakeCalls('https://push.example/1');

      await client.subscribeToNotifications({ interactive: false });

      expect(prepare).not.toHaveBeenCalled();
      expect(set).not.toHaveBeenCalled();
    });

    it('removes the registration at Internet Identity where permission is denied', async () => {
      serviceWorker('denied');
      const client = await signedIn('silent-denied');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/1');

      await expect(client.subscribeToNotifications({ interactive: false })).resolves.toBe('denied');

      expect(set).toHaveBeenCalledWith(null);
    });

    it('changes nothing where the identity has not consented', async () => {
      serviceWorker('granted');
      const client = await signedIn('silent-without-consent');
      await saveVapidKey(VAPID);
      const { prepare, set } = fakeCalls('https://push.example/old');
      prepare.mockRejectedValue(new NotificationsNotAllowedError());

      await expect(client.subscribeToNotifications({ interactive: false })).resolves.toBe(
        'granted',
      );

      expect(set).not.toHaveBeenCalled();
    });

    it('moves to a fresh endpoint where Internet Identity reports this one unanswered', async () => {
      const { subscription, subscribe } = serviceWorker('granted');
      const client = await signedIn('silent-unanswered');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/1', true);

      await client.subscribeToNotifications({ interactive: false });

      expect(subscription.unsubscribe).toHaveBeenCalled();
      expect(subscribe).toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/fresh' }),
      );
    });

    it('registers this device again where pushes to another endpoint went unanswered', async () => {
      const { subscription, subscribe } = serviceWorker('granted');
      const client = await signedIn('silent-another-unanswered');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/old', true);

      await client.subscribeToNotifications({ interactive: false });

      expect(subscription.unsubscribe).not.toHaveBeenCalled();
      expect(subscribe).not.toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/1' }),
      );
    });

    it("uses the service worker's own registration inside one", async () => {
      const { registration, getRegistration } = serviceWorker('granted');
      inAServiceWorker(registration);
      const client = await signedIn('silent-in-a-worker');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/old');

      await client.subscribeToNotifications({ interactive: false });

      expect(getRegistration).not.toHaveBeenCalled();
      expect(set).toHaveBeenCalledWith(
        expect.objectContaining({ endpoint: 'https://push.example/1' }),
      );
    });
  });

  /**
   * Holds the next prepare, and with it the origin's subscribe queue, until the
   * returned function is called.
   */
  function holdNextPrepare(prepare: ReturnType<typeof fakeCalls>['prepare']): () => void {
    let release: () => void = () => undefined;
    const keys = prepare.getMockImplementation();
    prepare.mockImplementationOnce(async () => {
      await new Promise<void>((resolve) => {
        release = resolve;
      });
      return (await keys?.()) as Awaited<ReturnType<NonNullable<typeof keys>>>;
    });
    return () => release();
  }

  /** Lets the queued subscribe tasks run. */
  const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

  describe('signIn', () => {
    it('skips its subscribe where another session is stored by the time it runs', async () => {
      serviceWorker('granted');
      const storage = new MemoryCredentialStorage();
      const namespace = 'sign-in-superseded';
      const client = track(new AuthClient({ namespace, credentialStorage: storage }));
      handleSignIn(FakeTransport.last());
      await client.signIn();
      await saveVapidKey(VAPID);
      const { prepare } = fakeCalls();
      const release = holdNextPrepare(prepare);
      const tapping = client.subscribeToNotifications();
      await vi.waitFor(() => expect(prepare).toHaveBeenCalledTimes(1));

      handleSignIn(FakeTransport.last());
      await client.signIn();
      // Another client of this origin signs in while this one's subscribe waits.
      await storage.set(slotsFor(namespace).session, { identity: await storage.create() });
      release();
      await tapping;
      await settle();

      expect(prepare).toHaveBeenCalledTimes(1);
    });

    it('subscribes a fresh endpoint for the new account where a key is saved', async () => {
      const { subscription, subscribe, requestPermission } = serviceWorker('granted');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls();

      await signedIn('sign-in-subscribes-fresh');

      await vi.waitFor(() => expect(set).toHaveBeenCalled());
      expect(subscription.unsubscribe).toHaveBeenCalled();
      expect(subscribe).toHaveBeenCalled();
      expect(set.mock.calls[0]).toEqual([
        expect.objectContaining({ endpoint: 'https://push.example/fresh' }),
      ]);
      expect(requestPermission).not.toHaveBeenCalled();
    });

    it('touches no push subscription and calls nothing where no key is saved', async () => {
      const { subscription, getSubscription } = serviceWorker('granted');
      const { create } = fakeCalls();

      await signedIn('sign-in-without-a-key');
      await new Promise((resolve) => setTimeout(resolve, 0));

      expect(create).not.toHaveBeenCalled();
      expect(getSubscription).not.toHaveBeenCalled();
      expect(subscription.unsubscribe).not.toHaveBeenCalled();
    });

    it('subscribes nothing where permission is not granted', async () => {
      serviceWorker('default');
      await saveVapidKey(VAPID);
      const { create } = fakeCalls();

      await signedIn('sign-in-without-permission');
      await new Promise((resolve) => setTimeout(resolve, 0));

      expect(create).not.toHaveBeenCalled();
    });

    it('finishes subscribing before a returnTo navigates away from the page', async () => {
      serviceWorker('granted');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls();
      let land: () => void = () => undefined;
      set.mockImplementation(
        () =>
          new Promise<undefined>((resolve) => {
            land = () => resolve(undefined);
          }),
      );
      const replace = vi.fn();
      vi.stubGlobal('location', {
        replace,
        reload: vi.fn(),
        href: 'http://localhost/sign-in',
        origin: 'http://localhost',
      });
      const client = track(new AuthClient({ namespace: 'finishes-subscribing-before-return-to' }));
      handleSignIn(FakeTransport.last());

      const signingIn = client.signIn({ returnTo: '/app' });
      await vi.waitFor(() => expect(set).toHaveBeenCalled());
      expect(replace).not.toHaveBeenCalled();

      land();
      await signingIn;
      expect(replace).toHaveBeenCalledWith('http://localhost/app');
    });

    it('does not navigate where a sign-out takes over while subscribing is pending', async () => {
      stubLocks();
      serviceWorker('granted');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls();
      let land: () => void = () => undefined;
      set.mockImplementationOnce(
        () =>
          new Promise<undefined>((resolve) => {
            land = () => resolve(undefined);
          }),
      );
      const replace = vi.fn();
      vi.stubGlobal('location', {
        replace,
        reload: vi.fn(),
        href: 'http://localhost/sign-in',
        origin: 'http://localhost',
      });
      const client = track(new AuthClient({ namespace: 'sign-out-takes-over-subscribing' }));
      handleSignIn(FakeTransport.last());

      const signingIn = client.signIn({ returnTo: '/app' });
      await vi.waitFor(() => expect(set).toHaveBeenCalled());
      // Its teardown waits for the subscribe holding the lock.
      const signingOut = client.signOut();

      const superseded = expect(signingIn).rejects.toBeInstanceOf(SupersededError);
      land();
      await signingOut;
      await superseded;
      expect(replace).not.toHaveBeenCalled();
    });

    it('navigates to a returnTo even where subscribing fails', async () => {
      serviceWorker('granted');
      await saveVapidKey(VAPID);
      vi.spyOn(PwaNotifications, 'create').mockRejectedValue(new Error('the canister is down'));
      const replace = vi.fn();
      vi.stubGlobal('location', {
        replace,
        reload: vi.fn(),
        href: 'http://localhost/sign-in',
        origin: 'http://localhost',
      });
      const client = track(new AuthClient({ namespace: 'navigates-where-subscribing-fails' }));
      handleSignIn(FakeTransport.last());

      await client.signIn({ returnTo: '/app' });

      expect(replace).toHaveBeenCalledWith('http://localhost/app');
    });

    it('signs in whatever subscribing fails with', async () => {
      serviceWorker('granted');
      await saveVapidKey(VAPID);
      vi.spyOn(PwaNotifications, 'create').mockRejectedValue(new Error('the canister is down'));
      const client = track(new AuthClient({ namespace: 'signs-in-where-subscribing-fails' }));
      handleSignIn(FakeTransport.last());

      await expect(client.signIn()).resolves.toBeDefined();
    });
  });

  describe('signOut', () => {
    it('leaves the subscription alone where a later sign-in stored another session', async () => {
      const { subscription } = serviceWorker('granted');
      const storage = new MemoryCredentialStorage();
      const namespace = 'sign-out-superseded';
      const client = track(new AuthClient({ namespace, credentialStorage: storage }));
      handleSignIn(FakeTransport.last());
      await client.signIn();
      await saveVapidKey(VAPID);
      const { prepare, set } = fakeCalls('https://push.example/1');
      const release = holdNextPrepare(prepare);
      const tapping = client.subscribeToNotifications();
      await vi.waitFor(() => expect(prepare).toHaveBeenCalledTimes(1));

      const signingOut = client.signOut();
      const slot = slotsFor(namespace).session;
      await vi.waitFor(async () => expect(await storage.get(slot)).toBeNull());
      // Another client of this origin signs in before this sign-out's teardown runs.
      await storage.set(slot, { identity: await storage.create() });
      release();
      await tapping;
      await signingOut;

      expect(set).not.toHaveBeenCalledWith(null);
      expect(subscription.unsubscribe).not.toHaveBeenCalled();
    });

    it('removes the subscription under the saved key at Internet Identity and unsubscribes it', async () => {
      const { subscription } = serviceWorker('granted');
      const client = await signedIn('sign-out-removes');
      await saveVapidKey(VAPID);
      const { set } = fakeCalls('https://push.example/1');

      await client.signOut();

      expect(set).toHaveBeenCalledWith(null);
      expect(subscription.unsubscribe).toHaveBeenCalled();
    });

    it('touches no push subscription and calls nothing where no key is saved', async () => {
      const { subscription } = serviceWorker('granted');
      const client = await signedIn('sign-out-without-a-key');
      const { create } = fakeCalls('https://push.example/1');

      await client.signOut();

      expect(create).not.toHaveBeenCalled();
      expect(subscription.unsubscribe).not.toHaveBeenCalled();
    });

    it('leaves a subscription under another key alone', async () => {
      const { subscription } = serviceWorker('granted', new Uint8Array([4, 7, 7, 7]));
      const client = await signedIn('sign-out-other-key');
      await saveVapidKey(VAPID);
      const { create } = fakeCalls('https://push.example/1');

      await client.signOut();

      expect(create).not.toHaveBeenCalled();
      expect(subscription.unsubscribe).not.toHaveBeenCalled();
    });
  });

  it('reports a click as SessionGoneError where the session ends before the call is made', async () => {
    const client = await signedIn('click-after-sign-out');
    vi.spyOn(client, 'getIdentity').mockResolvedValue(new AnonymousIdentity());

    await expect(
      client.markNotificationOpened({
        notification: { data: { canisterId: II_CANISTER.toText(), id: '1' } },
      } as unknown as Parameters<AuthClient['markNotificationOpened']>[0]),
    ).rejects.toThrow(SessionGoneError);
  });

  describe('getDeviceNotificationStatus', () => {
    const THIS_DEVICE = 'https://push.example/1';
    const subscribed = (endpoint: string, isPastLimit = false): SubscriptionStatus => ({
      kind: 'subscribed',
      subscription: { endpoint, isPastLimit },
    });

    it.each<{
      name: string;
      atInternetIdentity?: SubscriptionStatus;
      held?: 'this device' | 'none';
      isSignedIn?: boolean;
      hasWebPush?: boolean;
      expected: DeviceNotificationStatus | (new (message: string) => Error);
    }>([
      { name: 'disabled', atInternetIdentity: { kind: 'disabled' }, expected: 'disabled' },
      {
        name: 'not subscribed',
        atInternetIdentity: { kind: 'not-subscribed' },
        expected: 'not-subscribed',
      },
      {
        name: "subscribed with this device's endpoint",
        atInternetIdentity: subscribed(THIS_DEVICE),
        expected: 'subscribed',
      },
      {
        name: 'subscribed where this device holds no push subscription',
        atInternetIdentity: subscribed(THIS_DEVICE),
        held: 'none',
        expected: 'not-subscribed',
      },
      {
        name: "subscribed with another device's endpoint",
        atInternetIdentity: subscribed('https://push.example/other'),
        expected: 'not-subscribed',
      },
      {
        name: "subscribed with this device's endpoint, unanswered past the limit",
        atInternetIdentity: subscribed(THIS_DEVICE, true),
        expected: 'not-subscribed',
      },
      { name: 'signed out', isSignedIn: false, expected: SessionGoneError },
      { name: 'without Web Push', hasWebPush: false, expected: NotificationsUnsupportedError },
    ])(
      'answers $name',
      async ({
        name,
        atInternetIdentity,
        held = 'this device',
        isSignedIn = true,
        hasWebPush = true,
        expected,
      }) => {
        const { getSubscription } = serviceWorker('granted');
        if (held === 'none') getSubscription.mockResolvedValue(null);
        if (!hasWebPush) vi.stubGlobal('PushManager', undefined);
        const namespace = `device-status-${name}`;
        const client = isSignedIn
          ? await signedIn(namespace)
          : track(new AuthClient({ namespace }));
        const { subscriptionStatus } = fakeCalls();
        if (atInternetIdentity !== undefined) {
          subscriptionStatus.mockResolvedValue(atInternetIdentity);
        }

        const status = client.getDeviceNotificationStatus();

        if (typeof expected === 'string') await expect(status).resolves.toBe(expected);
        else await expect(status).rejects.toThrow(expected);
      },
    );
  });

  describe('requestNotificationConsent', () => {
    /**
     * A sign-in with a `returnTo` and a consent answered in the same ceremony,
     * the sign-in holding back its session until `store` is called. The consent
     * is answered once `consent` settles, and asked for first where `isConsentFirst`.
     */
    async function inOneCeremony(
      namespace: string,
      consent: JsonRpcBody | Promise<JsonRpcBody>,
      isConsentFirst = false,
    ) {
      const storage = spyStorage();
      let store: () => void = () => undefined;
      const stored = new Promise<void>((resolve) => {
        store = resolve;
      });
      const write = vi.mocked(storage.set).getMockImplementation();
      vi.mocked(storage.set).mockImplementation(async (slot, credential) => {
        if (slot === slotsFor(namespace).session) await stored;
        await write?.(slot, credential);
      });
      const replace = vi.fn();
      vi.stubGlobal('location', {
        replace,
        reload: vi.fn(),
        href: 'http://localhost/sign-in',
        origin: 'http://localhost',
      });
      const client = track(new AuthClient({ namespace, credentialStorage: storage }));
      const transport = FakeTransport.last();
      handleSignIn(transport);
      transport.onRequest(async (req) => {
        if (req.method !== 'ii_notification_consent') return;
        if (req.id === undefined || req.id === null) return;
        return { jsonrpc: '2.0', id: req.id, ...(await consent) };
      });
      const consentingFirst = isConsentFirst ? client.requestNotificationConsent() : undefined;
      const signingIn = client.signIn({ returnTo: '/app' });
      const consenting = consentingFirst ?? client.requestNotificationConsent();
      await vi.waitFor(() =>
        expect(storage.set).toHaveBeenCalledWith(slotsFor(namespace).session, expect.anything()),
      );
      return { signingIn, consenting, store, replace };
    }

    it('restores the subscription without asking once a sign-in in the same ceremony stored its session, before it leaves the page', async () => {
      const { requestPermission, getRegistration, registration } = serviceWorker('granted');
      await saveVapidKey(VAPID);
      const { prepare, set } = fakeCalls();
      let refused: () => void = () => undefined;
      const isRefused = new Promise<void>((resolve) => {
        refused = resolve;
      });
      // The sign-in's own restore asks first and is refused, as Internet Identity
      // refuses before consent; the consent's restore queues behind it.
      prepare.mockImplementationOnce(async () => {
        refused();
        throw new NotificationsNotAllowedError();
      });
      getRegistration.mockImplementationOnce(async () => {
        await isRefused;
        return registration;
      });
      const { signingIn, consenting, store, replace } = await inOneCeremony(
        'consent-before-the-session-is-stored',
        { result: { granted: true } },
      );
      const atLeaving = { prepares: 0, sets: 0 };
      replace.mockImplementation(() => {
        atLeaving.prepares = prepare.mock.calls.length;
        atLeaving.sets = set.mock.calls.length;
      });
      await settle();
      expect(getRegistration).not.toHaveBeenCalled();
      expect(prepare).not.toHaveBeenCalled();

      store();
      await expect(consenting).resolves.toEqual({ granted: true });
      await signingIn;

      expect(replace).toHaveBeenCalledWith('http://localhost/app');
      // The sign-in's refused restore, and the consent's, which registers, before leaving.
      expect(atLeaving).toEqual({ prepares: 2, sets: 1 });
      expect(requestPermission).not.toHaveBeenCalled();
    });

    it.each([
      ['after', false],
      ['before', true],
    ])(
      'waits, before it leaves the page, for a consent asked for %s it and answered once its session is stored',
      async (_order, isConsentFirst) => {
        const { requestPermission } = serviceWorker('granted');
        await saveVapidKey(VAPID);
        const { prepare, set } = fakeCalls();
        // The sign-in's own restore is refused, as Internet Identity refuses before consent.
        prepare.mockRejectedValueOnce(new NotificationsNotAllowedError());
        let answer: () => void = () => undefined;
        const answered = new Promise<JsonRpcBody>((resolve) => {
          answer = () => resolve({ result: { granted: true } });
        });
        const { signingIn, consenting, store, replace } = await inOneCeremony(
          `consent-answered-late-${isConsentFirst}`,
          answered,
          isConsentFirst,
        );
        const atLeaving = { prepares: 0, sets: 0 };
        replace.mockImplementation(() => {
          atLeaving.prepares = prepare.mock.calls.length;
          atLeaving.sets = set.mock.calls.length;
        });

        store();
        await vi.waitFor(() => expect(prepare).toHaveBeenCalledTimes(1));
        await settle();
        expect(replace).not.toHaveBeenCalled();

        answer();
        await expect(consenting).resolves.toEqual({ granted: true });
        await signingIn;

        expect(replace).toHaveBeenCalledWith('http://localhost/app');
        expect(atLeaving).toEqual({ prepares: 2, sets: 1 });
        expect(requestPermission).not.toHaveBeenCalled();
      },
    );

    it('restores nothing where consent is refused', async () => {
      serviceWorker('granted');
      await saveVapidKey(VAPID);
      const { prepare } = fakeCalls();
      const { signingIn, consenting, store } = await inOneCeremony('consent-refused', {
        result: { granted: false },
      });

      store();
      await expect(consenting).resolves.toEqual({ granted: false });
      await signingIn;
      await settle();

      // The sign-in's own restore, and nothing for the consent.
      expect(prepare).toHaveBeenCalledTimes(1);
    });

    it('restores nothing where no VAPID key is saved, as after unsubscribing', async () => {
      const { subscribe } = serviceWorker('granted');
      const { create } = fakeCalls();
      const { signingIn, consenting, store } = await inOneCeremony('consent-without-a-key', {
        result: { granted: true },
      });

      store();
      await expect(consenting).resolves.toEqual({ granted: true });
      await signingIn;
      await settle();

      expect(create).not.toHaveBeenCalled();
      expect(subscribe).not.toHaveBeenCalled();
    });

    it('answers with the consent where restoring fails', async () => {
      serviceWorker('granted');
      const client = await signedIn('consent-restore-fails');
      await saveVapidKey(VAPID);
      const create = vi
        .spyOn(PwaNotifications, 'create')
        .mockRejectedValue(new Error('the canister is down'));
      handleNotificationConsent(FakeTransport.last());

      await expect(client.requestNotificationConsent()).resolves.toEqual({ granted: true });
      expect(create).toHaveBeenCalled();
    });
  });

  it('calls nothing on a load that restores the session', async () => {
    const { getSubscription } = serviceWorker('granted');
    await saveVapidKey(VAPID);
    const { create } = fakeCalls('https://push.example/old');
    const key = Ed25519KeyIdentity.generate();
    const chain = await createTestDelegation(key, new Date(Date.now() + 24 * 60 * 60 * 1000));
    const client = track(
      new AuthClient({
        credentialStorage: spyStorage({ identity: key, chain }),
        stateStorage: stateFor(chain),
      }),
    );

    await client.getIdentity();
    await new Promise((resolve) => setTimeout(resolve, 0));

    expect(create).not.toHaveBeenCalled();
    expect(getSubscription).not.toHaveBeenCalled();
  });
});

describe('AuthClient same-device link', () => {
  const secrets = [
    '302a300506032b6570032100d1fa89134802051c8b5d4e53c08b87381b87097bca4c4f348611eb8ce6c91809',
    '4bbff6b476463558d7be318aa342d1a97778d70833038680187950e9e02486c0d1fa89134802051c8b5d4e53c08b87381b87097bca4c4f348611eb8ce6c91809',
  ];

  async function signedInClient(options: ConstructorParameters<typeof AuthClient>[0] = {}) {
    const key = Ed25519KeyIdentity.fromJSON(JSON.stringify(secrets));
    const chain = await createTestDelegation(key, new Date(Date.now() + 24 * 60 * 60 * 1000));
    const client = track(
      new AuthClient({
        credentialStorage: spyStorage({ identity: key, chain }),
        stateStorage: stateFor(chain),
        ...options,
      }),
    );
    await client.getIdentity();
    return client;
  }

  /** A Home Screen app of Safari whose notification permission is not granted, so loads subscribe nothing. */
  function safariInstalledApp() {
    vi.stubGlobal('matchMedia', () => ({ matches: false }));
    vi.stubGlobal('Notification', { permission: 'default' });
    Object.defineProperty(navigator, 'standalone', { configurable: true, value: true });
  }

  afterEach(() => {
    Reflect.deleteProperty(navigator, 'standalone');
    vi.restoreAllMocks();
  });

  it('answers no-other-path without asking Internet Identity outside Safari', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(display-mode: standalone)',
    }));
    const create = vi.spyOn(PwaNotifications, 'create');
    const client = await signedInClient();

    await expect(client.getSameDeviceLinkStatus()).resolves.toBe('no-other-path');
    expect(create).not.toHaveBeenCalled();
  });

  it("answers Internet Identity's status in a Home Screen app of Safari", async () => {
    safariInstalledApp();
    vi.spyOn(PwaNotifications, 'create').mockResolvedValue({
      sameDeviceLinkStatus: async () => 'other-path-may-deliver',
    } as unknown as PwaNotifications);
    const client = await signedInClient();

    await expect(client.getSameDeviceLinkStatus()).resolves.toBe('other-path-may-deliver');
  });

  it('refuses to link outside Safari', async () => {
    vi.stubGlobal('matchMedia', (query: string) => ({
      matches: query === '(display-mode: standalone)',
    }));
    const client = await signedInClient();

    await expect(client.requestSameDeviceLink()).rejects.toThrow(NotificationsUnsupportedError);
  });

  it("opens the identity provider's link page in Safari once the key is registered", async () => {
    safariInstalledApp();
    const prepareSameDeviceLink = vi.fn(async () => undefined);
    vi.spyOn(PwaNotifications, 'create').mockResolvedValue({
      prepareSameDeviceLink,
    } as unknown as PwaNotifications);
    const location = { href: 'https://app.example/' };
    const client = await signedInClient({
      identityProvider: { authorizeUrl: 'https://id.example/authorize', canisterId: II_CANISTER },
    });
    vi.stubGlobal('location', location);

    await client.requestSameDeviceLink();

    expect(prepareSameDeviceLink).toHaveBeenCalledTimes(1);
    expect(location.href).toMatch(/^x-safari-https:\/\/id\.example\/ios-installed-app#key=[\w-]+$/);
  });

  it('registers one key for taps that overlap', async () => {
    safariInstalledApp();
    const prepareSameDeviceLink = vi.fn(async () => undefined);
    vi.spyOn(PwaNotifications, 'create').mockResolvedValue({
      prepareSameDeviceLink,
    } as unknown as PwaNotifications);
    const hrefs: string[] = [];
    const client = await signedInClient({
      identityProvider: { authorizeUrl: 'https://id.example/authorize', canisterId: II_CANISTER },
    });
    vi.stubGlobal('location', {
      set href(url: string) {
        hrefs.push(url);
      },
    });

    await Promise.all([client.requestSameDeviceLink(), client.requestSameDeviceLink()]);

    expect(prepareSameDeviceLink).toHaveBeenCalledTimes(1);
    expect(hrefs).toHaveLength(1);
  });
});
