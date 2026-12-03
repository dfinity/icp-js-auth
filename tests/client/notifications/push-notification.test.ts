import { Actor, AnonymousIdentity, HttpAgent, RejectError } from '@icp-sdk/core/agent';
import { IDL } from '@icp-sdk/core/candid';
import { Principal } from '@icp-sdk/core/principal';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AuthClient } from '../../../src/client/auth-client.ts';
import {
  fetchPushNotificationPayload,
  markPushNotificationOpened,
  type NotificationPushEvent,
  type PushNotificationScope,
  type PushNotificationSource,
} from '../../../src/client/notifications/push-notification.ts';
import {
  type PwaNotificationService,
  PwaNotifications,
} from '../../../src/client/notifications/pwa-notifications.ts';
import { SessionGoneError } from '../../../src/client/session/app-delegation-source.ts';

/** The private constructor, which is how `notification-consent.test.ts` reaches its own. */
/** The frontend the inbox is read for. */
const FRONTEND = 'https://app.example.com';

const over = (service: unknown): PwaNotifications =>
  new (
    PwaNotifications as unknown as new (
      service: unknown,
      frontendOrigin: string,
    ) => PwaNotifications
  )(service, FRONTEND);

function fakeService(answers: Partial<PwaNotificationService>): PwaNotificationService {
  return {
    app_get_pwa_notification: vi.fn(async () => ({ Ok: { notification: [], event: [] } })),
    app_remove_pwa_notification: vi.fn(async () => ({ Ok: {} })),
    ...answers,
  } as PwaNotificationService;
}

const GENERIC = {
  title: 'New notification',
  options: { tag: 'ii-notification', actions: [] },
};

const SAFARI =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1';
const CHROME =
  'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36';

function fakeScope(userAgent = CHROME) {
  const getNotifications = vi.fn(
    async (): ReturnType<
      NonNullable<PushNotificationScope['registration']>['getNotifications']
    > => [],
  );
  return {
    scope: {
      location: { origin: 'https://app.example.com' },
      navigator: { userAgent },
      registration: { getNotifications },
    },
    getNotifications,
  };
}

const source = (inbox: () => Promise<PwaNotifications>) => ({
  inbox,
  identity: async () => new AnonymousIdentity(),
  agentOptions: undefined,
});

/** A push event that keeps what it was asked to wait for in `held`. */
const pushOf = (data: NotificationPushEvent['data']) => {
  const held: Promise<unknown>[] = [];
  return {
    data,
    waitUntil: (work: Promise<unknown>) => {
      held.push(work);
    },
    held,
  };
};

const push = (payload: unknown) => pushOf({ json: () => payload });

/** Fetches for `event`, with `settled()` waiting for everything the event was asked to wait for. */
const fetchAndSettle = async (
  from: PushNotificationSource,
  event: ReturnType<typeof pushOf>,
  scope: PushNotificationScope,
) => {
  const payload = await fetchPushNotificationPayload(from, event, scope);
  return { ...payload, settled: () => Promise.all(event.held).then(() => undefined) };
};

const removeOf = (remove: ReturnType<typeof vi.fn>, id: number, notShown: unknown[] = []) =>
  expect(remove).toHaveBeenCalledWith({
    inbox_notification_id: BigInt(id),
    not_shown: notShown,
    frontend_origin: [FRONTEND],
  });

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe('fetchPushNotification', () => {
  it('answers the generic notification for a payload it cannot read, with nothing to report', async () => {
    const remove = vi.fn(async () => ({ Ok: {} }));
    const inbox = vi.fn(async () => over(fakeService({ app_remove_pwa_notification: remove })));
    const { scope } = fakeScope();
    const unreadable = pushOf({
      json: () => {
        throw new SyntaxError('not JSON');
      },
    });

    const notification = await fetchAndSettle(source(inbox), unreadable, scope);
    await notification.settled();

    expect(notification).toMatchObject(GENERIC);
    expect(inbox).not.toHaveBeenCalled();
    expect(remove).not.toHaveBeenCalled();
  });

  it('rejects with SessionGoneError where no session is held', async () => {
    const { scope } = fakeScope();

    await expect(
      fetchAndSettle(
        source(async () => {
          throw new SessionGoneError();
        }),
        push({ inbox_notification_id: 3 }),
        scope,
      ),
    ).rejects.toThrow(SessionGoneError);
  });

  it('answers the generic notification where reading the session fails otherwise', async () => {
    const { scope } = fakeScope();

    const notification = await fetchAndSettle(
      source(async () => {
        throw new Error('storage unavailable');
      }),
      push({ inbox_notification_id: 3 }),
      scope,
    );

    expect(notification).toMatchObject(GENERIC);
    await expect(notification.settled()).resolves.toBeUndefined();
  });

  it('answers the generic notification where reading the entry fails, and clears it once settled', async () => {
    const remove = vi.fn(async () => ({ Ok: {} }));
    const { scope } = fakeScope();
    const inbox = over(
      fakeService({
        app_get_pwa_notification: vi.fn(async () => ({ Err: { InternalCanisterError: 'down' } })),
        app_remove_pwa_notification: remove,
      }),
    );

    const notification = await fetchAndSettle(
      source(async () => inbox),
      push({ inbox_notification_id: 3 }),
      scope,
    );

    expect(notification).toMatchObject(GENERIC);
    await notification.settled();
    removeOf(remove, 3);
  });

  it("shows an earlier generic notification again, quietly, in its place in Apple's WebKit", async () => {
    const { scope, getNotifications } = fakeScope(SAFARI);
    const close = vi.fn();
    getNotifications.mockResolvedValue([
      { title: 'New notification', body: '', tag: 'ii-notification', close },
    ]);

    const notification = await fetchAndSettle(
      source(async () => over(fakeService({}))),
      push({ inbox_notification_id: 3 }),
      scope,
    );
    await notification.settled();

    expect(close).toHaveBeenCalled();
    expect({ title: notification.title, options: notification.options }).toEqual({
      title: 'New notification',
      options: { tag: 'ii-notification', data: { dismissed: false }, silent: true, actions: [] },
    });
  });

  it("answers the generic notification, quietly, in Apple's WebKit where only an app's own notification is on screen", async () => {
    const { scope, getNotifications } = fakeScope(SAFARI);
    const appsOwn = { title: 'Chat', body: '', tag: 'chat', close: vi.fn() };
    getNotifications.mockResolvedValue([appsOwn]);

    const notification = await fetchAndSettle(
      source(async () => over(fakeService({}))),
      push({ inbox_notification_id: 3 }),
      scope,
    );
    await notification.settled();

    expect(appsOwn.close).not.toHaveBeenCalled();
    expect(notification).toMatchObject(GENERIC);
    expect(notification.options).toMatchObject({ silent: true, data: { dismissed: false } });
  });

  it("answers the generic notification in Apple's WebKit where nothing is on screen", async () => {
    const { scope } = fakeScope(SAFARI);

    const notification = await fetchAndSettle(
      source(async () => over(fakeService({}))),
      push({ inbox_notification_id: 3 }),
      scope,
    );

    expect(notification).toMatchObject(GENERIC);
    expect(notification.options.data.dismissed).toBe(false);
  });

  it('starts the display deadline with resolution, not once the screen is read', async () => {
    vi.useFakeTimers();
    const { scope, getNotifications } = fakeScope();
    getNotifications.mockImplementation(
      () => new Promise((resolve) => setTimeout(() => resolve([]), 6_000)),
    );
    let settled = false;

    const fetching = fetchAndSettle(
      source(() => new Promise<PwaNotifications>(() => undefined)),
      push({ inbox_notification_id: 3 }),
      scope,
    ).finally(() => {
      settled = true;
    });
    await vi.advanceTimersByTimeAsync(8_000);

    expect(settled).toBe(true);
    expect(await fetching).toMatchObject(GENERIC);
  });

  it('rejects with SessionGoneError, and nothing unhandled, where the session ends while the screen is read', async () => {
    const { scope, getNotifications } = fakeScope();
    let read: (onScreen: []) => void = () => undefined;
    getNotifications.mockImplementation(
      () =>
        new Promise((resolve) => {
          read = resolve;
        }),
    );

    const fetching = fetchAndSettle(
      source(async () => {
        throw new SessionGoneError();
      }),
      push({ inbox_notification_id: 3 }),
      scope,
    );
    await new Promise((resolve) => setTimeout(resolve, 0));
    read([]);

    await expect(fetching).rejects.toThrow(SessionGoneError);
  });

  it('clears an entry that is gone without a reason', async () => {
    const remove = vi.fn(async () => ({ Ok: {} }));
    const { scope } = fakeScope();

    const notification = await fetchAndSettle(
      source(async () => over(fakeService({ app_remove_pwa_notification: remove }))),
      push({ inbox_notification_id: 3 }),
      scope,
    );
    await notification.settled();

    expect(notification).toMatchObject(GENERIC);
    removeOf(remove, 3);
  });

  it('rejects with SessionGoneError where Internet Identity no longer holds the session', async () => {
    const { scope } = fakeScope();
    const inbox = over(
      fakeService({
        app_get_pwa_notification: vi.fn(async () => ({ Err: { NoSuchSession: null } })),
      }),
    );

    await expect(
      fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      ),
    ).rejects.toThrow(SessionGoneError);
  });

  it('answers Internet Identity\'s probe as "All set", and clears it, which answers the probe', async () => {
    const remove = vi.fn(async () => ({ Ok: {} }));
    const { scope } = fakeScope();
    const inbox = over(
      fakeService({
        app_get_pwa_notification: vi.fn(async () => ({
          Ok: {
            notification: [] as [],
            event: [{ NotificationsOn: null }] as [{ NotificationsOn: null }],
          },
        })),
        app_remove_pwa_notification: remove,
      }),
    );

    const notification = await fetchAndSettle(
      source(async () => inbox),
      push({ inbox_notification_id: 4 }),
      scope,
    );

    expect(notification.title).toBe('All set');
    expect(notification.options).toEqual({
      body: 'Notifications will show up here.',
      tag: 'ii-notification:probe',
      data: { dismissed: false },
      renotify: true,
      actions: [],
    });
    await notification.settled();
    removeOf(remove, 4);
  });

  describe("with the app's content", () => {
    const CANISTER = Principal.fromText('aaaaa-aa');

    function fakeApp(content: unknown[]) {
      const received = vi.fn(async () => undefined);
      vi.spyOn(HttpAgent, 'create').mockResolvedValue({} as HttpAgent);
      vi.spyOn(Actor, 'createActor').mockReturnValue({
        _internet_identity_notification_content: vi.fn(async () => content),
        _internet_identity_notification_received: received,
      } as never);
      const remove = vi.fn(async () => ({ Ok: {} }));
      const inbox = over(
        fakeService({
          app_get_pwa_notification: vi.fn(async () => ({
            Ok: {
              notification: [{ canister_id: CANISTER, id: BigInt(5) }] as [
                { canister_id: Principal; id: bigint },
              ],
              event: [] as [],
            },
          })),
          app_remove_pwa_notification: remove,
        }),
      );
      return { received, remove, inbox };
    }

    it('rejects with SessionGoneError where the session ends before the canister is called', async () => {
      const { inbox } = fakeApp([]);
      const { scope } = fakeScope();
      const gone = {
        ...source(async () => inbox),
        identity: async () => {
          throw new SessionGoneError();
        },
      };

      await expect(fetchAndSettle(gone, push({ inbox_notification_id: 3 }), scope)).rejects.toThrow(
        SessionGoneError,
      );
    });

    it("answers the app's notification with the tag and the data its canister sent", async () => {
      const { inbox } = fakeApp([
        {
          title: 'Hi',
          body: ['There'],
          url: ['/inbox'],
          metadata: [[['user', { Text: 'user-42' }]]],
          dismissed: [],
        },
      ]);
      const { scope } = fakeScope();

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.title).toBe('Hi');
      expect(notification.options).toEqual({
        body: 'There',
        tag: 'ii-notification:aaaaa-aa:5',
        data: {
          canisterId: 'aaaaa-aa',
          id: '5',
          url: 'https://app.example.com/inbox',
          metadata: { user: 'user-42' },
          dismissed: false,
        },
        renotify: true,
        actions: [],
      });
    });

    it('leaves out the body where the canister answers none', async () => {
      const { inbox } = fakeApp([{ title: 'Hi', body: [], url: [], metadata: [], dismissed: [] }]);
      const { scope } = fakeScope();

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.title).toBe('Hi');
      expect(notification.options).not.toHaveProperty('body');
      expect(notification.options.tag).toBe('ii-notification:aaaaa-aa:5');
    });

    it.each([
      ['text as a string', { Text: 'user-42' }, 'user-42'],
      ['a natural number as a bigint', { Nat: BigInt(42) }, BigInt(42)],
      ['an integer as a bigint', { Int: BigInt(-42) }, BigInt(-42)],
      ['a blob as bytes', { Blob: new Uint8Array([1, 2, 3]) }, new Uint8Array([1, 2, 3])],
      ['an array as an array', { Array: [{ Text: 'a' }, { Nat: BigInt(1) }] }, ['a', BigInt(1)]],
      [
        'a map as an object',
        {
          Map: [
            ['name', { Text: 'a' }],
            ['count', { Int: BigInt(1) }],
          ],
        },
        { name: 'a', count: BigInt(1) },
      ],
    ])('passes metadata %s', async (_kind, value, expected) => {
      const { inbox } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [[['entry', value]]], dismissed: [] },
      ]);
      const { scope } = fakeScope();

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.options.data.metadata).toEqual({ entry: expected });
    });

    it('decodes nested metadata from the candid the canister answers', async () => {
      const { inbox } = fakeApp([]);
      const { scope } = fakeScope();
      const content = vi.fn(async () => {
        const [factory] = vi.mocked(Actor.createActor).mock.calls[0];
        const service = factory({ IDL }) as IDL.ServiceClass;
        const [, query] = service._fields.find(
          ([name]) => name === '_internet_identity_notification_content',
        ) as [string, IDL.FuncClass];
        return IDL.decode(
          query.retTypes,
          IDL.encode(query.retTypes, [
            [
              {
                title: 'Hi',
                body: ['There'],
                url: [],
                metadata: [
                  [
                    ['kind', { Text: 'message' }],
                    [
                      'thread',
                      {
                        Map: [
                          ['id', { Nat: BigInt(7) }],
                          ['offset', { Int: BigInt(-3) }],
                          ['key', { Blob: new Uint8Array([9, 8]) }],
                          [
                            'tags',
                            { Array: [{ Text: 'a' }, { Map: [['b', { Nat: BigInt(2) }]] }] },
                          ],
                        ],
                      },
                    ],
                  ],
                ],
                dismissed: [],
              },
            ],
          ]),
        )[0];
      });
      vi.mocked(Actor.createActor).mockReturnValue({
        _internet_identity_notification_content: content,
        _internet_identity_notification_received: vi.fn(async () => undefined),
      } as never);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.options.data.metadata).toEqual({
        kind: 'message',
        thread: {
          id: BigInt(7),
          offset: BigInt(-3),
          key: new Uint8Array([9, 8]),
          tags: ['a', { b: BigInt(2) }],
        },
      });
    });

    it('leaves out the metadata where the canister answers none', async () => {
      const { inbox } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope } = fakeScope();

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.options.data.metadata).toBeUndefined();
    });

    it('reads the content of a canister whose library answers no metadata field', async () => {
      const { inbox } = fakeApp([]);
      const { scope } = fakeScope();
      const content = vi.fn(async () => {
        const [factory] = vi.mocked(Actor.createActor).mock.calls[0];
        const service = factory({ IDL }) as IDL.ServiceClass;
        const [, query] = service._fields.find(
          ([name]) => name === '_internet_identity_notification_content',
        ) as [string, IDL.FuncClass];
        const reply = IDL.encode(
          [IDL.Opt(IDL.Record({ title: IDL.Text, body: IDL.Text, url: IDL.Opt(IDL.Text) }))],
          [[{ title: 'Hi', body: 'There', url: ['/inbox'] }]],
        );
        return IDL.decode(query.retTypes, reply)[0];
      });
      vi.mocked(Actor.createActor).mockReturnValue({
        _internet_identity_notification_content: content,
        _internet_identity_notification_received: vi.fn(async () => undefined),
      } as never);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification.title).toBe('Hi');
      expect(notification.options.body).toBe('There');
      expect(notification.options.data).toEqual({
        canisterId: 'aaaaa-aa',
        id: '5',
        url: 'https://app.example.com/inbox',
        dismissed: false,
      });
      expect(notification.options.data.metadata).toBeUndefined();
    });

    it('closes its copy and shows nothing for a notification the app dismissed, where the tag is honoured', async () => {
      const { inbox, received, remove } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [true] },
      ]);
      const { scope, getNotifications } = fakeScope(CHROME);
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        {
          title: 'Hi',
          body: 'There',
          tag: 'ii-notification:aaaaa-aa:5',
          data: { canisterId: 'aaaaa-aa', id: '5' },
          close,
        },
      ]);
      const event = push({ inbox_notification_id: 3 });

      const payload = await fetchPushNotificationPayload(
        source(async () => inbox),
        event,
        scope,
      );
      await Promise.all(event.held);

      expect(payload.options.data.dismissed).toBe(true);
      expect(close).toHaveBeenCalled();
      expect(received).not.toHaveBeenCalled();
      removeOf(remove, 3);
    });

    it("shows a dismissed notification again, quietly, in Apple's WebKit, which wants a notification for every push", async () => {
      const { inbox, received } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [true] },
      ]);
      const { scope, getNotifications } = fakeScope(SAFARI);
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        { title: 'Hi', body: 'There', tag: 'ii-notification:aaaaa-aa:5', close },
      ]);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(close).toHaveBeenCalled();
      expect(notification.title).toBe('Hi');
      expect(notification.options).toMatchObject({
        body: 'There',
        tag: 'ii-notification:aaaaa-aa:5',
        silent: true,
        data: { dismissed: false },
      });
      expect(received).not.toHaveBeenCalled();
    });

    it('reads a dismissal from a canister that answers it as a plain bool', async () => {
      const { inbox } = fakeApp([]);
      const { scope } = fakeScope(CHROME);
      const content = vi.fn(async () => {
        const [factory] = vi.mocked(Actor.createActor).mock.calls[0];
        const service = factory({ IDL }) as IDL.ServiceClass;
        const [, query] = service._fields.find(
          ([name]) => name === '_internet_identity_notification_content',
        ) as [string, IDL.FuncClass];
        const reply = IDL.encode(
          [
            IDL.Opt(
              IDL.Record({
                title: IDL.Text,
                body: IDL.Text,
                url: IDL.Opt(IDL.Text),
                dismissed: IDL.Bool,
              }),
            ),
          ],
          [[{ title: 'Hi', body: 'There', url: [], dismissed: true }]],
        );
        return IDL.decode(query.retTypes, reply)[0];
      });
      vi.mocked(Actor.createActor).mockReturnValue({
        _internet_identity_notification_content: content,
        _internet_identity_notification_received: vi.fn(async () => undefined),
      } as never);

      const payload = await fetchPushNotificationPayload(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(payload.options.data.dismissed).toBe(true);
    });

    it('shows a live notification and reports it received while a window of the app has focus', async () => {
      const { inbox, received, remove } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope } = fakeScope(CHROME);
      const matchAll = vi.fn(async () => [{ focused: true, visibilityState: 'visible' }]);
      const inView = { ...scope, clients: { matchAll } };

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        inView,
      );
      await notification.settled();

      expect(notification.options.data.dismissed).toBe(false);
      expect(matchAll).not.toHaveBeenCalled();
      expect(received).toHaveBeenCalledWith(BigInt(5));
      removeOf(remove, 3);
    });

    it('reports it received and clears the entry as it resolves, under waitUntil', async () => {
      const { inbox, received, remove } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope } = fakeScope();

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(received).toHaveBeenCalledTimes(1);
      expect(received).toHaveBeenCalledWith(BigInt(5));
      expect(remove).toHaveBeenCalledTimes(1);
      removeOf(remove, 3);
    });

    it('closes a copy of the same notification already on screen before answering it, since iOS ignores the tag', async () => {
      const { inbox } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope, getNotifications } = fakeScope(SAFARI);
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        { title: 'Hi', body: 'There', tag: 'ii-notification:aaaaa-aa:5', close },
      ]);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(close).toHaveBeenCalled();
      expect(notification.options).not.toHaveProperty('renotify');
    });

    it('replaces a copy of the same notification in place where the tag is honoured, and renotifies', async () => {
      const { inbox } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope, getNotifications } = fakeScope(CHROME);
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        {
          title: 'Hi',
          body: 'There',
          tag: 'ii-notification:aaaaa-aa:5',
          data: { canisterId: 'aaaaa-aa', id: '5' },
          close,
        },
      ]);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(close).not.toHaveBeenCalled();
      expect(notification.options).toMatchObject({
        tag: 'ii-notification:aaaaa-aa:5',
        renotify: true,
      });
    });

    it('answers the generic notification, and clears the entry as rejected, where the canister rejects the call', async () => {
      const { inbox, remove } = fakeApp([]);
      const { scope } = fakeScope();
      vi.mocked(Actor.createActor).mockReturnValue({
        _internet_identity_notification_content: vi.fn(async () => {
          throw Object.create(RejectError.prototype);
        }),
      } as never);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(notification).toMatchObject(GENERIC);
      removeOf(remove, 3, [{ PayloadRejected: null }]);
    });

    it('closes the copy of an expired notification, shows nothing, and clears the entry without a reason', async () => {
      const { inbox, remove } = fakeApp([]);
      const { scope, getNotifications } = fakeScope();
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        { title: 'Hi', body: 'There', tag: 'ii-notification:aaaaa-aa:5', close },
      ]);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(close).toHaveBeenCalled();
      expect(notification).toMatchObject(GENERIC);
      expect(notification.options.data.dismissed).toBe(true);
      removeOf(remove, 3);
    });

    it("closes the copy of an expired notification in Apple's WebKit, and answers the generic notification in its place", async () => {
      const { inbox, remove } = fakeApp([]);
      const { scope, getNotifications } = fakeScope(SAFARI);
      const close = vi.fn();
      getNotifications.mockResolvedValue([
        { title: 'Hi', body: 'There', tag: 'ii-notification:aaaaa-aa:5', close },
      ]);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(close).toHaveBeenCalled();
      expect(notification).toMatchObject(GENERIC);
      expect(notification.options.data.dismissed).toBe(false);
      expect(notification.options).not.toHaveProperty('silent');
      removeOf(remove, 3);
    });

    it("answers the generic notification for an expired one in Apple's WebKit where nothing is on screen", async () => {
      const { inbox } = fakeApp([]);
      const { scope } = fakeScope(SAFARI);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );

      expect(notification).toMatchObject(GENERIC);
      expect(notification.options.data.dismissed).toBe(false);
    });

    it('never shows an answer that arrives after the deadline, and clears it as unreachable', async () => {
      vi.useFakeTimers();
      const { inbox, received, remove } = fakeApp([
        { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
      ]);
      const { scope } = fakeScope();
      let release: () => void = () => undefined;

      const fetching = fetchAndSettle(
        source(
          () =>
            new Promise<PwaNotifications>((resolve) => {
              release = () => resolve(inbox);
            }),
        ),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await vi.advanceTimersByTimeAsync(8_000);
      const notification = await fetching;
      const acknowledging = notification.settled();
      release();
      await acknowledging;

      expect(notification).toMatchObject(GENERIC);
      expect(received).not.toHaveBeenCalled();
      removeOf(remove, 3, [{ PayloadUnreachable: null }]);
    });

    it('answers the generic notification, and clears the entry as unreachable, where the canister cannot be reached', async () => {
      const { inbox, remove } = fakeApp([]);
      const { scope } = fakeScope();
      vi.mocked(Actor.createActor).mockReturnValue({
        _internet_identity_notification_content: vi.fn(async () => {
          throw new Error('unreachable');
        }),
      } as never);

      const notification = await fetchAndSettle(
        source(async () => inbox),
        push({ inbox_notification_id: 3 }),
        scope,
      );
      await notification.settled();

      expect(notification).toMatchObject(GENERIC);
      removeOf(remove, 3, [{ PayloadUnreachable: null }]);
    });

    describe("two successive pushes in Apple's WebKit, with the first still on screen", () => {
      /** Shows a first push of the app's notification 5, and leaves its copy on screen for the next. */
      const showFirst = async () => {
        const { inbox } = fakeApp([
          { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] },
        ]);
        const { scope, getNotifications } = fakeScope(SAFARI);
        const first = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await first.settled();
        const copy = {
          title: first.title,
          body: first.options.body ?? '',
          tag: first.options.tag ?? '',
          data: first.options.data,
          close: vi.fn(),
        };
        getNotifications.mockResolvedValue([copy]);
        return { scope, copy, getNotifications };
      };

      const FIRST_AGAIN = {
        title: 'Hi',
        options: {
          body: 'There',
          tag: 'ii-notification:aaaaa-aa:5',
          data: { canisterId: 'aaaaa-aa', id: '5', dismissed: false },
          silent: true,
          actions: [],
        },
      };

      it('shows the first again, quietly, in its place where the second times out', async () => {
        const { scope, copy } = await showFirst();
        vi.useFakeTimers();

        const fetching = fetchPushNotificationPayload(
          source(() => new Promise<PwaNotifications>(() => undefined)),
          push({ inbox_notification_id: 4 }),
          scope,
        );
        await vi.advanceTimersByTimeAsync(8_000);
        const second = await fetching;

        expect(second).toEqual(FIRST_AGAIN);
        expect(copy.close).toHaveBeenCalledTimes(1);
      });

      it('shows the first again with the icon, actions and other display fields the app showed it with', async () => {
        const { scope, copy, getNotifications } = await showFirst();
        const shownByTheApp = {
          ...copy,
          icon: 'https://app.example.com/icon.png',
          badge: 'https://app.example.com/badge.png',
          image: '',
          dir: 'ltr' as const,
          lang: '',
          requireInteraction: true,
          actions: [{ action: 'reply', title: 'Reply' }],
        };
        getNotifications.mockResolvedValue([shownByTheApp]);

        const second = await fetchAndSettle(
          source(async () => over(fakeService({}))),
          push({ inbox_notification_id: 4 }),
          scope,
        );
        await second.settled();

        expect({ title: second.title, options: second.options }).toEqual({
          title: 'Hi',
          options: {
            ...FIRST_AGAIN.options,
            icon: 'https://app.example.com/icon.png',
            badge: 'https://app.example.com/badge.png',
            dir: 'ltr',
            requireInteraction: true,
            actions: [{ action: 'reply', title: 'Reply' }],
          },
        });
        expect(shownByTheApp.close).toHaveBeenCalledTimes(1);
      });

      it('shows the first again, quietly, in its place where the second is gone', async () => {
        const { scope, copy } = await showFirst();

        const second = await fetchAndSettle(
          source(async () => over(fakeService({}))),
          push({ inbox_notification_id: 4 }),
          scope,
        );
        await second.settled();

        expect({ title: second.title, options: second.options }).toEqual(FIRST_AGAIN);
        expect(copy.close).toHaveBeenCalledTimes(1);
      });
    });

    describe('closing what the app dismissed since', () => {
      const LIVE = { title: 'Hi', body: ['There'], url: [], metadata: [], dismissed: [] };

      /** The app answers `answers[id]` for each id, and live for any other, such as the push's own (5). */
      function fakeAppAnswering(answers: Record<string, () => Promise<unknown[]>>) {
        const { inbox, remove } = fakeApp([]);
        const content = vi.fn(async (id: bigint) => {
          const answer = answers[id.toString()];
          return answer === undefined ? [LIVE] : answer();
        });
        vi.mocked(Actor.createActor).mockReturnValue({
          _internet_identity_notification_content: content,
          _internet_identity_notification_received: vi.fn(async () => undefined),
        } as never);
        return { inbox, remove, content };
      }

      const onScreen = (id: string) => ({
        title: `Message ${id}`,
        body: '',
        tag: `ii-notification:aaaaa-aa:${id}`,
        data: { canisterId: 'aaaaa-aa', id, dismissed: false },
        close: vi.fn(),
      });

      it('closes the ones the app dismissed or that expired, and keeps the live ones and any of its own', async () => {
        const { inbox } = fakeAppAnswering({
          '6': async () => [{ ...LIVE, dismissed: [true] }],
          '7': async () => [],
          '8': async () => [LIVE],
        });
        const { scope, getNotifications } = fakeScope(CHROME);
        const dismissed = onScreen('6');
        const expired = onScreen('7');
        const live = onScreen('8');
        const appsOwn = {
          title: 'Chat',
          body: '',
          tag: 'chat',
          data: { thread: '1' },
          close: vi.fn(),
        };
        getNotifications.mockResolvedValue([dismissed, expired, live, appsOwn]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(dismissed.close).toHaveBeenCalled();
        expect(expired.close).toHaveBeenCalled();
        expect(live.close).not.toHaveBeenCalled();
        expect(appsOwn.close).not.toHaveBeenCalled();
        expect(notification.title).toBe('Hi');
      });

      it('leaves alone a notification under a tag of its own, whatever its data', async () => {
        const { inbox, content } = fakeAppAnswering({ '6': async () => [] });
        const { scope, getNotifications } = fakeScope(CHROME);
        const appsOwn = {
          title: 'Invoice',
          body: '',
          tag: 'invoice-reminder',
          data: { canisterId: 'aaaaa-aa', id: '6' },
          close: vi.fn(),
        };
        getNotifications.mockResolvedValue([appsOwn]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(appsOwn.close).not.toHaveBeenCalled();
        expect(content).not.toHaveBeenCalledWith(BigInt(6));
      });

      it("shows the most recent copy again, quietly, in Apple's WebKit where every one is gone and the push has nothing of its own", async () => {
        const { inbox } = fakeAppAnswering({
          '5': async () => [],
          '6': async () => [{ ...LIVE, dismissed: [true] }],
          '7': async () => [],
        });
        const { scope, getNotifications } = fakeScope(SAFARI);
        const older = onScreen('6');
        const own = onScreen('5');
        const newest = onScreen('7');
        getNotifications.mockResolvedValue([older, own, newest]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(older.close).toHaveBeenCalled();
        expect(own.close).toHaveBeenCalled();
        expect(newest.close).toHaveBeenCalledTimes(1);
        expect({ title: notification.title, options: notification.options }).toEqual({
          title: 'Message 7',
          options: {
            tag: 'ii-notification:aaaaa-aa:7',
            data: { canisterId: 'aaaaa-aa', id: '7', dismissed: false },
            silent: true,
            actions: [],
          },
        });
      });

      it("shows the last copy again, quietly, in Apple's WebKit, and an answer that arrives later finds it gone", async () => {
        let answer: (content: unknown[]) => void = () => undefined;
        const { inbox } = fakeAppAnswering({
          '5': async () => [],
          '6': () =>
            new Promise<unknown[]>((resolve) => {
              answer = resolve;
            }),
        });
        const { scope, getNotifications } = fakeScope(SAFARI);
        const own = onScreen('5');
        const slow = onScreen('6');
        getNotifications.mockResolvedValue([own, slow]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        expect(own.close).toHaveBeenCalled();
        expect(slow.close).toHaveBeenCalledTimes(1);
        expect(notification.title).toBe('Message 6');
        expect(notification.options).toMatchObject({ silent: true, data: { dismissed: false } });

        answer([]);
        await notification.settled();
        expect(slow.close).toHaveBeenCalledTimes(1);
      });

      it("closes every gone copy in Apple's WebKit where the push shows its own", async () => {
        const { inbox } = fakeAppAnswering({ '6': async () => [] });
        const { scope, getNotifications } = fakeScope(SAFARI);
        const expired = onScreen('6');
        getNotifications.mockResolvedValue([expired]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(expired.close).toHaveBeenCalled();
        expect(notification.title).toBe('Hi');
      });

      it('closes nothing the app could not be asked about', async () => {
        const { inbox } = fakeAppAnswering({
          '6': async () => {
            throw new Error('unreachable');
          },
        });
        const { scope, getNotifications } = fakeScope(CHROME);
        const unanswered = onScreen('6');
        getNotifications.mockResolvedValue([unanswered]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(unanswered.close).not.toHaveBeenCalled();
        expect(notification.title).toBe('Hi');
      });

      it('reads what is on screen once, before the notification is shown, and never after', async () => {
        const { inbox } = fakeAppAnswering({ '6': async () => [] });
        const { scope, getNotifications } = fakeScope(CHROME);
        const expired = onScreen('6');
        getNotifications.mockResolvedValue([expired]);
        const showNotification = vi.fn();

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        showNotification(notification.title, notification.options);
        await notification.settled();

        expect(expired.close).toHaveBeenCalled();
        expect(getNotifications).toHaveBeenCalledTimes(1);
        expect(getNotifications.mock.invocationCallOrder[0]).toBeLessThan(
          showNotification.mock.invocationCallOrder[0],
        );
      });

      it('answers without waiting for a slow app, and closes its notification once it answers', async () => {
        let answer: (content: unknown[]) => void = () => undefined;
        const { inbox } = fakeAppAnswering({
          '6': () =>
            new Promise<unknown[]>((resolve) => {
              answer = resolve;
            }),
        });
        const { scope, getNotifications } = fakeScope(CHROME);
        const slow = onScreen('6');
        getNotifications.mockResolvedValue([slow]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        expect(notification.title).toBe('Hi');
        expect(slow.close).not.toHaveBeenCalled();

        answer([]);
        await notification.settled();
        expect(slow.close).toHaveBeenCalled();
      });

      it('answers on time with many notifications of slow apps on screen, asking a few at once and none past the deadline', async () => {
        vi.useFakeTimers();
        const pending: ((content: unknown[]) => void)[] = [];
        const ids = Array.from({ length: 20 }, (_, index) => String(10 + index));
        const { inbox, content } = fakeAppAnswering(
          Object.fromEntries(
            ids.map((id) => [
              id,
              () =>
                new Promise<unknown[]>((resolve) => {
                  pending.push(resolve);
                }),
            ]),
          ),
        );
        const { scope, getNotifications } = fakeScope(CHROME);
        const copies = ids.map(onScreen);
        getNotifications.mockResolvedValue(copies);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        expect(notification.title).toBe('Hi');
        expect(notification.options.data.dismissed).toBe(false);
        // The push's own, and four of the twenty on screen.
        expect(content).toHaveBeenCalledTimes(5);

        await vi.advanceTimersByTimeAsync(2_000);
        for (const answer of pending) answer([]);
        await notification.settled();
        expect(content).toHaveBeenCalledTimes(5);
        expect(copies.filter((copy) => copy.close.mock.calls.length > 0)).toHaveLength(4);
      });

      it("shows a dismissed notification again, quietly, in Apple's WebKit even where another of the app's is left on screen", async () => {
        const { inbox } = fakeAppAnswering({
          '5': async () => [{ ...LIVE, dismissed: [true] }],
        });
        const { scope, getNotifications } = fakeScope(SAFARI);
        const own = onScreen('5');
        const live = onScreen('6');
        getNotifications.mockResolvedValue([own, live]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        await notification.settled();

        expect(own.close).toHaveBeenCalled();
        expect(live.close).not.toHaveBeenCalled();
        expect(notification.options).toMatchObject({ silent: true, data: { dismissed: false } });
      });

      it('decides on the pushed notification without an answer that arrives later, which still closes its own', async () => {
        let answer: (content: unknown[]) => void = () => undefined;
        const { inbox } = fakeAppAnswering({
          '5': async () => [{ ...LIVE, dismissed: [true] }],
          '6': () =>
            new Promise<unknown[]>((resolve) => {
              answer = resolve;
            }),
        });
        const { scope, getNotifications } = fakeScope(CHROME);
        const slow = onScreen('6');
        getNotifications.mockResolvedValue([slow]);

        const notification = await fetchAndSettle(
          source(async () => inbox),
          push({ inbox_notification_id: 3 }),
          scope,
        );
        expect(notification.options.data.dismissed).toBe(true);

        answer([]);
        await notification.settled();
        expect(slow.close).toHaveBeenCalled();
        expect(notification.options.data.dismissed).toBe(true);
      });
    });
  });
});

describe('fetchPushNotificationPayload and waitUntil', () => {
  it("holds the late answer's clear under the event's waitUntil, past resolving", async () => {
    vi.useFakeTimers();
    const { scope } = fakeScope();
    let release: (inbox: PwaNotifications) => void = () => undefined;
    const remove = vi.fn(async () => ({ Ok: {} }));
    const event = push({ inbox_notification_id: 3 });

    const fetching = fetchPushNotificationPayload(
      source(
        () =>
          new Promise<PwaNotifications>((resolve) => {
            release = resolve;
          }),
      ),
      event,
      scope,
    );
    await vi.advanceTimersByTimeAsync(8_000);
    await expect(fetching).resolves.toMatchObject(GENERIC);

    expect(event.held).toHaveLength(1);
    let settled = false;
    void Promise.all(event.held).then(() => {
      settled = true;
    });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(settled).toBe(false);
    release(over(fakeService({ app_remove_pwa_notification: remove })));
    await Promise.all(event.held);
    removeOf(remove, 3);
  });

  it('asks the event to wait for nothing where there is nothing to report', async () => {
    const { scope } = fakeScope();
    const event = push({ something: 'else' });

    await fetchPushNotificationPayload(
      source(async () => over(fakeService({}))),
      event,
      scope,
    );

    expect(event.held).toHaveLength(0);
  });
});

describe('AuthClient fetchNotificationPayload', () => {
  it('rejects with SessionGoneError where this origin holds no session', async () => {
    const client = new AuthClient({ disableBrowserActivity: true });

    await expect(
      client.fetchNotificationPayload(push({ inbox_notification_id: 3 })),
    ).rejects.toThrow(SessionGoneError);
  });

  it('resolves to the generic notification for a push that names no entry, session or not', async () => {
    vi.stubGlobal('location', { origin: 'https://app.example.com' });
    try {
      const client = new AuthClient({ disableBrowserActivity: true });

      await expect(client.fetchNotificationPayload(push({}))).resolves.toMatchObject(GENERIC);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});

describe('markPushNotificationOpened', () => {
  const click = (data: unknown) => ({ notification: { data } });

  function fakeApp() {
    const opened = vi.fn(async () => undefined);
    vi.spyOn(HttpAgent, 'create').mockResolvedValue({} as HttpAgent);
    const createActor = vi
      .spyOn(Actor, 'createActor')
      .mockReturnValue({ _internet_identity_notification_opened: opened } as never);
    return { opened, createActor };
  }

  const noInbox = async (): Promise<PwaNotifications> => {
    throw new Error('not read for a click');
  };

  it("reports a click on the app's notification to its canister", async () => {
    const { opened, createActor } = fakeApp();

    await markPushNotificationOpened(
      source(noInbox),
      click({ canisterId: 'aaaaa-aa', id: '5', url: 'https://app.example.com/x' }),
    );

    expect(createActor).toHaveBeenCalledWith(
      expect.anything(),
      expect.objectContaining({ canisterId: Principal.fromText('aaaaa-aa') }),
    );
    expect(opened).toHaveBeenCalledWith(BigInt(5));
  });

  it.each([
    ['no data', null],
    ['the generic notification', undefined],
    ['data of its own', { action: 'reply' }],
    ['a canister that is not a principal', { canisterId: 'not a principal', id: '5' }],
    ['an id that is not a decimal number', { canisterId: 'aaaaa-aa', id: '0x5' }],
    ['an id that is not text', { canisterId: 'aaaaa-aa', id: 5 }],
  ])('ignores a click on a notification with %s', async (_, data) => {
    const { createActor } = fakeApp();

    await expect(markPushNotificationOpened(source(noInbox), click(data))).resolves.toBeUndefined();
    expect(createActor).not.toHaveBeenCalled();
  });

  it('drops a report the canister fails', async () => {
    const { opened } = fakeApp();
    opened.mockRejectedValue(new Error('unreachable'));

    await expect(
      markPushNotificationOpened(source(noInbox), click({ canisterId: 'aaaaa-aa', id: '5' })),
    ).resolves.toBeUndefined();
  });

  it('rejects with SessionGoneError where no session is held', async () => {
    fakeApp();

    await expect(
      markPushNotificationOpened(
        {
          ...source(noInbox),
          identity: async () => {
            throw new SessionGoneError();
          },
        },
        click({ canisterId: 'aaaaa-aa', id: '5' }),
      ),
    ).rejects.toThrow(SessionGoneError);
  });
});

describe('AuthClient markNotificationOpened', () => {
  it("rejects with SessionGoneError for the app's notification where this origin holds no session", async () => {
    const client = new AuthClient({ disableBrowserActivity: true });

    await expect(
      client.markNotificationOpened({
        notification: { data: { canisterId: 'aaaaa-aa', id: '5' } },
      }),
    ).rejects.toThrow(SessionGoneError);
  });

  it('ignores a click on any other notification, session or not', async () => {
    const client = new AuthClient({ disableBrowserActivity: true });

    await expect(
      client.markNotificationOpened({ notification: { data: { url: '/x' } } }),
    ).resolves.toBeUndefined();
  });
});
