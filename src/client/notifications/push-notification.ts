import { Actor, HttpAgent, type Identity, RejectError } from '@icp-sdk/core/agent';
import { IDL } from '@icp-sdk/core/candid';
import { Principal } from '@icp-sdk/core/principal';
import { SessionGoneError } from '../session/app-delegation-source.js';
import type { NotificationConsentOptions } from './notification-consent.js';
import type { NotShownReason, PwaNotifications } from './pwa-notifications.js';

/** How long resolving a push may take before the generic notification is answered instead. */
const DISPLAY_DEADLINE_MS = 8_000;

/**
 * How long the sweep of what is on screen goes on starting calls. A call already
 * started still closes its notification when it answers.
 */
const SWEEP_DEADLINE_MS = 2_000;

/** How many calls the sweep makes at once, so a screen full of notifications cannot crowd out the push's own. */
const SWEEP_CONCURRENCY = 4;

/** What every notification tag answered here starts with. */
const TAG_PREFIX = 'ii-notification';

/** The tag of the notification answered where the app's own cannot be. */
const GENERIC_TAG = TAG_PREFIX;

/** The tag of Internet Identity's probe notification, so a later probe replaces an earlier one. */
const PROBE_TAG = `${TAG_PREFIX}:probe`;

/** The part of a service worker's `push` event {@link AuthClient.fetchNotificationPayload} reads. */
export interface NotificationPushEvent {
  readonly data: { json(): unknown } | null;
  /** Keeps the service worker alive until `work` settles. */
  waitUntil(work: Promise<unknown>): void;
}

/**
 * One value of a notification's metadata, as the app's canister attached it:
 * text as a string, a natural number or integer as a bigint, a blob as bytes,
 * an array as an array and a map as an object.
 */
export type NotificationMetadataValue =
  | string
  | bigint
  | Uint8Array
  | NotificationMetadataValue[]
  | { [key: string]: NotificationMetadataValue };

/**
 * What the app's canister sent for a notification, carried in the options'
 * `data` for the app's own `notificationclick` handler.
 */
export interface PushNotificationData {
  /** The app's canister, as text. */
  canisterId: string;
  /** The notification's id at that canister, as text. */
  id: string;
  /** Where a click should go, where the canister named a URL on this origin. */
  url?: string;
  /**
   * App-defined data the canister attached as an ICRC-3 map, for the app's own
   * service worker: each key of the map is a key of this object.
   */
  metadata?: { [key: string]: NotificationMetadataValue };
  /**
   * Whether the app dismissed it or it expired, so nothing is shown. `true`
   * only where the browser allows a push that shows nothing, so never in Apple's
   * WebKit, which revokes the subscription after a few pushes that show nothing.
   */
  dismissed: boolean;
}

/** What to show for one push. */
export interface NotificationPayload {
  title: string;
  /**
   * Spread into `showNotification`'s options before the app's own. `actions`
   * is empty, which keeps Chrome on Android from adding its own button to
   * turn the site's notifications off; an app's own actions replace it. A
   * notification shown again from the screen keeps the icon, badge, image,
   * direction, language, `requireInteraction` and actions it was shown with.
   */
  options: NotificationOptions & {
    renotify?: boolean;
    image?: string;
    actions?: NotificationAction[];
  };
}

/** A button on a notification, as `showNotification` takes it and a notification on screen lists it. */
export interface NotificationAction {
  action: string;
  title: string;
  icon?: string;
}

/** The part of a service worker's `notificationclick` event {@link AuthClient.markNotificationOpened} reads. */
export interface NotificationClickEvent {
  readonly notification: { readonly data: unknown };
}

/** What {@link fetchPushNotificationPayload} reads the session and the app's canister through. */
export interface PushNotificationSource {
  /** The inbox calls, as the session this origin holds. */
  inbox(): Promise<PwaNotifications>;
  /** The identity the app's canister is called as. */
  identity(): Promise<Identity>;
  /** Options for the agent calling the app's canister. */
  agentOptions: NotificationConsentOptions['agentOptions'];
}

/** The parts of the service worker's global scope a fetch reads. */
export interface PushNotificationScope {
  readonly location: { readonly origin: string };
  /** Absent where the browser is not known, which is treated as one honouring the tag. */
  readonly navigator?: { readonly userAgent: string };
  /** Absent outside a service worker, where nothing on screen can be closed. */
  readonly registration?: {
    getNotifications(): Promise<
      {
        readonly title: string;
        /** Empty where the notification has no body. */
        readonly body: string;
        readonly tag: string;
        readonly data?: unknown;
        /** Empty where the notification has none; likewise `badge` and `image`. */
        readonly icon?: string;
        readonly badge?: string;
        readonly image?: string;
        readonly dir?: NotificationDirection;
        /** Empty where the notification names no language. */
        readonly lang?: string;
        readonly requireInteraction?: boolean;
        readonly actions?: readonly NotificationAction[];
        close(): void;
      }[]
    >;
  };
}

/** An ICRC-3 value, as candid decodes it. */
type Value =
  | { Blob: Uint8Array }
  | { Text: string }
  | { Nat: bigint }
  | { Int: bigint }
  | { Array: Value[] }
  | { Map: [string, Value][] };

/** A notification's text, as the app's canister answers for it. */
interface NotificationContent {
  title: string;
  /** Absent where the app shows only a title. */
  body: [] | [string];
  url: [] | [string];
  metadata: [] | [[string, Value][]];
  /** Absent from a canister on a library that predates dismissals it keeps. */
  dismissed: [] | [boolean];
}

/** The calls made on the app's canister. */
interface AppNotificationService {
  _internet_identity_notification_content(id: bigint): Promise<[] | [NotificationContent]>;
  _internet_identity_notification_received(id: bigint): Promise<void>;
  _internet_identity_notification_opened(id: bigint): Promise<void>;
}

/** The identity-notification library's endpoints on the app's canister. */
const appIdlFactory: IDL.InterfaceFactory = () => {
  const Value = IDL.Rec();
  Value.fill(
    IDL.Variant({
      Blob: IDL.Vec(IDL.Nat8),
      Text: IDL.Text,
      Nat: IDL.Nat,
      Int: IDL.Int,
      Array: IDL.Vec(Value),
      Map: IDL.Vec(IDL.Tuple(IDL.Text, Value)),
    }),
  );
  return IDL.Service({
    _internet_identity_notification_content: IDL.Func(
      [IDL.Nat64],
      [
        IDL.Opt(
          IDL.Record({
            title: IDL.Text,
            body: IDL.Opt(IDL.Text),
            url: IDL.Opt(IDL.Text),
            metadata: IDL.Opt(IDL.Vec(IDL.Tuple(IDL.Text, Value))),
            dismissed: IDL.Opt(IDL.Bool),
          }),
        ),
      ],
      ['query'],
    ),
    _internet_identity_notification_received: IDL.Func([IDL.Nat64], [], []),
    _internet_identity_notification_opened: IDL.Func([IDL.Nat64], [], []),
  });
};

const metadataOf = (entries: [string, Value][]): { [key: string]: NotificationMetadataValue } =>
  Object.fromEntries(entries.map(([key, value]) => [key, metadataValueOf(value)]));

const metadataValueOf = (value: Value): NotificationMetadataValue => {
  if ('Text' in value) return value.Text;
  if ('Nat' in value) return value.Nat;
  if ('Int' in value) return value.Int;
  if ('Blob' in value) return value.Blob;
  if ('Array' in value) return value.Array.map(metadataValueOf);
  return metadataOf(value.Map);
};

const appActor = async (
  source: PushNotificationSource,
  canisterId: Principal,
): Promise<AppNotificationService> =>
  Actor.createActor<AppNotificationService>(appIdlFactory, {
    agent: await HttpAgent.create({
      ...source.agentOptions,
      identity: await source.identity(),
    }),
    canisterId,
  });

/** The app's notification a notification's data names, or `undefined` where the data is not one this library put there. */
const appNotificationOf = (data: unknown): { canisterId: Principal; id: bigint } | undefined => {
  if (data === null || typeof data !== 'object') return undefined;
  const { canisterId, id } = data as Record<string, unknown>;
  if (typeof canisterId !== 'string' || typeof id !== 'string' || !/^\d+$/.test(id)) {
    return undefined;
  }
  try {
    return { canisterId: Principal.fromText(canisterId), id: BigInt(id) };
  } catch {
    return undefined;
  }
};

/** `work`'s result, or `undefined` where it takes longer than `deadlineMs`. */
const withinDeadline = async <T>(work: Promise<T>, deadlineMs: number): Promise<T | undefined> => {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<undefined>((resolve) => {
        timer = setTimeout(() => resolve(undefined), deadlineMs);
      }),
    ]);
  } finally {
    clearTimeout(timer);
  }
};

/** The inbox entry a wake-up names, or `undefined` where its payload is not one. */
const inboxNotificationIdOf = (data: NotificationPushEvent['data']): bigint | undefined => {
  try {
    const payload: unknown = data?.json();
    if (payload === null || typeof payload !== 'object') return undefined;
    const { inbox_notification_id } = payload as Record<string, unknown>;
    if (typeof inbox_notification_id !== 'number' || !Number.isSafeInteger(inbox_notification_id)) {
      return undefined;
    }
    return BigInt(inbox_notification_id);
  } catch {
    return undefined;
  }
};

const tagOf = (canisterId: Principal, id: bigint): string =>
  `${TAG_PREFIX}:${canisterId.toText()}:${id}`;

/**
 * Whether showing a notification replaces the one on screen under the same tag.
 * Apple's WebKit (iOS, Safari) ignores the tag, so there the old one is closed by
 * hand first; elsewhere it is replaced in place, which is renotified so it alerts.
 */
const replacesByTag = (scope: PushNotificationScope): boolean => {
  const userAgent = scope.navigator?.userAgent ?? '';
  const isAppleWebKit =
    userAgent.includes('AppleWebKit') && !/Chrome|Chromium|Android|Edg\//.test(userAgent);
  return !isAppleWebKit;
};

/** The options a notification is shown with, so it replaces one under the same tag and alerts. */
const replacing = (
  scope: PushNotificationScope,
  options: NotificationOptions,
): NotificationPayload['options'] =>
  replacesByTag(scope) ? { ...options, renotify: true } : options;

/** The payload with its data's `dismissed` set. */
const marked = (payload: NotificationPayload, dismissed: boolean): NotificationPayload => ({
  title: payload.title,
  options: { ...payload.options, data: { ...payload.options.data, dismissed } },
});

/** A notification on screen, as the registration lists it. */
type OnScreen = Awaited<
  ReturnType<NonNullable<PushNotificationScope['registration']>['getNotifications']>
>[number];

/**
 * The app's notification one on screen names, where it carries this library's
 * own tag for it. An app's notification with data of the same shape under a tag
 * of its own is not one of these.
 */
const sweptOf = (one: OnScreen): { canisterId: Principal; id: bigint } | undefined => {
  const notification = appNotificationOf(one.data);
  if (notification === undefined) return undefined;
  return one.tag === tagOf(notification.canisterId, notification.id) ? notification : undefined;
};

/** What happens to the copies on screen once the push is decided. */
interface Decision {
  /** The push's own tag, where the app answered for it. */
  pushTag: string | undefined;
  /** Whether copies under the push's own tag are closed. */
  closesOwn: boolean;
  /** The copy the push shows again in its place, which is closed with the rest. */
  reshown?: OnScreen;
}

/**
 * Asks the app about each of its notifications on screen, since a dismissal
 * reaches a device only with its next wake-up. Only the app's own answer marks
 * one gone: one that could not be asked has said nothing about what is on screen.
 * Nothing is closed until `decide` says what happens to the push's own copies;
 * an answer that arrives after that closes its notification then.
 */
const askAboutOnScreen = (source: PushNotificationSource, onScreen: readonly OnScreen[]) => {
  const gone = new Set<OnScreen>();
  const open = new Set(onScreen);
  let decided: Decision | undefined;
  let isPastDeadline = false;

  const close = (one: OnScreen): void => {
    if (!open.has(one)) return;
    open.delete(one);
    one.close();
  };

  const ask = async (one: OnScreen): Promise<void> => {
    const notification = sweptOf(one);
    if (notification === undefined) return;
    try {
      const app = await appActor(source, notification.canisterId);
      const [content] = await app._internet_identity_notification_content(notification.id);
      if (content !== undefined && content.dismissed[0] !== true) return;
    } catch {
      return;
    }
    if (decided === undefined) gone.add(one);
    else if (one.tag !== decided.pushTag) close(one);
  };

  const queue = onScreen.filter((one) => sweptOf(one) !== undefined);
  let settled = queue.length === 0;
  const askInTurn = async (): Promise<void> => {
    while (!isPastDeadline) {
      const one = queue.shift();
      if (one === undefined) return;
      await ask(one);
    }
  };
  const deadline = setTimeout(() => {
    isPastDeadline = true;
  }, SWEEP_DEADLINE_MS);
  const asked = Promise.all(Array.from({ length: SWEEP_CONCURRENCY }, askInTurn)).finally(() => {
    clearTimeout(deadline);
    settled = true;
  });

  return {
    asked,
    isSettled: () => settled,
    /** Whether the app has answered by now that `one` is dismissed or expired. */
    isKnownGone: (one: OnScreen): boolean => gone.has(one),
    /** Closes what is known gone, the push's own copies as `decision` says, and the copy it shows again. */
    decide: (decision: Decision): void => {
      decided = decision;
      for (const one of onScreen) {
        const isClosed =
          one === decision.reshown ||
          (one.tag === decision.pushTag ? decision.closesOwn : gone.has(one));
        if (isClosed) close(one);
      }
    },
  };
};

/** `url` where it is on this origin, resolved against it. */
const sameOriginUrl = (url: string | undefined, origin: string): string | undefined => {
  if (url === undefined) return undefined;
  try {
    const resolved = new URL(url, origin);
    return resolved.origin === origin ? resolved.href : undefined;
  } catch {
    return undefined;
  }
};

const notShownReasonOf = (error: unknown): NotShownReason =>
  error instanceof RejectError ? { PayloadRejected: null } : { PayloadUnreachable: null };

/** What one wake-up comes to, worked out before anything is shown. */
interface Outcome {
  /** The app's notification, or the generic one where absent. */
  shown?: { title: string; options: NotificationOptions };
  /** The app dismissed it after Internet Identity took it. */
  dismissed?: { title: string; options: NotificationOptions };
  /**
   * The tag of this notification, where the app answered for it. A copy on screen
   * under it is replaced where the notification is live and closed where it is not.
   */
  tag?: string;
  /** Reports the notification received to the app, once it is shown. */
  received?: () => Promise<void>;
  /** Clears the entry at Internet Identity, with why it was not shown where it was not. */
  clear?: (notShown?: NotShownReason) => Promise<void>;
  /** Why the app's notification could not be shown. */
  notShown?: NotShownReason;
}

/**
 * Reads the entry a wake-up names and the app's content for it. Shows nothing,
 * so a result that arrives after the deadline cannot put a second notification
 * on screen.
 */
async function resolvePush(
  source: PushNotificationSource,
  scope: PushNotificationScope,
  inboxNotificationId: bigint | undefined,
): Promise<Outcome> {
  if (inboxNotificationId === undefined) return {};

  // Signed out after the push was sent: nothing is shown, so the caller hears it.
  const inbox = await source.inbox().catch((error: unknown) => {
    if (error instanceof SessionGoneError) throw error;
    return undefined;
  });
  if (inbox === undefined) return {};

  const clear = (notShown?: NotShownReason): Promise<void> =>
    inbox.remove(inboxNotificationId, notShown).catch(() => undefined);

  const found = await inbox.get(inboxNotificationId).catch((error: unknown) => {
    if (error instanceof SessionGoneError) throw error;
    return null;
  });
  const entry = found?.notification;
  // Internet Identity's probe, which is shown and cleared like any other, so the clear answers it.
  if (entry === undefined && found?.event !== undefined && 'NotificationsOn' in found.event) {
    return {
      shown: {
        title: 'All set',
        options: { body: 'Notifications will show up here.', tag: PROBE_TAG },
      },
      tag: PROBE_TAG,
      clear,
    };
  }
  // Unreadable, expired or already taken. Cleared anyway, so an expired entry is
  // counted as one asked for too late.
  if (entry === undefined) return { clear };

  const tag = tagOf(entry.canister_id, entry.id);
  let app: AppNotificationService;
  let content: [] | [NotificationContent];
  try {
    app = await appActor(source, entry.canister_id);
    content = await app._internet_identity_notification_content(entry.id);
  } catch (error) {
    if (error instanceof SessionGoneError) throw error;
    return { clear, notShown: notShownReasonOf(error) };
  }

  const [shown] = content;
  // The app dismissed it or it expired.
  if (shown === undefined) return { tag, clear };

  const data: PushNotificationData = {
    canisterId: entry.canister_id.toText(),
    id: entry.id.toString(),
    url: sameOriginUrl(shown.url[0], scope.location.origin),
    metadata: shown.metadata[0] === undefined ? undefined : metadataOf(shown.metadata[0]),
    dismissed: false,
  };
  const body = shown.body[0] === undefined ? {} : { body: shown.body[0] };
  if (shown.dismissed[0] === true) {
    return {
      dismissed: { title: shown.title, options: { ...body, tag, data, silent: true } },
      tag,
      clear,
    };
  }
  return {
    shown: { title: shown.title, options: { ...body, tag, data } },
    tag,
    received: () => app._internet_identity_notification_received(entry.id).catch(() => undefined),
    clear,
  };
}

/** What to show for one push, and the reporting that follows it. */
interface Fetched {
  payload: NotificationPayload;
  /** Reports it received and clears its entry, or clears a late answer's entry. */
  report?: () => Promise<unknown>;
}

/** What to show for one push, and what happens to the copies on screen. */
type Reconciled = Fetched & Omit<Decision, 'pushTag'>;

const genericPayload = (scope: PushNotificationScope): NotificationPayload => ({
  title: 'New notification',
  options: replacing(scope, { tag: GENERIC_TAG, data: { dismissed: false } }),
});

/** Whether `one` is a notification this library answered: the app's, the generic one or the probe. */
const isAnsweredHere = (one: OnScreen): boolean =>
  sweptOf(one) !== undefined || one.tag === GENERIC_TAG || one.tag === PROBE_TAG;

/** `text` as an option, left out where it is absent or empty, as a notification on screen lists an unset one. */
const textOption = <K extends string>(key: K, text: string | undefined): { [key in K]?: string } =>
  text === undefined || text === '' ? {} : ({ [key]: text } as { [key in K]: string });

/** `one` shown again as it is on screen, under its own tag and data, without alerting. */
const reshowing = (one: OnScreen): NotificationPayload =>
  marked(
    {
      title: one.title,
      options: {
        ...textOption('body', one.body),
        ...textOption('icon', one.icon),
        ...textOption('badge', one.badge),
        ...textOption('image', one.image),
        ...textOption('lang', one.lang),
        ...(one.dir === undefined ? {} : { dir: one.dir }),
        ...(one.requireInteraction === undefined
          ? {}
          : { requireInteraction: one.requireInteraction }),
        ...(one.actions === undefined || one.actions.length === 0
          ? {}
          : { actions: one.actions.map((action) => ({ ...action })) }),
        tag: one.tag,
        data: typeof one.data === 'object' && one.data !== null ? one.data : {},
        silent: true,
      },
    },
    false,
  );

const globalScope = (): PushNotificationScope => globalThis as unknown as PushNotificationScope;

/** `resolving` within the deadline, `undefined` past it, or `null` where it failed. */
const resolvedWithin = (resolving: Promise<Outcome>): Promise<Outcome | undefined | null> =>
  withinDeadline(resolving, DISPLAY_DEADLINE_MS).catch((error: unknown) => {
    if (error instanceof SessionGoneError) throw error;
    return null;
  });

/**
 * One push, reconciled with what is on screen. The pushed notification is
 * resolved under its own deadline while the app's other notifications on screen
 * are asked about, and what to show and close is decided once it resolves, from
 * whichever answers have arrived by then.
 */
async function fetchForPush(
  source: PushNotificationSource,
  event: NotificationPushEvent,
  scope: PushNotificationScope,
): Promise<Fetched> {
  const resolving = resolvePush(source, scope, inboxNotificationIdOf(event.data));
  // The display deadline runs from the start of resolution, and a rejection
  // while the screen is read is observed here and still reaches the await below.
  const resolved = resolvedWithin(resolving);
  resolved.catch(() => undefined);
  // Read once, before anything is shown: on Chrome, reading what is on screen
  // right after `showNotification` drops the new notification from the browser's
  // record, which leaves a banner whose click does nothing.
  const onScreen: readonly OnScreen[] =
    (await scope.registration?.getNotifications().catch(() => undefined)) ?? [];
  const others = askAboutOnScreen(source, onScreen);
  const outcome = await resolved;
  const { closesOwn, reshown, ...fetched } = reconcile(
    scope,
    onScreen,
    others.isKnownGone,
    resolving,
    outcome,
  );
  others.decide({ pushTag: outcome?.tag, closesOwn, reshown });
  // Later answers go on closing under the event's `waitUntil`.
  if (others.isSettled()) return fetched;
  return {
    payload: fetched.payload,
    report: () => Promise.all([others.asked, fetched.report?.()]),
  };
}

function reconcile(
  scope: PushNotificationScope,
  onScreen: readonly OnScreen[],
  isKnownGone: (one: OnScreen) => boolean,
  resolving: Promise<Outcome>,
  outcome: Outcome | undefined | null,
): Reconciled {
  const isAppleWebKit = !replacesByTag(scope);
  // Nothing of the app's to show. Apple's WebKit counts every push during which
  // nothing is shown, whatever is already on screen, and revokes the subscription
  // after a few. There the most recent of this library's notifications that stays
  // on screen is shown again in its own place, quietly, preferring one the app has
  // not answered gone; else the generic notification, quietly where another stays.
  const nothingToShow = (closesOwn: boolean, report?: () => Promise<unknown>): Reconciled => {
    if (!isAppleWebKit) return { payload: genericPayload(scope), report, closesOwn };
    const staying = onScreen.filter((one) => !(closesOwn && one.tag === outcome?.tag));
    const answeredHere = staying.filter(isAnsweredHere);
    const reshown = answeredHere.findLast((one) => !isKnownGone(one)) ?? answeredHere.at(-1);
    if (reshown !== undefined) {
      return { payload: reshowing(reshown), report, closesOwn, reshown };
    }
    const generic = genericPayload(scope);
    const isSilent = staying.some((one) => !isKnownGone(one));
    return {
      payload: isSilent ? { ...generic, options: { ...generic.options, silent: true } } : generic,
      report,
      closesOwn,
    };
  };

  if (outcome === null) return nothingToShow(false);
  if (outcome === undefined) {
    // The late answer is never shown; its entry is cleared as undeliverable.
    return nothingToShow(false, async () => {
      const late = await resolving;
      await late.clear?.(late.shown === undefined ? late.notShown : { PayloadUnreachable: null });
    });
  }

  const { shown, dismissed, tag, received, clear } = outcome;
  if (shown !== undefined) {
    return {
      payload: marked({ title: shown.title, options: replacing(scope, shown.options) }, false),
      report: () => Promise.all([received?.(), clear?.()]),
      // Replaced in place where the tag is honoured; Apple's WebKit ignores it.
      closesOwn: isAppleWebKit,
    };
  }
  // The app could not be asked, or the entry is gone.
  if (tag === undefined) {
    return nothingToShow(false, clear === undefined ? undefined : () => clear(outcome.notShown));
  }

  // Dismissed or expired: its copy goes, and nothing is shown where the browser
  // allows it. Apple's WebKit shows a dismissed one again, quietly.
  if (isAppleWebKit) {
    if (dismissed !== undefined) {
      return { payload: marked(dismissed, false), report: clear, closesOwn: true };
    }
    return nothingToShow(true, clear);
  }
  return {
    payload: marked(dismissed ?? genericPayload(scope), true),
    report: clear,
    closesOwn: true,
  };
}

/**
 * See {@link AuthClient.fetchNotificationPayload}. Reporting the notification
 * received and clearing its entry run under `event.waitUntil`.
 */
export async function fetchPushNotificationPayload(
  source: PushNotificationSource,
  event: NotificationPushEvent,
  scope: PushNotificationScope = globalScope(),
): Promise<NotificationPayload> {
  const { payload, report } = await fetchForPush(source, event, scope);
  if (report !== undefined) {
    const reporting = report().catch((error: unknown) => {
      if (error instanceof SessionGoneError) throw error;
    });
    try {
      event.waitUntil(reporting);
    } catch {
      // The event's lifetime already ended; the report runs for as long as the worker does.
      reporting.catch(() => undefined);
    }
  }
  return { title: payload.title, options: { actions: [], ...payload.options } };
}

/** See {@link AuthClient.markNotificationOpened}. A failed report is dropped. */
export async function markPushNotificationOpened(
  source: PushNotificationSource,
  event: NotificationClickEvent,
): Promise<void> {
  const clicked = appNotificationOf(event.notification.data);
  if (clicked === undefined) return;
  try {
    const app = await appActor(source, clicked.canisterId);
    await app._internet_identity_notification_opened(clicked.id);
  } catch (error) {
    if (error instanceof SessionGoneError) throw error;
  }
}
