/**
 * Where an app declares the origin its principals are derived from: one origin
 * on a single line, served from the app's own origin. Internet Identity reads
 * the same file, so an app that publishes it needs no `derivationOrigin` option.
 */
export const DERIVATION_ORIGIN_PATH = '/.well-known/ii-derivation-origin';

/**
 * How long reading the file may take before it counts as declaring nothing.
 * Requests to the identity provider wait for it.
 */
const READ_TIMEOUT_MILLIS = 3_000;

/**
 * Largest body that can be a declaration. One origin fits with room to spare; a
 * larger body, such as an SPA's `index.html` served at every path, declares
 * nothing.
 */
const MAX_FILE_BYTES = 512;

/**
 * Where the last declaration read is kept, so the next page load can use it
 * without waiting for the file. An empty string means the page declared none.
 */
const CACHE_KEY = 'icp-sdk-auth:declared-derivation-origin';

/**
 * Why reading the file gave no origin. `missing`, `too-large` and
 * `not-an-origin` mean the page declares none; the rest mean the file could not
 * be read.
 */
type ReadFailure =
  | { reason: 'missing' }
  | { reason: 'too-large' }
  | { reason: 'not-an-origin'; body: string }
  | { reason: 'http-error'; status: number }
  | { reason: 'unreachable'; cause: unknown };

/** Reading {@link DERIVATION_ORIGIN_PATH} gave no origin, for {@link ReadFailure}'s reason. */
class DerivationOriginReadError extends Error {
  constructor(readonly failure: ReadFailure) {
    super(`Reading ${DERIVATION_ORIGIN_PATH} gave no origin: ${failure.reason}`);
    this.name = 'DerivationOriginReadError';
  }
}

/**
 * Thrown where a client built with `derivationOriginFile: 'required'` needs the
 * derivation origin and the page declares none: the file at
 * {@link DERIVATION_ORIGIN_PATH} is missing, doesn't hold one origin, or could
 * not be read. The request it was for is not sent. A later sign-in reads the
 * file again.
 */
export class DerivationOriginNotDeclaredError extends Error {
  constructor(options?: ErrorOptions) {
    super(`This page declares no derivation origin at ${DERIVATION_ORIGIN_PATH}`, options);
    this.name = 'DerivationOriginNotDeclaredError';
  }
}

/** The declared derivation origin on this page load, and how it was obtained. */
interface DeclaredDerivationOriginRead {
  promise: Promise<string | undefined>;
  settled: boolean;
  declaredOrigin?: string;
  /** The latest read of the file itself, which rejects when it gave no origin. */
  fileRead: Promise<string>;
  fileReadFailed: boolean;
}

/**
 * The declared derivation origin on this page load, shared by every client on
 * the page so they all agree: the page's origin, and so the file, is the same
 * for all of them. `settled` is true once the value is known, so callers get
 * `declaredOrigin` directly instead of a promise.
 */
let declaredDerivationOriginRead: DeclaredDerivationOriginRead | undefined;

/**
 * The read of the file shared by every caller on this page load, started by
 * the first of them.
 */
const pageRead = (): DeclaredDerivationOriginRead => {
  if (declaredDerivationOriginRead === undefined) {
    const fileRead = readFileAndCache();
    const cached = readCache();
    const read: DeclaredDerivationOriginRead =
      cached === undefined
        ? {
            promise: fileRead.catch(() => undefined),
            settled: false,
            fileRead,
            fileReadFailed: false,
          }
        : {
            promise: Promise.resolve(cached.declaredOrigin),
            settled: true,
            ...cached,
            fileRead,
            fileReadFailed: false,
          };
    void read.promise.then((declaredOrigin) => {
      read.declaredOrigin = declaredOrigin;
      read.settled = true;
    });
    watchFileRead(read);
    declaredDerivationOriginRead = read;
  }
  return declaredDerivationOriginRead;
};

/**
 * Records on `read` whether its file read gave no origin.
 * @param read - The page's read.
 */
const watchFileRead = (read: DeclaredDerivationOriginRead): void => {
  const { fileRead } = read;
  fileRead.catch(() => {
    if (read.fileRead === fileRead) {
      read.fileReadFailed = true;
    }
  });
};

/**
 * The derivation origin this page's origin declares at
 * {@link DERIVATION_ORIGIN_PATH}, known once per page load and shared by every
 * caller: the value itself once known, a promise of it before.
 *
 * Where an earlier page load cached a declaration, this page uses it at once,
 * and the file is read in the background only to refresh the cache for the next
 * page load. Otherwise this page waits for the read. A file that is missing or
 * isn't one origin declares nothing; a read that fails or takes longer than
 * {@link READ_TIMEOUT_MILLIS} declares nothing too, but leaves the cache as it
 * was.
 */
export const readDeclaredDerivationOrigin = ():
  | string
  | undefined
  | Promise<string | undefined> => {
  const read = pageRead();
  return read.settled ? read.declaredOrigin : read.promise;
};

/**
 * The derivation origin this page's origin declares at
 * {@link DERIVATION_ORIGIN_PATH}, where the page has to declare one.
 *
 * A cached declaration is used at once, as {@link readDeclaredDerivationOrigin}
 * does. A cached absence is not: the caller waits for the file. Where the file
 * gives no origin, the promise rejects, and the next call reads the file again.
 * @throws {DerivationOriginNotDeclaredError} Asynchronously, when the file gives
 * no origin.
 */
export const readRequiredDerivationOrigin = (): string | Promise<string> => {
  const read = pageRead();
  if (read.settled && read.declaredOrigin !== undefined) {
    return read.declaredOrigin;
  }
  if (read.fileReadFailed) {
    read.fileRead = readFileAndCache();
    read.fileReadFailed = false;
    watchFileRead(read);
  }
  return read.fileRead.catch((cause: unknown) => {
    throw new DerivationOriginNotDeclaredError({ cause });
  });
};

/**
 * Reads the file and caches what it declares for the next page load.
 * @throws {DerivationOriginReadError} Asynchronously, as {@link readFile} does.
 */
const readFileAndCache = (): Promise<string> => {
  const fileRead = readFile();
  void fileRead.then(writeCache, handleReadFailure);
  return fileRead;
};

/**
 * Falls back to declaring no origin when reading the file fails, which is what a
 * page without the file gets. A page that declares none (missing file, an SPA's
 * `index.html`, a body that isn't one origin) has that cached; an unreadable
 * file leaves the cache as it was. A short body that isn't an origin is most
 * likely a mistyped declaration, so it is reported on the console.
 * @param error - What {@link readFile} threw.
 */
const handleReadFailure = (error: unknown): undefined => {
  const failure: ReadFailure =
    error instanceof DerivationOriginReadError
      ? error.failure
      : { reason: 'unreachable', cause: error };
  switch (failure.reason) {
    case 'missing':
    case 'too-large':
      writeCache(undefined);
      break;
    case 'not-an-origin':
      writeCache(undefined);
      if (!failure.body.trimStart().startsWith('<')) {
        console.warn(
          `@icp-sdk/auth: ignoring ${DERIVATION_ORIGIN_PATH}: it must hold exactly one origin, ` +
            `as the browser serializes it (new URL(value).origin === value), but holds ${JSON.stringify(failure.body.trim())}.`,
        );
      }
      break;
    case 'http-error':
    case 'unreachable':
      break;
  }
  return undefined;
};

/**
 * The declaration an earlier page load cached, or `undefined` when there is
 * none or storage is unavailable.
 */
const readCache = (): { declaredOrigin: string | undefined } | undefined => {
  try {
    const value = globalThis.localStorage?.getItem(CACHE_KEY);
    if (value === null || value === undefined) {
      return undefined;
    }
    return { declaredOrigin: value === '' ? undefined : value };
  } catch {
    return undefined;
  }
};

/**
 * Caches `declaredOrigin` for the next page load; `undefined` caches that the
 * page declares none.
 * @param declaredOrigin - What the file declares.
 */
const writeCache = (declaredOrigin: string | undefined): void => {
  try {
    globalThis.localStorage?.setItem(CACHE_KEY, declaredOrigin ?? '');
  } catch {
    // Without storage every page load reads the file, as on a first visit.
  }
};

/**
 * The origin declared by the file this page's origin serves at
 * {@link DERIVATION_ORIGIN_PATH}.
 * @throws {DerivationOriginReadError} With the reason there is none: a missing
 * file (404 or 410), a body over {@link MAX_FILE_BYTES} or one that isn't an
 * origin, any other failed status, or a request that fails or takes longer than
 * {@link READ_TIMEOUT_MILLIS} (as does a page with no origin).
 */
const readFile = async (): Promise<string> => {
  const origin = globalThis.location?.origin;
  if (origin === undefined) {
    throw new DerivationOriginReadError({ reason: 'unreachable', cause: 'no page origin' });
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), READ_TIMEOUT_MILLIS);
  try {
    let response: Response;
    try {
      response = await fetch(new URL(DERIVATION_ORIGIN_PATH, origin), {
        credentials: 'omit',
        redirect: 'error',
        signal: controller.signal,
      });
    } catch (cause) {
      throw new DerivationOriginReadError({ reason: 'unreachable', cause });
    }
    if (!response.ok) {
      await response.body?.cancel();
      const { status } = response;
      throw new DerivationOriginReadError(
        status === 404 || status === 410 ? { reason: 'missing' } : { reason: 'http-error', status },
      );
    }
    const body = await readCappedText(response);
    const declaredOrigin = parseDerivationOriginFile(body);
    if (declaredOrigin === undefined) {
      throw new DerivationOriginReadError({ reason: 'not-an-origin', body });
    }
    return declaredOrigin;
  } catch (error) {
    throw error instanceof DerivationOriginReadError
      ? error
      : new DerivationOriginReadError({ reason: 'unreachable', cause: error });
  } finally {
    clearTimeout(timeout);
  }
};

/**
 * The body of `response` as text.
 * @param response - The response whose body to read.
 * @throws {DerivationOriginReadError} `too-large` once the body passes
 * {@link MAX_FILE_BYTES}, which stops the download there.
 */
const readCappedText = async (response: Response): Promise<string> => {
  const declaredLength = Number(response.headers.get('content-length') ?? '0');
  const reader = response.body?.getReader();
  if (reader === undefined) {
    return '';
  }
  if (declaredLength > MAX_FILE_BYTES) {
    await reader.cancel();
    throw new DerivationOriginReadError({ reason: 'too-large' });
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    length += value.byteLength;
    if (length > MAX_FILE_BYTES) {
      await reader.cancel();
      throw new DerivationOriginReadError({ reason: 'too-large' });
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(length);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(bytes);
};

/**
 * Parses the body of {@link DERIVATION_ORIGIN_PATH}: exactly one non-empty line
 * holding an origin, with an optional trailing `/`. Anything else, such as a
 * bare host, a path, a query or a second line, declares nothing.
 * @param text - Body of the file.
 * @returns The declared origin, or `undefined` when the body declares none.
 */
export const parseDerivationOriginFile = (text: string): string | undefined => {
  const lines = text
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length !== 1) {
    return undefined;
  }
  const [line] = lines;
  const candidate = line.endsWith('/') ? line.slice(0, -1) : line;
  try {
    return new URL(candidate).origin === candidate ? candidate : undefined;
  } catch {
    return undefined;
  }
};
