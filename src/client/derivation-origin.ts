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

/** The outcome of reading the file: what it declares, or that it could not be read. */
type FileRead = { readable: true; declaredOrigin: string | undefined } | { readable: false };

/** The declared derivation origin on this page load, and how it was obtained. */
interface DeclaredDerivationOriginRead {
  promise: Promise<string | undefined>;
  settled: boolean;
  declaredOrigin?: string;
}

/**
 * The declared derivation origin on this page load, shared by every client on
 * the page so they all agree: the page's origin, and so the file, is the same
 * for all of them. `settled` is true once the value is known, so callers get
 * `declaredOrigin` directly instead of a promise.
 */
let declaredDerivationOriginRead: DeclaredDerivationOriginRead | undefined;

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
  if (declaredDerivationOriginRead === undefined) {
    const fileRead = readFile().then((result) => {
      if (result.readable) {
        writeCache(result.declaredOrigin);
      }
      return result;
    });
    const cached = readCache();
    const read: DeclaredDerivationOriginRead =
      cached === undefined
        ? {
            promise: fileRead.then((result) =>
              result.readable ? result.declaredOrigin : undefined,
            ),
            settled: false,
          }
        : { promise: Promise.resolve(cached.declaredOrigin), settled: true, ...cached };
    void read.promise.then((declaredOrigin) => {
      read.declaredOrigin = declaredOrigin;
      read.settled = true;
    });
    declaredDerivationOriginRead = read;
  }
  return declaredDerivationOriginRead.settled
    ? declaredDerivationOriginRead.declaredOrigin
    : declaredDerivationOriginRead.promise;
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
 * Reads the file this page's origin serves at {@link DERIVATION_ORIGIN_PATH}.
 * A missing file (404 or 410) or a body that isn't one origin declares nothing;
 * a page with no origin, any other failed request or one that takes longer than
 * {@link READ_TIMEOUT_MILLIS} is unreadable.
 */
const readFile = async (): Promise<FileRead> => {
  const origin = globalThis.location?.origin;
  if (origin === undefined) {
    return { readable: false };
  }
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), READ_TIMEOUT_MILLIS);
  try {
    const response = await fetch(new URL(DERIVATION_ORIGIN_PATH, origin), {
      credentials: 'omit',
      redirect: 'error',
      signal: controller.signal,
    });
    if (!response.ok) {
      await response.body?.cancel();
      return response.status === 404 || response.status === 410
        ? { readable: true, declaredOrigin: undefined }
        : { readable: false };
    }
    const text = await readCappedText(response);
    return {
      readable: true,
      declaredOrigin: text === undefined ? undefined : parseDerivationOriginFile(text),
    };
  } catch {
    return { readable: false };
  } finally {
    clearTimeout(timeout);
  }
};

/**
 * The body of `response` as text, or `undefined` once it passes
 * {@link MAX_FILE_BYTES}, which stops the download there.
 * @param response - The response whose body to read.
 */
const readCappedText = async (response: Response): Promise<string | undefined> => {
  const declaredLength = Number(response.headers.get('content-length') ?? '0');
  const reader = response.body?.getReader();
  if (reader === undefined) {
    return '';
  }
  if (declaredLength > MAX_FILE_BYTES) {
    await reader.cancel();
    return undefined;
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
      return undefined;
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
