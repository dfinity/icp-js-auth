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

/** A read of the declared derivation origin, and its value once it has resolved. */
interface DeclaredDerivationOriginRead {
  promise: Promise<string | undefined>;
  settled: boolean;
  declaredOrigin?: string;
}

/**
 * The read of the declared derivation origin on this page load, shared by every
 * client on the page: the page's origin, and so the file, is the same for all of
 * them. `settled` turns true once the read has resolved, so later callers get
 * `declaredOrigin` directly instead of a promise.
 */
let declaredDerivationOriginRead: DeclaredDerivationOriginRead | undefined;

/**
 * The derivation origin this page's origin declares at
 * {@link DERIVATION_ORIGIN_PATH}, read once per page load and shared by every
 * caller: the value itself once the read has resolved, a promise of it before.
 * Resolves `undefined` when the page declares none: a missing file, a body that
 * isn't one origin, a page with no origin, or a read that fails or takes longer
 * than {@link READ_TIMEOUT_MILLIS}.
 */
export const readDeclaredDerivationOrigin = ():
  | string
  | undefined
  | Promise<string | undefined> => {
  if (declaredDerivationOriginRead === undefined) {
    const read: DeclaredDerivationOriginRead = {
      promise: fetchDeclaredDerivationOrigin(),
      settled: false,
    };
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
 * Fetches the derivation origin this page's origin declares at
 * {@link DERIVATION_ORIGIN_PATH}, or `undefined` when it declares none.
 */
const fetchDeclaredDerivationOrigin = async (): Promise<string | undefined> => {
  const origin = globalThis.location?.origin;
  if (origin === undefined) {
    return undefined;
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
      return undefined;
    }
    const text = await response.text();
    return text.length > MAX_FILE_BYTES ? undefined : parseDerivationOriginFile(text);
  } catch {
    return undefined;
  } finally {
    clearTimeout(timeout);
  }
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
