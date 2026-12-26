export class ApiError extends Error {
  readonly status: number;
  /** What the server sent along with the error. */
  readonly data: unknown;

  constructor(status: number, message: string, data?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

let csrfToken = '';
let sessionLost: () => void = () => {};

export function setCsrfToken(token: string) {
  csrfToken = token;
}

/** Registers the callback that drops client state once the session is gone. */
export function onSessionLost(fn: () => void) {
  sessionLost = fn;
}

type Method = 'GET' | 'POST' | 'PUT' | 'DELETE';

async function request<T>(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET' && csrfToken) headers['X-CSRF-Token'] = csrfToken;
  if (body !== undefined) headers['Content-Type'] = 'application/json';

  let res: Response;
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      signal,
    });
  } catch (err) {
    if (signal?.aborted) throw err;
    throw new ApiError(0, 'The Snaphound server cannot be reached. Check that it is running and try again.');
  }

  const text = await res.text();
  let data: unknown;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      throw new ApiError(res.status, `The server sent an unreadable response (HTTP ${res.status}).`);
    }
  }
  if (!res.ok) {
    const reported = (data as { error?: unknown } | undefined)?.error;
    const message = typeof reported === 'string' && reported ? reported : `Request failed (HTTP ${res.status}).`;
    // A 401 from the login form means wrong credentials, not a lost session.
    if (res.status === 401 && path !== '/login') sessionLost();
    throw new ApiError(res.status, message, data);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, signal?: AbortSignal) => request<T>('GET', path, undefined, signal),
  post: <T = void>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T = void>(path: string, body: unknown) => request<T>('PUT', path, body),
  del: (path: string, body?: unknown) => request<void>('DELETE', path, body),
};

/** Builds a query string, leaving out empty values. */
export function query(params: Record<string, string | number | undefined | null>): string {
  const q = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null && value !== '' && value !== 0) q.set(key, String(value));
  }
  const s = q.toString();
  return s ? `?${s}` : '';
}

export function errorText(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 403 && err.message.includes('administrator')) {
      return 'This action needs the administrator role. Ask an administrator to do it or to change your role.';
    }
    if (err.status === 403 && err.message.includes('CSRF')) {
      return 'Your session changed in another tab. Reload the page and try again.';
    }
    return err.message;
  }
  return 'Something went wrong. Reload the page and try again.';
}
