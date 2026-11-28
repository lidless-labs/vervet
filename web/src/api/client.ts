/**
 * Fetch wrapper for Vervet API.
 * Provides base URL config, auth headers, and error handling.
 */

export interface ApiClientConfig {
  baseUrl: string;
  authToken?: string;
  timeout?: number;
}

const DEFAULT_CONFIG: ApiClientConfig = {
  baseUrl: import.meta.env.VITE_API_URL || '',
  timeout: 10000,
};

const SESSION_API_KEY = 'vervet-api-key';

function readSessionApiKey(): string | undefined {
  try {
    return sessionStorage.getItem(SESSION_API_KEY) || undefined;
  } catch {
    return undefined;
  }
}

let config: ApiClientConfig = { ...DEFAULT_CONFIG, authToken: readSessionApiKey() };

export function getApiKeyForSession(): string {
  return config.authToken || '';
}

export function setApiKeyForSession(apiKey: string): void {
  const normalizedKey = apiKey.trim();
  try {
    if (normalizedKey) sessionStorage.setItem(SESSION_API_KEY, normalizedKey);
    else sessionStorage.removeItem(SESSION_API_KEY);
  } catch {
    // Keep the key in memory for this page if session storage is unavailable.
  }
  config = { ...config, authToken: normalizedKey || undefined };
}

/**
 * Update the API client configuration at runtime.
 */
export function configureClient(overrides: Partial<ApiClientConfig>): void {
  config = { ...config, ...overrides };
}

/**
 * Custom error class for API errors.
 */
export class ApiError extends Error {
  constructor(
    public status: number,
    public statusText: string,
    public body?: unknown,
  ) {
    super(`API Error ${status}: ${statusText}`);
    this.name = 'ApiError';
  }
}

/**
 * Check whether the backend is reachable.
 * Returns true if the API responds, false otherwise.
 */
export async function isBackendAvailable(): Promise<boolean> {
  try {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 3000);
    const res = await fetch(`${config.baseUrl}/health`, {
      method: 'GET',
      headers: config.authToken ? { 'X-API-Key': config.authToken } : undefined,
      signal: controller.signal,
    });
    clearTimeout(timeout);
    return res.ok;
  } catch {
    return false;
  }
}

/** Send an API request with the configured authentication header. */
export async function apiFetchResponse(
  path: string,
  options: RequestInit = {},
): Promise<Response> {
  const url = /^https?:\/\//i.test(path) ? path : `${config.baseUrl}${path}`;
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type') && !(options.body instanceof FormData)) {
    headers.set('Content-Type', 'application/json');
  }
  if (config.authToken) headers.set('X-API-Key', config.authToken);

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.timeout ?? DEFAULT_CONFIG.timeout!);
  try {
    const response = await fetch(url, { ...options, headers, signal: controller.signal });
    clearTimeout(timeout);
    return response;
  } catch (error) {
    clearTimeout(timeout);
    if (error instanceof DOMException && error.name === 'AbortError') {
      throw new ApiError(408, 'Request Timeout');
    }
    throw error;
  }
}

/** Open an authenticated API response in a new tab without putting credentials in the URL. */
export async function openApiResource(path: string): Promise<void> {
  const popup = window.open('', '_blank');
  try {
    const response = await apiFetchResponse(path);
    if (!response.ok) throw new ApiError(response.status, response.statusText);
    const resourceUrl = URL.createObjectURL(await response.blob());
    if (popup) {
      popup.location.href = resourceUrl;
      popup.addEventListener('beforeunload', () => URL.revokeObjectURL(resourceUrl), { once: true });
    } else {
      URL.revokeObjectURL(resourceUrl);
    }
  } catch (error) {
    popup?.close();
    throw error;
  }
}

/** Generic JSON fetch wrapper with auth, timeout, and error handling. */
export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await apiFetchResponse(path, options);
  if (!response.ok) {
    let body: unknown;
    try { body = await response.json(); } catch { body = await response.text(); }
    throw new ApiError(response.status, response.statusText, body);
  }
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

// Convenience methods

export const api = {
  get: <T>(path: string) => apiFetch<T>(path, { method: 'GET' }),

  post: <T>(path: string, body?: unknown) =>
    apiFetch<T>(path, {
      method: 'POST',
      body: body ? JSON.stringify(body) : undefined,
    }),

  put: <T>(path: string, body?: unknown) =>
    apiFetch<T>(path, {
      method: 'PUT',
      body: body ? JSON.stringify(body) : undefined,
    }),

  delete: <T>(path: string) => apiFetch<T>(path, { method: 'DELETE' }),
};
