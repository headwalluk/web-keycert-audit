import { request as httpsRequest, type RequestOptions } from 'node:https';
import type { ClientRequest, IncomingMessage } from 'node:http';
import { isIpAddress } from './address.js';
import { classifyError, errorMessage, type FailureKind } from './classify.js';

export interface HeadRequest {
  address: string;
  port: number;
  /** Name for the Host header. */
  host: string;
  servername: string | null;
  path: string;
  userAgent: string;
  timeoutMs: number;
  ca?: string[];
  signal?: AbortSignal;
}

export type HeadResult =
  | { ok: true; method: 'HEAD' | 'GET'; status: number; hsts: string | null; location: string | null }
  | { ok: false; kind: FailureKind | 'untrusted'; message: string };

const METHOD_NOT_ALLOWED = 405;
const HTTPS_DEFAULT_PORT = 443;

/** Formats the Host header, bracketing IPv6 and adding a non-default port. */
function hostHeader(host: string, port: number): string {
  const name = host.includes(':') ? `[${host}]` : host;
  return port === HTTPS_DEFAULT_PORT ? name : `${name}:${port}`;
}

/** Returns the first value of a header; browsers act only on the first Strict-Transport-Security header. */
function headerValue(response: IncomingMessage, name: string): string | null {
  return response.headersDistinct[name]?.[0] ?? null;
}

/** Sends one request and resolves with the status and headers; the body is never read. */
function send(method: 'HEAD' | 'GET', request: HeadRequest): Promise<HeadResult> {
  return new Promise((resolve) => {
    let isSettled = false;
    let outgoing: ClientRequest | null = null;
    const finish = (result: HeadResult): void => {
      if (!isSettled) {
        isSettled = true;
        clearTimeout(timer);
        outgoing?.destroy();
        resolve(result);
      }
    };
    const fail = (error: unknown): void => finish({ ok: false, kind: classifyError(error), message: errorMessage(error) });
    const timer = setTimeout(() => finish({ ok: false, kind: 'timeout', message: `no response within ${request.timeoutMs} ms` }), request.timeoutMs);
    const servername = request.servername !== null && !isIpAddress(request.servername) ? request.servername : undefined;
    const options: RequestOptions = {
      host: request.address,
      port: request.port,
      method,
      path: request.path,
      headers: {
        host: hostHeader(request.host, request.port),
        'user-agent': request.userAgent,
        accept: '*/*',
        connection: 'close',
      },
      agent: false,
      // Unlike the probes, this request carries a path, so it is only sent to a verified server.
      rejectUnauthorized: true,
      ...(servername === undefined ? {} : { servername }),
      ...(request.ca === undefined ? {} : { ca: request.ca }),
      ...(request.signal === undefined ? {} : { signal: request.signal }),
    };
    try {
      outgoing = httpsRequest(options, (response) => {
        finish({
          ok: true,
          method,
          status: response.statusCode ?? 0,
          hsts: headerValue(response, 'strict-transport-security'),
          location: headerValue(response, 'location'),
        });
      });
      outgoing.on('error', fail);
      outgoing.end();
    } catch (error) {
      // Bad options (an invalid path or header value) throw before anything is sent.
      fail(error);
    }
  });
}

/** Requests the path with HEAD over a verified connection, retrying with GET when HEAD gets 405. Redirects are not followed. */
export async function requestHeaders(request: HeadRequest): Promise<HeadResult> {
  const headResult = await send('HEAD', request);
  let result = headResult;
  if (headResult.ok && headResult.status === METHOD_NOT_ALLOWED) {
    result = await send('GET', request);
  }
  return result;
}
