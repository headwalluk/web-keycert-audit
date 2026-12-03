import { readFileSync } from 'node:fs';
import { createServer as createHttpsServer, type Server as HttpsServer } from 'node:https';
import { createServer as createNetServer, type Server as NetServer, type Socket } from 'node:net';
import { rootCertificates, type SecureVersion } from 'node:tls';

const CERTS_URL = new URL('../fixtures/certs/', import.meta.url);

/** Reads a fixture file as text. */
function fixture(name: string): string {
  return readFileSync(new URL(name, CERTS_URL), 'utf8');
}

export const ROOT_CA_PATH = new URL('root-ca.crt', CERTS_URL).pathname;
export const ROOT_CA_PEM = fixture('root-ca.crt');
/** Trust store for in-process probes: Node's roots plus the fixture root. */
export const TEST_TRUST = [...rootCertificates, ROOT_CA_PEM];

export type LeafName = 'leaf' | 'leaf-rsa' | 'leaf-wrong-name' | 'leaf-expired' | 'leaf-self-signed';

export interface TestServerOptions {
  leaf?: LeafName;
  /** Send the intermediate after the leaf (default true; ignored for the self-signed leaf). */
  sendIntermediate?: boolean;
  groups?: string;
  minVersion?: SecureVersion;
  maxVersion?: SecureVersion;
  ciphers?: string;
  honorCipherOrder?: boolean;
  /** Strict-Transport-Security value to send; null sends none. */
  hsts?: string | string[] | null;
  /** Answer HEAD with 405 so the client falls back to GET. */
  rejectHead?: boolean;
  /** Status code for every response (default 200). */
  status?: number;
}

export interface RunningServer {
  port: number;
  /** HTTP methods received, in order. */
  requests: string[];
  /** HTTP request targets (path and query) received, in order. */
  urls: string[];
  /** Host headers received, in order. */
  hosts: string[];
  close(): Promise<void>;
}

/** Listens on an ephemeral loopback port. */
function listen(server: NetServer | HttpsServer, host = '127.0.0.1'): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, host, () => {
      const address = server.address();
      resolve(typeof address === 'object' && address !== null ? address.port : 0);
    });
  });
}

/** Closes a server, destroying open sockets first so close() doesn't wait on them. */
function closer(server: NetServer | HttpsServer, sockets: Set<Socket>): () => Promise<void> {
  return () => new Promise((resolve) => {
    for (const socket of sockets) {
      socket.destroy();
    }
    server.close(() => resolve());
  });
}

/** Starts an HTTPS server on loopback with the given TLS and HSTS behaviour. */
export async function startTlsServer(options: TestServerOptions = {}): Promise<RunningServer> {
  const leaf = options.leaf ?? 'leaf';
  const sendsIntermediate = leaf !== 'leaf-self-signed' && options.sendIntermediate !== false;
  const certificate = sendsIntermediate ? `${fixture(`${leaf}.crt`)}${fixture('intermediate-ca.crt')}` : fixture(`${leaf}.crt`);
  const requests: string[] = [];
  const urls: string[] = [];
  const hosts: string[] = [];
  const server = createHttpsServer({
    key: fixture(`${leaf}.key`),
    cert: certificate,
    dhparam: 'auto',
    ...(options.groups === undefined ? {} : { ecdhCurve: options.groups }),
    ...(options.minVersion === undefined ? {} : { minVersion: options.minVersion }),
    ...(options.maxVersion === undefined ? {} : { maxVersion: options.maxVersion }),
    ...(options.ciphers === undefined ? {} : { ciphers: options.ciphers }),
    ...(options.honorCipherOrder === undefined ? {} : { honorCipherOrder: options.honorCipherOrder }),
  }, (request, response) => {
    requests.push(request.method ?? '');
    urls.push(request.url ?? '');
    hosts.push(request.headers.host ?? '');
    if (options.rejectHead === true && request.method === 'HEAD') {
      response.writeHead(405).end();
    } else {
      const headers: Record<string, string | string[]> = { 'content-type': 'text/plain' };
      if (options.hsts !== undefined && options.hsts !== null) {
        headers['strict-transport-security'] = options.hsts;
      }
      response.writeHead(options.status ?? 200, headers).end('ok\n');
    }
  });
  const sockets = new Set<Socket>();
  server.on('connection', (socket: Socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  // Probes disconnect abruptly by design; the server shouldn't treat that as fatal.
  server.on('tlsClientError', (error) => requests.push(`tls-error:${(error as NodeJS.ErrnoException).code ?? 'unknown'}`));
  const port = await listen(server);
  return { port, requests, urls, hosts, close: closer(server, sockets) };
}

export type PlainBehaviour = 'http-reply' | 'banner' | 'silent' | 'close';

/** Starts a plain TCP server that isn't TLS: replies like HTTP, sends a banner, stays silent, or closes at once. */
export async function startPlainServer(behaviour: PlainBehaviour): Promise<RunningServer> {
  const sockets = new Set<Socket>();
  const requests: string[] = [];
  const server = createNetServer((socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    // Clients reset these connections by design; record it rather than crash the test.
    socket.on('error', (error: NodeJS.ErrnoException) => requests.push(`socket-error:${error.code ?? 'unknown'}`));
    if (behaviour === 'http-reply') {
      socket.once('data', () => socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n'));
    } else if (behaviour === 'banner') {
      socket.write('SSH-2.0-Test\r\n');
    } else if (behaviour === 'close') {
      socket.destroy();
    } else {
      // Silent: accept and never answer.
    }
  });
  const port = await listen(server);
  return { port, requests, urls: [], hosts: [], close: closer(server, sockets) };
}

/** Returns a loopback port with nothing listening on it. */
export async function closedPort(): Promise<number> {
  const server = createNetServer();
  const port = await listen(server);
  await new Promise<void>((resolve) => server.close(() => resolve()));
  return port;
}
