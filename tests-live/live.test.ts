import assert from 'node:assert/strict';
import { describe, test } from 'node:test';
import { runCli } from '../tests/helpers/run-cli.js';

/** Public sites known to accept X25519MLKEM768 when this test was written. */
const PQ_READY_SITES = ['www.cloudflare.com', 'www.google.com'];

interface LiveDocument {
  endpoints: { host: string; status: string; verdict: { pq_kex: boolean | null }; certificate: { chain_valid: boolean } | null }[];
}

describe('live sites (opt-in: npm run test:live)', () => {
  test('known PQ-ready sites are reported as ready with valid chains', async () => {
    const run = await runCli(['--json', '--timeout', '15', ...PQ_READY_SITES]);
    const document = JSON.parse(run.stdout) as LiveDocument;
    assert.equal(document.endpoints.length, PQ_READY_SITES.length);
    for (const endpoint of document.endpoints) {
      assert.equal(endpoint.status, 'audited', endpoint.host);
      assert.equal(endpoint.verdict.pq_kex, true, endpoint.host);
      assert.equal(endpoint.certificate?.chain_valid, true, endpoint.host);
    }
  });
});
