import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import http from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

process.env.SUMLATOR_ACTION_NO_AUTO_RUN = '1';
const ACTION_PATH = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'audit.mjs');
const {
  buildSarifLog,
  evaluateGradeGate,
  parseDomainsInput,
} = await import('../audit.mjs');

function runAction(env) {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      [ACTION_PATH],
      { env: { ...process.env, SUMLATOR_ACTION_NO_AUTO_RUN: '0', ...env } },
      (err, stdout, stderr) => {
        resolve({ code: err?.code ?? 0, stdout, stderr });
      },
    );
  });
}

function assertValidSarif210(sarif) {
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.$schema, 'https://json.schemastore.org/sarif-2.1.0.json');
  assert.ok(Array.isArray(sarif.runs) && sarif.runs.length === 1);
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'Sumlator Security Audit');
  assert.ok(Array.isArray(run.tool.driver.rules) && run.tool.driver.rules.length > 0);
  const ruleIds = new Set(run.tool.driver.rules.map((r) => r.id));
  assert.ok(Array.isArray(run.results));
  for (const res of run.results) {
    assert.ok(ruleIds.has(res.ruleId), `Undefined SARIF ruleId: ${res.ruleId}`);
    assert.ok(['error', 'warning', 'note'].includes(res.level), `Invalid SARIF level: ${res.level}`);
    assert.ok(typeof res.message?.text === 'string' && res.message.text.length > 0);
    assert.ok(Array.isArray(res.locations) && res.locations.length === 1);
    assert.ok(typeof res.locations[0].physicalLocation?.artifactLocation?.uri === 'string');
    assert.ok(typeof res.partialFingerprints?.primaryLocationLineHash === 'string');
  }
}

test('parseDomainsInput deduplicates and normalizes multi-domain lists', () => {
  const { valid, invalid } = parseDomainsInput('https://www.Example.com/path', 'api.example.com, example.com\n# comment\napp.example.com');
  assert.deepEqual(valid, ['example.com', 'api.example.com', 'app.example.com']);
  assert.deepEqual(invalid, []);
});

test('evaluateGradeGate enforces fail-on-grade and min-security-grade thresholds', () => {
  assert.equal(evaluateGradeGate('D', { failOnGrade: 'D', minGrade: null }).passed, false);
  assert.equal(evaluateGradeGate('F', { failOnGrade: 'D', minGrade: null }).passed, false);
  assert.equal(evaluateGradeGate(null, { failOnGrade: 'D', minGrade: null }).passed, false);
  assert.equal(evaluateGradeGate('C', { failOnGrade: 'D', minGrade: null }).passed, true);
  assert.equal(evaluateGradeGate('B', { failOnGrade: null, minGrade: 'A' }).passed, false);
  assert.equal(evaluateGradeGate('A+', { failOnGrade: null, minGrade: 'A' }).passed, true);
});

test('GitHub Action generates valid SARIF 2.1.0, GITHUB_STEP_SUMMARY, multi-domain, fail-on-grade & fail-on-cve', async () => {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '/', 'http://127.0.0.1');
    res.setHeader('Content-Type', 'application/json');

    if (url.pathname === '/api/v1/live/inspect') {
      const domain = url.searchParams.get('domain');
      if (domain === 'good.example') {
        res.end(JSON.stringify({
          checked_at: '2026-12-31T00:00:00Z',
          headers: {
            status: 200,
            security_grade: 'A',
            security_headers: {
              'strict-transport-security': true,
              'content-security-policy': true,
              'x-frame-options': true,
              'x-content-type-options': true,
              'referrer-policy': true,
              'permissions-policy': true,
            },
          },
          dns_email: {
            spf: { present: true, policy: '-all' },
            dmarc: { present: true, policy: 'reject' },
            has_dnssec: true,
            has_caa: true,
          },
          ssl: { authorized: true, days_remaining: 60, valid_to: '2027-03-01T00:00:00Z', protocol: 'TLSv1.3' },
        }));
        return;
      }
      if (domain === 'weak.example') {
        res.end(JSON.stringify({
          checked_at: '2026-12-31T00:00:00Z',
          headers: {
            status: 200,
            security_grade: 'D',
            security_headers: {
              'strict-transport-security': false,
              'content-security-policy': false,
            },
          },
          dns_email: {
            spf: { present: true },
            dmarc: { present: true },
            has_dnssec: false,
            has_caa: false,
          },
          ssl: { authorized: true, days_remaining: 7, valid_to: '2027-01-07T00:00:00Z' },
        }));
        return;
      }
      if (domain === 'cve.example') {
        res.end(JSON.stringify({
          checked_at: '2026-12-31T00:00:00Z',
          headers: { status: 200, security_grade: 'A+' },
          dns_email: { spf: { present: true }, dmarc: { present: true }, has_dnssec: true, has_caa: true },
          ssl: { authorized: true, days_remaining: 90, valid_to: '2027-04-01T00:00:00Z' },
        }));
        return;
      }
      if (domain === 'profile500.example') {
        res.end(JSON.stringify({
          checked_at: '2026-12-31T00:00:00Z',
          headers: { status: 200, security_grade: 'A' },
          dns_email: { spf: { present: true }, dmarc: { present: true }, has_dnssec: true, has_caa: true },
          ssl: { authorized: true, days_remaining: 60, valid_to: '2027-03-01T00:00:00Z' },
        }));
        return;
      }
      if (domain === 'error500.example') {
        res.statusCode = 500;
        res.end(JSON.stringify({ error: 'upstream_timeout', message: 'Backend overloaded' }));
        return;
      }
    }

    if (url.pathname === '/api/v1/domain/profile500.example') {
      res.statusCode = 500;
      res.end(JSON.stringify({ error: 'profile_unavailable', message: 'Profile DB down' }));
      return;
    }

    if (url.pathname === '/api/v1/domain/cve.example') {
      res.end(JSON.stringify({
        domain: 'cve.example',
        global_rank: 5000,
        security_advisories: {
          summary: { total: 1, high_confidence_count: 1, advisory_count: 0, kev_count: 1, eol_count: 0 },
          high_confidence: [
            {
              cve_id: 'CVE-2024-3094',
              tech_slug: 'nginx',
              detected_version: '1.18.0',
              confidence_tier: 'high',
              cvss_score: 9.8,
              is_kev: true,
              title: 'Critical RCE',
            },
          ],
          advisory_os_backport: [],
          eol_versions: [],
          disclaimer: 'Passive version-based advisory only.',
        },
      }));
      return;
    }

    if (url.pathname.startsWith('/api/v1/domain/')) {
      const domain = url.pathname.split('/').pop();
      res.end(JSON.stringify({ domain, global_rank: 1000, security_advisories: { summary: { total: 0 }, high_confidence: [], advisory_os_backport: [], eol_versions: [] } }));
      return;
    }

    res.statusCode = 404;
    res.end(JSON.stringify({ error: 'not_found' }));
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const api = `http://127.0.0.1:${server.address().port}`;
  const tmpDir = mkdtempSync(path.join(tmpdir(), 'sumlator-action-'));

  try {
    // 1. Passing single domain with SARIF + Summary
    const passSummary = path.join(tmpDir, 'pass-summary.md');
    const passOutputs = path.join(tmpDir, 'pass-outputs.txt');
    const passSarif = path.join(tmpDir, 'pass.sarif');
    const passRes = await runAction({
      INPUT_DOMAIN: 'good.example',
      INPUT_FAIL_ON_GRADE: 'D',
      INPUT_FAIL_ON_CVE: 'true',
      INPUT_SARIF_FILE: passSarif,
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: passSummary,
      GITHUB_OUTPUT: passOutputs,
    });
    assert.equal(passRes.code, 0, passRes.stdout);
    const passSarifJson = JSON.parse(readFileSync(passSarif, 'utf8'));
    assertValidSarif210(passSarifJson);
    assert.equal(passSarifJson.runs[0].results.length, 0);
    const passMd = readFileSync(passSummary, 'utf8');
    assert.match(passMd, /DNSSEC \| Enabled/);
    assert.match(passMd, /CAA \| Present/);
    assert.match(passMd, /\/audit\/good\.example/);
    assert.match(readFileSync(passOutputs, 'utf8'), /passed<<[\s\S]*?\ntrue\n/);

    // 2. Multi-domain with fail-on-grade (weak.example=D) + fail-on-cve (cve.example=KEV) + SARIF 2.1.0
    const multiSummary = path.join(tmpDir, 'multi-summary.md');
    const multiSarif = path.join(tmpDir, 'multi.sarif');
    const multiOutputs = path.join(tmpDir, 'multi-outputs.txt');
    const multiRes = await runAction({
      INPUT_DOMAINS: 'good.example\nweak.example\ncve.example',
      INPUT_FAIL_ON_GRADE: 'D',
      INPUT_FAIL_ON_CVE: 'true',
      INPUT_SARIF_FILE: multiSarif,
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: multiSummary,
      GITHUB_OUTPUT: multiOutputs,
    });
    assert.equal(multiRes.code, 1, multiRes.stdout);
    const multiSarifJson = JSON.parse(readFileSync(multiSarif, 'utf8'));
    assertValidSarif210(multiSarifJson);
    const ruleIdsFound = new Set(multiSarifJson.runs[0].results.map((r) => r.ruleId));
    assert.ok(ruleIdsFound.has('SUMLATOR-HDR-GRADE'));
    assert.ok(ruleIdsFound.has('SUMLATOR-HDR-MISSING'));
    assert.ok(ruleIdsFound.has('SUMLATOR-TLS-EXPIRING'));
    assert.ok(ruleIdsFound.has('SUMLATOR-CVE-PASSIVE'));
    const multiMd = readFileSync(multiSummary, 'utf8');
    assert.match(multiMd, /1\/3 domains passed/);
    assert.match(multiMd, /CVE-2024-3094/);
    assert.match(readFileSync(multiOutputs, 'utf8'), /cve-count<<[\s\S]*?\n1\n/);

    // 3. fail-on-cve=false allows cve.example to pass while still reporting CVE in SARIF & summary
    const warnSarif = path.join(tmpDir, 'warn.sarif');
    const warnRes = await runAction({
      INPUT_DOMAIN: 'cve.example',
      INPUT_FAIL_ON_GRADE: 'D',
      INPUT_FAIL_ON_CVE: 'false',
      INPUT_SARIF_FILE: warnSarif,
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: '',
      GITHUB_OUTPUT: '',
    });
    assert.equal(warnRes.code, 0, warnRes.stdout);
    const warnSarifJson = JSON.parse(readFileSync(warnSarif, 'utf8'));
    assertValidSarif210(warnSarifJson);
    assert.ok(warnSarifJson.runs[0].results.some((r) => r.ruleId === 'SUMLATOR-CVE-PASSIVE'));

    // 4. Mock API 500 fail-safe: exits 1 cleanly and writes SARIF SUMLATOR-API-ERROR + summary
    const errSummary = path.join(tmpDir, 'err-summary.md');
    const errSarif = path.join(tmpDir, 'err.sarif');
    const errRes = await runAction({
      INPUT_DOMAIN: 'error500.example',
      INPUT_SARIF_FILE: errSarif,
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: errSummary,
      GITHUB_OUTPUT: '',
    });
    assert.equal(errRes.code, 1);
    const errSarifJson = JSON.parse(readFileSync(errSarif, 'utf8'));
    assertValidSarif210(errSarifJson);
    assert.equal(errSarifJson.runs[0].results[0].ruleId, 'SUMLATOR-API-ERROR');
    assert.match(readFileSync(errSummary, 'utf8'), /Backend overloaded/);

    // 5. Profile API 500 with fail-on-cve=true MUST fail closed (never pass falsely as "0 CVEs")
    const profSummary = path.join(tmpDir, 'prof-summary.md');
    const profSarif = path.join(tmpDir, 'prof.sarif');
    const profRes = await runAction({
      INPUT_DOMAIN: 'profile500.example',
      INPUT_FAIL_ON_CVE: 'true',
      INPUT_SARIF_FILE: profSarif,
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: profSummary,
      GITHUB_OUTPUT: '',
    });
    assert.equal(profRes.code, 1, profRes.stdout);
    const profSarifJson = JSON.parse(readFileSync(profSarif, 'utf8'));
    assertValidSarif210(profSarifJson);
    assert.ok(profSarifJson.runs[0].results.some((r) => r.ruleId === 'SUMLATOR-API-ERROR' && r.level === 'error'));
    const profMd = readFileSync(profSummary, 'utf8');
    assert.match(profMd, /Passive CVE lookup failed/);
    assert.doesNotMatch(profMd, /No passive CVE advisories detected/);

    // 6. Backward compatibility: min-security-grade: D with empty fail-on-grade passes grade D
    const compatRes = await runAction({
      INPUT_DOMAIN: 'weak.example',
      INPUT_FAIL_ON_GRADE: '',
      INPUT_MIN_SECURITY_GRADE: 'D',
      INPUT_API_URL: api,
      GITHUB_STEP_SUMMARY: '',
      GITHUB_OUTPUT: '',
    });
    assert.equal(compatRes.code, 0, compatRes.stdout);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('buildSarifLog handles empty domain list cleanly', () => {
  const sarif = buildSarifLog([]);
  assertValidSarif210(sarif);
  assert.equal(sarif.runs[0].results.length, 0);
});
