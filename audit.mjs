#!/usr/bin/env node

import { randomBytes } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import process from 'node:process';

const VERSION = '1.0.0';
const DEFAULT_API_URL = 'https://sumlator.com';
const DEFAULT_TIMEOUT_MS = 25_000;

const GRADE_SCORE = {
  F: 1,
  D: 2,
  C: 3,
  B: 4,
  A: 5,
  'A+': 6,
};

const SECURITY_HEADER_LABELS = [
  ['strict-transport-security', 'Strict-Transport-Security (HSTS)'],
  ['content-security-policy', 'Content-Security-Policy (CSP)'],
  ['x-frame-options', 'X-Frame-Options'],
  ['x-content-type-options', 'X-Content-Type-Options'],
  ['referrer-policy', 'Referrer-Policy'],
  ['permissions-policy', 'Permissions-Policy'],
];

const HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function normalizeDomain(raw) {
  if (typeof raw !== 'string') return null;
  let value = raw.trim().toLowerCase();
  if (!value) return null;

  value = value.replace(/^https?:\/\//i, '');
  value = value.split(/[/?#]/, 1)[0];
  if (value.includes('@')) {
    value = value.slice(value.lastIndexOf('@') + 1);
  }
  value = value.replace(/:\d+$/, '');
  value = value.replace(/\.+$/, '');
  while (value.startsWith('www.')) {
    value = value.slice(4);
  }

  if (!value || value.length > 253 || !HOSTNAME_RE.test(value)) {
    return null;
  }
  return value;
}

function normalizeApiUrl(raw) {
  const candidate = (raw || DEFAULT_API_URL).trim();
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error(`Invalid api-url: "${candidate}"`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`api-url must use http:// or https:// (got ${parsed.protocol})`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

function normalizeGrade(raw) {
  if (typeof raw !== 'string') return null;
  const g = raw.trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(GRADE_SCORE, g) ? g : null;
}

function parseBoolInput(raw, defaultValue) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return defaultValue;
  }
  const lowered = String(raw).trim().toLowerCase();
  if (['true', '1', 'yes', 'y', 'on'].includes(lowered)) return true;
  if (['false', '0', 'no', 'n', 'off'].includes(lowered)) return false;
  throw new Error(`Invalid boolean input "${raw}" (expected true or false)`);
}

function formatNumber(n) {
  if (typeof n !== 'number' || !Number.isFinite(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

function formatRank(n) {
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) return '—';
  return `#${formatNumber(Math.round(n))}`;
}

function formatCruxRank(cruxRank) {
  if (typeof cruxRank !== 'number' || !Number.isFinite(cruxRank) || cruxRank <= 0) return '—';
  return `Top ${formatNumber(Math.round(cruxRank))}`;
}

function formatDomainAge(registeredAt) {
  if (!registeredAt || typeof registeredAt !== 'string') return '—';
  const parsed = Date.parse(registeredAt);
  if (!Number.isFinite(parsed)) return '—';
  const diffMs = Date.now() - parsed;
  const dateStr = new Date(parsed).toISOString().slice(0, 10);
  if (diffMs < 0) return dateStr;
  const years = diffMs / (365.2425 * 24 * 60 * 60 * 1000);
  if (years >= 1) return `${years.toFixed(1)} yrs (since ${dateStr})`;
  const days = Math.floor(diffMs / (24 * 60 * 60 * 1000));
  return `${days} days (since ${dateStr})`;
}

function escapeMarkdownCell(val) {
  return String(val ?? '—')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ')
    .trim();
}

function escapeAnnotation(msg) {
  return String(msg)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

function setGitHubOutput(name, value) {
  const outputPath = process.env.GITHUB_OUTPUT;
  const stringVal = value === null || value === undefined ? '' : String(value);
  if (!outputPath) return;

  const delimiter = `SUMLATOR_EOF_${randomBytes(8).toString('hex')}`;
  appendFileSync(outputPath, `${name}<<${delimiter}\n${stringVal}\n${delimiter}\n`, 'utf8');
}

function appendStepSummary(markdown) {
  const summaryPath = process.env.GITHUB_STEP_SUMMARY;
  if (!summaryPath) return;
  appendFileSync(summaryPath, `${markdown.trimEnd()}\n\n`, 'utf8');
}

async function fetchJson(url, { apiKey, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const headers = {
    Accept: 'application/json',
    'User-Agent': `sumlator-github-action/${VERSION} (Node ${process.version})`,
  };
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }

  try {
    const res = await fetch(url, { headers, signal: controller.signal });
    const rawText = await res.text();
    let json = null;
    if (rawText) {
      try {
        json = JSON.parse(rawText);
      } catch {
        json = null;
      }
    }
    return { ok: res.ok, status: res.status, statusText: res.statusText, json };
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error(`Request timed out after ${timeoutMs}ms (${url})`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

// null = the DNS lookup got no answer, which is not the same as a missing record.
function missingOrUnchecked(present) {
  return present === false ? 'Missing' : 'Not checked (no DNS answer)';
}

function yesNo(present) {
  return present === true ? 'yes' : present === false ? 'no' : 'not checked';
}

function extractInspectSummary(data) {
  const root = data && typeof data === 'object' ? data : {};
  const headersObj = root.headers || root.http || null;
  const dnsEmail = root.dns_email || root.dns || null;
  const sslObj = root.ssl || root.tls || null;
  const patch = root.tech_cache_patch || {};

  const rawGrade =
    headersObj?.security_grade ??
    headersObj?.grade ??
    patch.security_grade ??
    root.security_grade ??
    null;

  const spfPresent =
    typeof dnsEmail?.spf?.present === 'boolean'
      ? dnsEmail.spf.present
      : typeof patch.has_spf === 'boolean'
        ? patch.has_spf
        : null;

  const dmarcPresent =
    typeof dnsEmail?.dmarc?.present === 'boolean'
      ? dnsEmail.dmarc.present
      : typeof patch.has_dmarc === 'boolean'
        ? patch.has_dmarc
        : null;

  const sslAuthorized =
    typeof sslObj?.authorized === 'boolean'
      ? sslObj.authorized
      : typeof sslObj?.valid === 'boolean'
        ? sslObj.valid
        : null;

  return {
    checkedAt: root.checked_at ?? new Date().toISOString(),
    elapsedMs: typeof root.elapsed_ms === 'number' ? root.elapsed_ms : null,
    httpStatus: headersObj?.status ?? patch.http_status ?? null,
    finalUrl: headersObj?.final_url ?? null,
    ttfbMs: headersObj?.total_ttfb_ms ?? patch.ttfb_ms ?? null,
    securityGrade: normalizeGrade(rawGrade),
    securityHeaders: headersObj?.security_headers || patch.security_headers || null,
    cdnProvider: headersObj?.cdn_provider ?? patch.cdn_provider ?? null,
    dnsProvider: dnsEmail?.dns_provider ?? patch.dns_provider ?? null,
    emailProvider: dnsEmail?.email_provider ?? patch.email_provider ?? null,
    spfPresent,
    spfPolicy: dnsEmail?.spf?.policy ?? null,
    spfWarning: dnsEmail?.spf?.warning ?? null,
    dmarcPresent,
    dmarcPolicy: dnsEmail?.dmarc?.policy ?? null,
    dmarcWarning: dnsEmail?.dmarc?.warning ?? null,
    dkimSelectors: Array.isArray(dnsEmail?.dkim?.found_selectors)
      ? dnsEmail.dkim.found_selectors
      : [],
    emailGrade: dnsEmail?.email_grade ?? null,
    hasDnssec: dnsEmail?.has_dnssec ?? patch.has_dnssec ?? null,
    hasIpv6: dnsEmail?.has_ipv6 ?? patch.has_ipv6 ?? null,
    hasCaa: dnsEmail?.has_caa ?? patch.has_caa ?? null,
    sslAuthorized,
    httpsMissing: /^No working HTTPS/.test(root.errors?.ssl ?? ''),
    sslIssuer: sslObj?.issuer ?? sslObj?.issuer_cn ?? patch.tls_issuer ?? null,
    sslProtocol: sslObj?.protocol ?? null,
    sslValidTo: sslObj?.valid_to ?? patch.tls_expires_at ?? null,
    sslDaysRemaining:
      typeof sslObj?.days_remaining === 'number' ? sslObj.days_remaining : null,
    sslError: sslObj?.authorization_error ?? sslObj?.error ?? null,
    registrar: root.rdap?.registrar ?? patch.registrar ?? null,
    registeredAt: root.rdap?.registered_at ?? patch.registered_at ?? null,
  };
}

function buildStepSummaryMarkdown({
  domain,
  apiUrl,
  passed,
  badgeMarkdown,
  checks,
  inspectSummary,
  profile,
}) {
  const statusLabel = passed ? 'PASS' : 'FAIL';
  const statusIcon = passed ? '✅' : '❌';
  const siteUrl = `${apiUrl}/site/${domain}`;

  const lines = [
    `## ${statusIcon} Sumlator Security Audit: \`${domain}\` — **${statusLabel}**`,
    '',
    badgeMarkdown,
    '',
    '### Gate Evaluation',
    '',
    '| Check | Status | Actual | Policy |',
    '| --- | :---: | --- | --- |',
  ];

  for (const c of checks) {
    lines.push(
      `| ${escapeMarkdownCell(c.label)} | ${c.passed ? '✅ Pass' : '❌ Fail'} | ${escapeMarkdownCell(c.actual)} | ${escapeMarkdownCell(c.expected)} |`,
    );
  }

  const globalRank =
    profile && typeof profile.global_rank === 'number' ? formatRank(profile.global_rank) : 'Unranked';
  const cruxRank =
    profile?.sources && typeof profile.sources.crux_rank === 'number'
      ? formatCruxRank(profile.sources.crux_rank)
      : '—';
  const pagerank =
    profile && typeof profile.pagerank === 'number' && profile.pagerank > 0
      ? `${profile.pagerank.toFixed(2)} / 10`
      : '—';

  const sslSummary =
    inspectSummary.sslAuthorized === true
      ? `Valid${inspectSummary.sslDaysRemaining !== null ? ` (${inspectSummary.sslDaysRemaining}d left)` : ''}${inspectSummary.sslProtocol ? ` · ${inspectSummary.sslProtocol}` : ''}`
      : inspectSummary.sslAuthorized === false
        ? `Invalid${inspectSummary.sslError ? ` (${inspectSummary.sslError})` : ''}`
        : inspectSummary.httpsMissing
          ? 'No working HTTPS'
          : 'Not checked (no TLS answer)';

  const spfSummary =
    inspectSummary.spfPresent === true
      ? `Present${inspectSummary.spfPolicy ? ` (\`${inspectSummary.spfPolicy}\`)` : ''}`
      : missingOrUnchecked(inspectSummary.spfPresent);

  const dmarcSummary =
    inspectSummary.dmarcPresent === true
      ? `Present${inspectSummary.dmarcPolicy ? ` (\`p=${inspectSummary.dmarcPolicy}\`)` : ''}`
      : missingOrUnchecked(inspectSummary.dmarcPresent);

  const domainAge = formatDomainAge(
    inspectSummary.registeredAt || profile?.tech?.registered_at || null,
  );

  lines.push(
    '',
    '### Domain Telemetry',
    '',
    '| Metric | Value |',
    '| --- | --- |',
    `| Security Grade | **${escapeMarkdownCell(inspectSummary.securityGrade || 'N/A')}** |`,
    `| Global Rank | ${escapeMarkdownCell(globalRank)} |`,
    `| Chrome CrUX | ${escapeMarkdownCell(cruxRank)} |`,
    `| Open PageRank | ${escapeMarkdownCell(pagerank)} |`,
    `| HTTP Status / TTFB | ${escapeMarkdownCell(inspectSummary.httpStatus ? `${inspectSummary.httpStatus}${inspectSummary.ttfbMs !== null ? ` · ${inspectSummary.ttfbMs} ms` : ''}` : '—')} |`,
    `| SSL / TLS | ${escapeMarkdownCell(sslSummary)} |`,
    `| TLS Issuer | ${escapeMarkdownCell(inspectSummary.sslIssuer || '—')} |`,
    `| SPF | ${spfSummary} |`,
    `| DMARC | ${dmarcSummary} |`,
    `| DNS / Email / CDN | ${escapeMarkdownCell(`${inspectSummary.dnsProvider || '—'} / ${inspectSummary.emailProvider || '—'} / ${inspectSummary.cdnProvider || '—'}`)} |`,
    `| Domain Age | ${escapeMarkdownCell(domainAge)} |`,
  );

  if (inspectSummary.securityHeaders) {
    lines.push(
      '',
      '### Security Headers',
      '',
      '| Header | Status |',
      '| --- | :---: |',
    );
    for (const [key, label] of SECURITY_HEADER_LABELS) {
      const present = inspectSummary.securityHeaders[key] === true;
      lines.push(`| \`${label}\` | ${present ? '✅ Present' : '❌ Missing'} |`);
    }
  }

  lines.push(
    '',
    '### Embed Security Badge',
    '',
    '```markdown',
    badgeMarkdown,
    '```',
    '',
    `Full report: [${siteUrl}](${siteUrl}) · Audited at \`${inspectSummary.checkedAt}\``,
  );

  return lines.join('\n');
}

async function main() {
  const rawDomain = process.env.INPUT_DOMAIN || process.argv[2] || '';
  const domain = normalizeDomain(rawDomain);
  if (!domain) {
    throw new Error(`Invalid or missing "domain" input: "${rawDomain}"`);
  }

  const rawMinGrade = process.env.INPUT_MIN_SECURITY_GRADE || 'B';
  const minGrade = normalizeGrade(rawMinGrade);
  if (!minGrade) {
    throw new Error(
      `Invalid "min-security-grade" input "${rawMinGrade}". Expected one of: A+, A, B, C, D, F`,
    );
  }

  const requireSpf = parseBoolInput(process.env.INPUT_REQUIRE_SPF, true);
  const requireDmarc = parseBoolInput(process.env.INPUT_REQUIRE_DMARC, true);
  const apiUrl = normalizeApiUrl(
    process.env.INPUT_API_URL || process.env.SUMLATOR_API_URL || DEFAULT_API_URL,
  );
  const apiKey = (process.env.INPUT_API_KEY || process.env.SUMLATOR_API_KEY || '').trim();

  const inspectUrl = `${apiUrl}/api/v1/live/inspect?domain=${encodeURIComponent(domain)}`;
  const profileUrl = `${apiUrl}/api/v1/domain/${encodeURIComponent(domain)}`;

  const [inspectSettled, profileSettled] = await Promise.allSettled([
    fetchJson(inspectUrl, { apiKey }),
    fetchJson(profileUrl, { apiKey, timeoutMs: 12_000 }),
  ]);

  if (inspectSettled.status === 'rejected') {
    throw inspectSettled.reason;
  }

  const inspectRes = inspectSettled.value;
  if (!inspectRes.ok || !inspectRes.json) {
    const apiMsg =
      (inspectRes.json && typeof inspectRes.json.message === 'string' && inspectRes.json.message) ||
      (inspectRes.json && typeof inspectRes.json.error === 'string' && inspectRes.json.error) ||
      inspectRes.statusText ||
      `HTTP ${inspectRes.status}`;
    throw new Error(`Sumlator live inspect failed (${inspectRes.status}): ${apiMsg}`);
  }

  const profile =
    profileSettled.status === 'fulfilled' && profileSettled.value.ok
      ? profileSettled.value.json
      : null;

  const inspectSummary = extractInspectSummary(inspectRes.json);
  const actualScore = inspectSummary.securityGrade ? GRADE_SCORE[inspectSummary.securityGrade] : 0;
  const requiredScore = GRADE_SCORE[minGrade];

  const checks = [
    {
      name: 'security_grade',
      label: 'HTTP Security Grade',
      passed: actualScore >= requiredScore,
      actual: inspectSummary.securityGrade || 'N/A',
      expected: `>= ${minGrade}`,
    },
  ];

  if (requireSpf) {
    checks.push({
      name: 'spf',
      label: 'SPF Record',
      passed: inspectSummary.spfPresent === true,
      actual:
        inspectSummary.spfPresent === true
          ? `Present${inspectSummary.spfPolicy ? ` (${inspectSummary.spfPolicy})` : ''}`
          : missingOrUnchecked(inspectSummary.spfPresent),
      expected: 'Required',
    });
  }

  if (requireDmarc) {
    checks.push({
      name: 'dmarc',
      label: 'DMARC Record',
      passed: inspectSummary.dmarcPresent === true,
      actual:
        inspectSummary.dmarcPresent === true
          ? `Present${inspectSummary.dmarcPolicy ? ` (p=${inspectSummary.dmarcPolicy})` : ''}`
          : missingOrUnchecked(inspectSummary.dmarcPresent),
      expected: 'Required',
    });
  }

  const failures = checks.filter((c) => !c.passed);
  const passed = failures.length === 0;

  const badgeMarkdown = `[![Sumlator Security](${apiUrl}/badge/${domain}.svg?style=security)](${apiUrl}/site/${domain})`;
  const globalRankOut =
    profile && typeof profile.global_rank === 'number' && Number.isFinite(profile.global_rank)
      ? String(profile.global_rank)
      : '';

  setGitHubOutput('security-grade', inspectSummary.securityGrade || 'N/A');
  setGitHubOutput('global-rank', globalRankOut);
  setGitHubOutput('badge-markdown', badgeMarkdown);

  const summaryMd = buildStepSummaryMarkdown({
    domain,
    apiUrl,
    passed,
    badgeMarkdown,
    checks,
    inspectSummary,
    profile,
  });
  appendStepSummary(summaryMd);

  // Emit non-blocking SSL hygiene warnings when applicable
  if (inspectSummary.sslAuthorized === false) {
    console.log(
      `::warning::SSL/TLS certificate validation failed for ${domain}: ${escapeAnnotation(inspectSummary.sslError || 'unauthorized')}`,
    );
  } else if (inspectSummary.httpsMissing) {
    console.log(`::warning::No working HTTPS on ${domain}: port 443 refused the connection or the TLS handshake.`);
  } else if (
    inspectSummary.sslDaysRemaining !== null &&
    inspectSummary.sslDaysRemaining <= 14
  ) {
    console.log(
      `::warning::SSL/TLS certificate for ${domain} expires in ${inspectSummary.sslDaysRemaining} day(s).`,
    );
  }

  console.log(`Sumlator Security Audit — ${domain}`);
  console.log(`  Security Grade : ${inspectSummary.securityGrade || 'N/A'} (min: ${minGrade})`);
  console.log(
    `  SPF            : ${inspectSummary.spfPresent === true ? 'Present' : missingOrUnchecked(inspectSummary.spfPresent)}${requireSpf ? ' (required)' : ''}`,
  );
  console.log(
    `  DMARC          : ${inspectSummary.dmarcPresent === true ? 'Present' : missingOrUnchecked(inspectSummary.dmarcPresent)}${requireDmarc ? ' (required)' : ''}`,
  );
  console.log(`  Global Rank    : ${globalRankOut ? `#${globalRankOut}` : 'Unranked'}`);
  console.log(`  Badge Markdown : ${badgeMarkdown}`);

  if (!passed) {
    for (const fail of failures) {
      console.log(
        `::error::Sumlator audit failed [${fail.label}]: got ${escapeAnnotation(fail.actual)}, expected ${escapeAnnotation(fail.expected)}`,
      );
    }
    process.exit(1);
  }

  console.log(
    `::notice::Sumlator audit passed for ${domain} (Grade ${inspectSummary.securityGrade}, SPF=${yesNo(inspectSummary.spfPresent)}, DMARC=${yesNo(inspectSummary.dmarcPresent)}).`,
  );
  process.exit(0);
}

main().catch((err) => {
  const message = err instanceof Error ? err.message : String(err);
  console.log(`::error::Sumlator audit error: ${escapeAnnotation(message)}`);
  process.exit(1);
});
