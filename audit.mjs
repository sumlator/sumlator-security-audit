#!/usr/bin/env node

import { createHash, randomBytes } from 'node:crypto';
import { appendFileSync, mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import process from 'node:process';

export const VERSION = '2.0.0';
const DEFAULT_API_URL = 'https://sumlator.com';
const DEFAULT_TIMEOUT_MS = 25_000;
const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';

export const GRADE_SCORE = {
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

const SARIF_RULES = [
  {
    id: 'SUMLATOR-HDR-GRADE',
    name: 'HttpSecurityHeaderGrade',
    shortDescription: { text: 'HTTP security header grade below policy threshold' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-HDR-MISSING',
    name: 'MissingSecurityHeader',
    shortDescription: { text: 'Recommended HTTP security header is missing' },
    defaultConfiguration: { level: 'warning' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-EMAIL-SPF',
    name: 'MissingSpfRecord',
    shortDescription: { text: 'SPF DNS TXT record missing or unchecked' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-EMAIL-DMARC',
    name: 'MissingDmarcRecord',
    shortDescription: { text: 'DMARC DNS TXT record missing or unchecked' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-DNS-DNSSEC',
    name: 'MissingDnssec',
    shortDescription: { text: 'DNSSEC is not enabled on the domain' },
    defaultConfiguration: { level: 'warning' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-DNS-CAA',
    name: 'MissingCaaRecord',
    shortDescription: { text: 'CAA DNS record is not configured' },
    defaultConfiguration: { level: 'warning' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-TLS-INVALID',
    name: 'InvalidTlsCertificate',
    shortDescription: { text: 'SSL/TLS certificate is invalid or HTTPS is unavailable' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-TLS-EXPIRING',
    name: 'ExpiringTlsCertificate',
    shortDescription: { text: 'SSL/TLS certificate expires within 14 days' },
    defaultConfiguration: { level: 'warning' },
    helpUri: 'https://sumlator.com/developers',
  },
  {
    id: 'SUMLATOR-CVE-PASSIVE',
    name: 'PassiveCveAdvisory',
    shortDescription: { text: 'Passive version-based CVE exposure detected on web stack' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/cve',
  },
  {
    id: 'SUMLATOR-API-ERROR',
    name: 'AuditApiError',
    shortDescription: { text: 'Sumlator live inspection API returned an error' },
    defaultConfiguration: { level: 'error' },
    helpUri: 'https://sumlator.com/developers',
  },
];

export function normalizeDomain(raw) {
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

export function parseDomainsInput(singleDomain, multiDomains) {
  const rawTokens = [];
  for (const source of [singleDomain, multiDomains]) {
    if (!source || typeof source !== 'string') continue;
    for (const line of source.split(/\r?\n/)) {
      const noComment = line.split('#', 1)[0].trim();
      if (!noComment) continue;
      for (const tok of noComment.split(/[\s,;]+/)) {
        const cleaned = tok.trim();
        if (cleaned) rawTokens.push(cleaned);
      }
    }
  }
  const seen = new Set();
  const valid = [];
  const invalid = [];
  for (const tok of rawTokens) {
    const norm = normalizeDomain(tok);
    if (!norm) {
      invalid.push(tok);
    } else if (!seen.has(norm)) {
      seen.add(norm);
      valid.push(norm);
    }
  }
  return { valid, invalid };
}

export function normalizeApiUrl(raw) {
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

export function normalizeGrade(raw) {
  if (typeof raw !== 'string') return null;
  const g = raw.trim().toUpperCase();
  return Object.prototype.hasOwnProperty.call(GRADE_SCORE, g) ? g : null;
}

export function parseBoolInput(raw, defaultValue) {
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

export function extractInspectSummary(data) {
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

export function extractPassiveCves(profile) {
  const adv = profile?.security_advisories;
  if (!adv || typeof adv !== 'object') {
    return {
      total: 0,
      highConfidenceCount: 0,
      advisoryCount: 0,
      kevCount: 0,
      eolCount: 0,
      highConfidence: [],
      advisory: [],
      eolVersions: [],
      disclaimer: '',
    };
  }
  const highConfidence = Array.isArray(adv.high_confidence) ? adv.high_confidence : [];
  const advisory = Array.isArray(adv.advisory_os_backport) ? adv.advisory_os_backport : [];
  const eolVersions = Array.isArray(adv.eol_versions) ? adv.eol_versions : [];
  const summary = adv.summary || {};
  const highConfidenceCount =
    typeof summary.high_confidence_count === 'number' ? summary.high_confidence_count : highConfidence.length;
  const advisoryCount =
    typeof summary.advisory_count === 'number' ? summary.advisory_count : advisory.length;
  const kevCount =
    typeof summary.kev_count === 'number'
      ? summary.kev_count
      : [...highConfidence, ...advisory].filter((c) => c && c.is_kev).length;
  const eolCount =
    typeof summary.eol_count === 'number' ? summary.eol_count : eolVersions.length;
  const total =
    typeof summary.total === 'number' ? summary.total : highConfidenceCount + advisoryCount;

  return {
    total,
    highConfidenceCount,
    advisoryCount,
    kevCount,
    eolCount,
    highConfidence,
    advisory,
    eolVersions,
    disclaimer: typeof adv.disclaimer === 'string' ? adv.disclaimer : '',
  };
}

export function evaluateGradeGate(actualGrade, { failOnGrade, minGrade }) {
  const actualScore = actualGrade ? GRADE_SCORE[actualGrade] : 0;
  let requiredMinScore = 0;
  let policyLabel = 'Any';

  if (minGrade && GRADE_SCORE[minGrade]) {
    requiredMinScore = Math.max(requiredMinScore, GRADE_SCORE[minGrade]);
    policyLabel = `>= ${minGrade}`;
  }
  if (failOnGrade && GRADE_SCORE[failOnGrade]) {
    const failThresholdScore = GRADE_SCORE[failOnGrade] + 1;
    if (failThresholdScore > requiredMinScore) {
      requiredMinScore = failThresholdScore;
      policyLabel = `> ${failOnGrade} (fail on <= ${failOnGrade})`;
    }
  }
  if (requiredMinScore === 0) {
    requiredMinScore = GRADE_SCORE.C;
    policyLabel = '> D (fail on <= D)';
  }
  return {
    passed: actualScore >= requiredMinScore,
    actual: actualGrade || 'N/A',
    expected: policyLabel,
  };
}

export function evaluateDomainAudit({ domain, inspectSummary, profile, profileError = null, policy }) {
  const cves = extractPassiveCves(profile);
  const gradeEval = evaluateGradeGate(inspectSummary.securityGrade, policy);

  const checks = [
    {
      name: 'security_grade',
      label: 'HTTP Security Grade',
      passed: gradeEval.passed,
      actual: gradeEval.actual,
      expected: gradeEval.expected,
    },
  ];

  if (policy.requireSpf) {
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

  if (policy.requireDmarc) {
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

  if (policy.requireDnssec) {
    checks.push({
      name: 'dnssec',
      label: 'DNSSEC',
      passed: inspectSummary.hasDnssec === true,
      actual: inspectSummary.hasDnssec === true ? 'Enabled' : missingOrUnchecked(inspectSummary.hasDnssec),
      expected: 'Required',
    });
  }

  if (policy.requireCaa) {
    checks.push({
      name: 'caa',
      label: 'CAA Record',
      passed: inspectSummary.hasCaa === true,
      actual: inspectSummary.hasCaa === true ? 'Present' : missingOrUnchecked(inspectSummary.hasCaa),
      expected: 'Required',
    });
  }

  if (policy.failOnCve) {
    if (profileError) {
      checks.push({
        name: 'passive_cve',
        label: 'Passive CVE Gate',
        passed: false,
        actual: `Unchecked (${profileError})`,
        expected: '0 high-confidence / KEV CVEs',
      });
    } else {
      const blockingCves = cves.highConfidenceCount + (cves.kevCount > cves.highConfidenceCount ? cves.kevCount - cves.highConfidenceCount : 0);
      checks.push({
        name: 'passive_cve',
        label: 'Passive CVE Gate',
        passed: blockingCves === 0 && cves.kevCount === 0,
        actual:
          cves.total === 0
            ? '0 CVEs'
            : `${cves.highConfidenceCount} high-confidence · ${cves.kevCount} KEV · ${cves.advisoryCount} advisory`,
        expected: '0 high-confidence / KEV CVEs',
      });
    }
  }

  const failures = checks.filter((c) => !c.passed);
  return {
    domain,
    passed: failures.length === 0,
    checks,
    failures,
    inspectSummary,
    profile,
    profileError,
    cves,
    apiError: null,
  };
}

function fingerprintFor(parts) {
  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 32);
}

export function buildSarifLog(domainResults, { apiUrl = DEFAULT_API_URL } = {}) {
  const results = [];

  for (const dr of domainResults) {
    const artifactUri = `domains/${dr.domain}`;
    const addResult = (ruleId, level, text, extraProps = {}, keySuffix = '') => {
      results.push({
        ruleId,
        level,
        message: { text },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: artifactUri },
              region: { startLine: 1 },
            },
          },
        ],
        partialFingerprints: {
          primaryLocationLineHash: fingerprintFor([ruleId, dr.domain, keySuffix || text]),
        },
        properties: {
          domain: dr.domain,
          reportUrl: `${apiUrl}/audit/${dr.domain}`,
          ...extraProps,
        },
      });
    };

    if (dr.apiError) {
      addResult('SUMLATOR-API-ERROR', 'error', `Sumlator inspection failed for ${dr.domain}: ${dr.apiError}`, {}, 'api-error');
      continue;
    }

    if (dr.profileError) {
      const cveCheck = dr.checks.find((c) => c.name === 'passive_cve');
      addResult(
        'SUMLATOR-API-ERROR',
        cveCheck && !cveCheck.passed ? 'error' : 'warning',
        `Sumlator domain profile / CVE lookup failed for ${dr.domain}: ${dr.profileError}`,
        {},
        'profile-error',
      );
    }

    const { inspectSummary, checks, cves } = dr;
    const gradeCheck = checks.find((c) => c.name === 'security_grade');
    if (gradeCheck && !gradeCheck.passed) {
      addResult(
        'SUMLATOR-HDR-GRADE',
        'error',
        `HTTP security header grade for ${dr.domain} is ${gradeCheck.actual} (policy: ${gradeCheck.expected}).`,
        { securityGrade: gradeCheck.actual, policy: gradeCheck.expected },
        'grade',
      );
    }

    if (inspectSummary.securityHeaders) {
      for (const [key, label] of SECURITY_HEADER_LABELS) {
        if (inspectSummary.securityHeaders[key] === false) {
          addResult(
            'SUMLATOR-HDR-MISSING',
            'warning',
            `Missing HTTP security header ${label} on ${dr.domain}.`,
            { header: key },
            `hdr:${key}`,
          );
        }
      }
    }

    const spfCheck = checks.find((c) => c.name === 'spf');
    if (spfCheck && !spfCheck.passed) {
      addResult('SUMLATOR-EMAIL-SPF', 'error', `SPF check failed for ${dr.domain}: ${spfCheck.actual}.`, {}, 'spf');
    }

    const dmarcCheck = checks.find((c) => c.name === 'dmarc');
    if (dmarcCheck && !dmarcCheck.passed) {
      addResult('SUMLATOR-EMAIL-DMARC', 'error', `DMARC check failed for ${dr.domain}: ${dmarcCheck.actual}.`, {}, 'dmarc');
    }

    const dnssecCheck = checks.find((c) => c.name === 'dnssec');
    if (dnssecCheck && !dnssecCheck.passed) {
      addResult('SUMLATOR-DNS-DNSSEC', 'error', `DNSSEC check failed for ${dr.domain}: ${dnssecCheck.actual}.`, {}, 'dnssec');
    }

    const caaCheck = checks.find((c) => c.name === 'caa');
    if (caaCheck && !caaCheck.passed) {
      addResult('SUMLATOR-DNS-CAA', 'error', `CAA check failed for ${dr.domain}: ${caaCheck.actual}.`, {}, 'caa');
    }

    if (inspectSummary.sslAuthorized === false) {
      addResult(
        'SUMLATOR-TLS-INVALID',
        'error',
        `SSL/TLS certificate validation failed for ${dr.domain}: ${inspectSummary.sslError || 'unauthorized'}.`,
        {},
        'tls-invalid',
      );
    } else if (inspectSummary.httpsMissing) {
      addResult(
        'SUMLATOR-TLS-INVALID',
        'error',
        `No working HTTPS on ${dr.domain}: port 443 refused the connection or TLS handshake failed.`,
        {},
        'https-missing',
      );
    } else if (inspectSummary.sslDaysRemaining !== null && inspectSummary.sslDaysRemaining <= 14) {
      addResult(
        'SUMLATOR-TLS-EXPIRING',
        'warning',
        `SSL/TLS certificate for ${dr.domain} expires in ${inspectSummary.sslDaysRemaining} day(s).`,
        { sslDaysRemaining: inspectSummary.sslDaysRemaining },
        'tls-expiring',
      );
    }

    for (const cve of cves.highConfidence) {
      addResult(
        'SUMLATOR-CVE-PASSIVE',
        'error',
        `Passive CVE ${cve.cve_id} (${cve.tech_slug} ${cve.detected_version || ''}, CVSS ${cve.cvss_score ?? 'N/A'}${cve.is_kev ? ', CISA KEV' : ''}): ${cve.title || 'Known vulnerability'}`,
        {
          cveId: cve.cve_id,
          techSlug: cve.tech_slug,
          detectedVersion: cve.detected_version,
          confidenceTier: 'high',
          cvssScore: cve.cvss_score ?? null,
          isKev: Boolean(cve.is_kev),
        },
        `cve:${cve.cve_id}`,
      );
    }
    for (const cve of cves.advisory) {
      addResult(
        'SUMLATOR-CVE-PASSIVE',
        cve.is_kev ? 'error' : 'warning',
        `Advisory passive CVE ${cve.cve_id} (${cve.tech_slug} ${cve.detected_version || ''}, CVSS ${cve.cvss_score ?? 'N/A'}${cve.is_kev ? ', CISA KEV' : ''}): ${cve.title || 'Advisory vulnerability'}`,
        {
          cveId: cve.cve_id,
          techSlug: cve.tech_slug,
          detectedVersion: cve.detected_version,
          confidenceTier: 'advisory',
          cvssScore: cve.cvss_score ?? null,
          isKev: Boolean(cve.is_kev),
        },
        `cve:${cve.cve_id}`,
      );
    }
  }

  return {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Sumlator Security Audit',
            version: VERSION,
            informationUri: `${apiUrl}/developers`,
            rules: SARIF_RULES,
          },
        },
        results,
      },
    ],
  };
}

export function buildStepSummaryMarkdown({
  domain,
  apiUrl,
  passed,
  badgeMarkdown,
  checks,
  inspectSummary,
  profile,
  profileError = null,
  cves,
  apiError,
}) {
  const statusLabel = passed ? 'PASS' : 'FAIL';
  const statusIcon = passed ? '✅' : '❌';
  const auditUrl = `${apiUrl}/audit/${domain}`;
  const siteUrl = `${apiUrl}/site/${domain}`;

  if (apiError) {
    return [
      `## ❌ Sumlator Security Audit: \`${domain}\` — **ERROR**`,
      '',
      `> Inspection API error: ${escapeMarkdownCell(apiError)}`,
      '',
      `Full report: [${auditUrl}](${auditUrl})`,
    ].join('\n');
  }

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

  const dnssecSummary =
    inspectSummary.hasDnssec === true ? 'Enabled' : missingOrUnchecked(inspectSummary.hasDnssec);
  const caaSummary =
    inspectSummary.hasCaa === true ? 'Present' : missingOrUnchecked(inspectSummary.hasCaa);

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
    `| TLS Expiry | ${escapeMarkdownCell(inspectSummary.sslValidTo ? String(inspectSummary.sslValidTo).slice(0, 10) : '—')} |`,
    `| TLS Issuer | ${escapeMarkdownCell(inspectSummary.sslIssuer || '—')} |`,
    `| SPF | ${spfSummary} |`,
    `| DMARC | ${dmarcSummary} |`,
    `| DNSSEC | ${escapeMarkdownCell(dnssecSummary)} |`,
    `| CAA | ${escapeMarkdownCell(caaSummary)} |`,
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

  const resolvedCves = cves || extractPassiveCves(profile);
  const allCves = [...resolvedCves.highConfidence, ...resolvedCves.advisory];
  lines.push('', '### Passive CVE Findings', '');
  if (profileError) {
    lines.push(`⚠️ Passive CVE lookup failed (${escapeMarkdownCell(profileError)}) — CVE status could not be verified.`);
  } else if (allCves.length === 0) {
    lines.push('No passive CVE advisories detected for the observed web stack.');
  } else {
    lines.push(
      '| CVE ID | Tech / Version | Confidence | CVSS | KEV | Title |',
      '| --- | --- | :---: | :---: | :---: | --- |',
    );
    for (const c of allCves.slice(0, 20)) {
      lines.push(
        `| [\`${escapeMarkdownCell(c.cve_id)}\`](${apiUrl}/cve/${encodeURIComponent(c.cve_id)}) | ${escapeMarkdownCell(`${c.tech_slug || '—'} ${c.detected_version || ''}`.trim())} | ${escapeMarkdownCell(c.confidence_tier || 'advisory')} | ${c.cvss_score != null ? c.cvss_score : '—'} | ${c.is_kev ? '🚨 KEV' : '—'} | ${escapeMarkdownCell(c.title || '—')} |`,
      );
    }
    if (resolvedCves.disclaimer) {
      lines.push('', `> ${resolvedCves.disclaimer}`);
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
    `Full audit report: [${auditUrl}](${auditUrl}) · Domain profile: [${siteUrl}](${siteUrl}) · Audited at \`${inspectSummary.checkedAt}\``,
  );

  return lines.join('\n');
}

export function buildMultiDomainSummaryMarkdown(domainResults, { apiUrl = DEFAULT_API_URL } = {}) {
  if (domainResults.length === 1) {
    const dr = domainResults[0];
    const badgeMarkdown = `[![Sumlator Security](${apiUrl}/badge/${dr.domain}.svg?style=security)](${apiUrl}/site/${dr.domain})`;
    return buildStepSummaryMarkdown({
      ...dr,
      apiUrl,
      badgeMarkdown,
    });
  }

  const passedCount = domainResults.filter((r) => r.passed).length;
  const overallIcon = passedCount === domainResults.length ? '✅' : '❌';
  const lines = [
    `## ${overallIcon} Sumlator Security Audit (${passedCount}/${domainResults.length} domains passed)`,
    '',
    '| Domain | Status | Grade | SPF | DMARC | DNSSEC | CAA | TLS | Passive CVEs | Report |',
    '| --- | :---: | :---: | :---: | :---: | :---: | :---: | --- | :---: | --- |',
  ];

  for (const dr of domainResults) {
    const auditUrl = `${apiUrl}/audit/${dr.domain}`;
    if (dr.apiError) {
      lines.push(
        `| \`${dr.domain}\` | ❌ Error | — | — | — | — | — | ${escapeMarkdownCell(dr.apiError)} | — | [Audit](${auditUrl}) |`,
      );
      continue;
    }
    const s = dr.inspectSummary;
    const tlsText =
      s.sslAuthorized === true
        ? `Valid${s.sslDaysRemaining !== null ? ` (${s.sslDaysRemaining}d)` : ''}`
        : s.sslAuthorized === false
          ? 'Invalid'
          : s.httpsMissing
            ? 'No HTTPS'
            : 'Unchecked';
    const cveText = dr.profileError
      ? 'Unchecked (API error)'
      : dr.cves.total === 0
        ? '0'
        : `${dr.cves.highConfidenceCount} high / ${dr.cves.advisoryCount} adv${dr.cves.kevCount ? ` (${dr.cves.kevCount} KEV)` : ''}`;

    lines.push(
      `| \`${dr.domain}\` | ${dr.passed ? '✅ Pass' : '❌ Fail'} | **${s.securityGrade || 'N/A'}** | ${yesNo(s.spfPresent)} | ${yesNo(s.dmarcPresent)} | ${yesNo(s.hasDnssec)} | ${yesNo(s.hasCaa)} | ${escapeMarkdownCell(tlsText)} | ${escapeMarkdownCell(cveText)} | [Audit](${auditUrl}) |`,
    );
  }

  lines.push('');
  for (const dr of domainResults) {
    const badgeMarkdown = `[![Sumlator Security](${apiUrl}/badge/${dr.domain}.svg?style=security)](${apiUrl}/site/${dr.domain})`;
    lines.push(
      '<details>',
      `<summary>${dr.passed ? '✅' : '❌'} Details for <code>${dr.domain}</code></summary>`,
      '',
      buildStepSummaryMarkdown({ ...dr, apiUrl, badgeMarkdown }),
      '',
      '</details>',
      '',
    );
  }

  return lines.join('\n');
}

async function auditSingleDomain(domain, { apiUrl, apiKey, policy }) {
  const inspectUrl = `${apiUrl}/api/v1/live/inspect?domain=${encodeURIComponent(domain)}`;
  const profileUrl = `${apiUrl}/api/v1/domain/${encodeURIComponent(domain)}`;

  const [inspectSettled, profileSettled] = await Promise.allSettled([
    fetchJson(inspectUrl, { apiKey }),
    fetchJson(profileUrl, { apiKey, timeoutMs: 12_000 }),
  ]);

  if (inspectSettled.status === 'rejected') {
    const msg = inspectSettled.reason instanceof Error ? inspectSettled.reason.message : String(inspectSettled.reason);
    return {
      domain,
      passed: false,
      checks: [],
      failures: [{ label: 'Live Inspect API', actual: msg, expected: 'HTTP 200' }],
      inspectSummary: null,
      profile: null,
      cves: extractPassiveCves(null),
      apiError: msg,
    };
  }

  const inspectRes = inspectSettled.value;
  if (!inspectRes.ok || !inspectRes.json) {
    const apiMsg =
      (inspectRes.json && typeof inspectRes.json.message === 'string' && inspectRes.json.message) ||
      (inspectRes.json && typeof inspectRes.json.error === 'string' && inspectRes.json.error) ||
      inspectRes.statusText ||
      `HTTP ${inspectRes.status}`;
    const msg = `Sumlator live inspect failed (${inspectRes.status}): ${apiMsg}`;
    return {
      domain,
      passed: false,
      checks: [],
      failures: [{ label: 'Live Inspect API', actual: msg, expected: 'HTTP 200' }],
      inspectSummary: null,
      profile: null,
      cves: extractPassiveCves(null),
      apiError: msg,
    };
  }

  let profile = null;
  let profileError = null;
  if (profileSettled.status === 'rejected') {
    profileError =
      profileSettled.reason instanceof Error ? profileSettled.reason.message : String(profileSettled.reason);
  } else if (profileSettled.value.ok && profileSettled.value.json) {
    profile = profileSettled.value.json;
  } else if (profileSettled.value.status !== 404) {
    const pRes = profileSettled.value;
    const pMsg =
      (pRes.json && typeof pRes.json.message === 'string' && pRes.json.message) ||
      (pRes.json && typeof pRes.json.error === 'string' && pRes.json.error) ||
      pRes.statusText ||
      `HTTP ${pRes.status}`;
    profileError = `Profile API failed (${pRes.status}): ${pMsg}`;
  }

  const inspectSummary = extractInspectSummary(inspectRes.json);
  return evaluateDomainAudit({ domain, inspectSummary, profile, profileError, policy });
}

export async function runAuditAction(env = process.env, argv = process.argv) {
  const { valid: domains, invalid } = parseDomainsInput(
    env.INPUT_DOMAIN || argv[2] || '',
    env.INPUT_DOMAINS || '',
  );
  if (invalid.length > 0) {
    throw new Error(`Invalid domain(s): ${invalid.join(', ')}`);
  }
  if (domains.length === 0) {
    throw new Error('Missing "domain" or "domains" input.');
  }

  const rawFailOnGrade = (env.INPUT_FAIL_ON_GRADE || '').trim();
  const rawMinGrade = (env.INPUT_MIN_SECURITY_GRADE || '').trim();
  const failOnGrade = rawFailOnGrade ? normalizeGrade(rawFailOnGrade) : null;
  const minGrade = rawMinGrade ? normalizeGrade(rawMinGrade) : null;

  if (rawFailOnGrade && !failOnGrade) {
    throw new Error(`Invalid "fail-on-grade" input "${rawFailOnGrade}". Expected one of: A+, A, B, C, D, F`);
  }
  if (rawMinGrade && !minGrade) {
    throw new Error(`Invalid "min-security-grade" input "${rawMinGrade}". Expected one of: A+, A, B, C, D, F`);
  }

  const policy = {
    failOnGrade: failOnGrade || (minGrade ? null : 'D'),
    minGrade,
    failOnCve: parseBoolInput(env.INPUT_FAIL_ON_CVE, false),
    requireSpf: parseBoolInput(env.INPUT_REQUIRE_SPF, true),
    requireDmarc: parseBoolInput(env.INPUT_REQUIRE_DMARC, true),
    requireDnssec: parseBoolInput(env.INPUT_REQUIRE_DNSSEC, false),
    requireCaa: parseBoolInput(env.INPUT_REQUIRE_CAA, false),
  };

  const apiUrl = normalizeApiUrl(env.INPUT_API_URL || env.SUMLATOR_API_URL || DEFAULT_API_URL);
  const apiKey = (env.INPUT_API_KEY || env.SUMLATOR_API_KEY || '').trim();
  const sarifFile = (env.INPUT_SARIF_FILE || '').trim();

  // Audit sequentially or in small batches of 4 to avoid overwhelming live inspect
  const domainResults = [];
  for (let i = 0; i < domains.length; i += 4) {
    const batch = domains.slice(i, i + 4);
    const settled = await Promise.all(
      batch.map((d) => auditSingleDomain(d, { apiUrl, apiKey, policy })),
    );
    domainResults.push(...settled);
  }

  const allPassed = domainResults.every((r) => r.passed);
  const primary = domainResults[0];
  const totalCveCount = domainResults.reduce((sum, r) => sum + (r.cves?.total || 0), 0);

  const badgeMarkdown = `[![Sumlator Security](${apiUrl}/badge/${primary.domain}.svg?style=security)](${apiUrl}/site/${primary.domain})`;
  const globalRankOut =
    primary.profile && typeof primary.profile.global_rank === 'number' && Number.isFinite(primary.profile.global_rank)
      ? String(primary.profile.global_rank)
      : '';

  if (sarifFile) {
    const sarif = buildSarifLog(domainResults, { apiUrl });
    const resolvedSarif = path.resolve(process.cwd(), sarifFile);
    mkdirSync(path.dirname(resolvedSarif), { recursive: true });
    writeFileSync(resolvedSarif, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');
  }

  setGitHubOutput('security-grade', primary.inspectSummary?.securityGrade || 'N/A');
  setGitHubOutput('global-rank', globalRankOut);
  setGitHubOutput('badge-markdown', badgeMarkdown);
  setGitHubOutput('cve-count', String(totalCveCount));
  setGitHubOutput('sarif-file', sarifFile);
  setGitHubOutput('passed', allPassed ? 'true' : 'false');

  const summaryMd = buildMultiDomainSummaryMarkdown(domainResults, { apiUrl });
  appendStepSummary(summaryMd);

  for (const dr of domainResults) {
    if (dr.apiError) {
      console.log(`::error::Sumlator audit error for ${dr.domain}: ${escapeAnnotation(dr.apiError)}`);
      continue;
    }

    const s = dr.inspectSummary;
    if (s.sslAuthorized === false) {
      console.log(
        `::warning::SSL/TLS certificate validation failed for ${dr.domain}: ${escapeAnnotation(s.sslError || 'unauthorized')}`,
      );
    } else if (s.httpsMissing) {
      console.log(`::warning::No working HTTPS on ${dr.domain}: port 443 refused the connection or the TLS handshake.`);
    } else if (s.sslDaysRemaining !== null && s.sslDaysRemaining <= 14) {
      console.log(
        `::warning::SSL/TLS certificate for ${dr.domain} expires in ${s.sslDaysRemaining} day(s).`,
      );
    }

    console.log(`Sumlator Security Audit — ${dr.domain}`);
    console.log(`  Security Grade : ${s.securityGrade || 'N/A'}`);
    console.log(
      `  SPF            : ${s.spfPresent === true ? 'Present' : missingOrUnchecked(s.spfPresent)}${policy.requireSpf ? ' (required)' : ''}`,
    );
    console.log(
      `  DMARC          : ${s.dmarcPresent === true ? 'Present' : missingOrUnchecked(s.dmarcPresent)}${policy.requireDmarc ? ' (required)' : ''}`,
    );
    console.log(`  DNSSEC / CAA   : ${yesNo(s.hasDnssec)} / ${yesNo(s.hasCaa)}`);
    console.log(
      `  Passive CVEs   : ${dr.cves.total} (${dr.cves.highConfidenceCount} high-confidence, ${dr.cves.kevCount} KEV)`,
    );

    if (!dr.passed) {
      for (const fail of dr.failures) {
        console.log(
          `::error::Sumlator audit failed [${dr.domain} · ${fail.label}]: got ${escapeAnnotation(fail.actual)}, expected ${escapeAnnotation(fail.expected)}`,
        );
      }
    } else {
      console.log(
        `::notice::Sumlator audit passed for ${dr.domain} (Grade ${s.securityGrade}, SPF=${yesNo(s.spfPresent)}, DMARC=${yesNo(s.dmarcPresent)}, CVEs=${dr.cves.total}).`,
      );
    }
  }

  return allPassed ? 0 : 1;
}

if (process.env.SUMLATOR_ACTION_NO_AUTO_RUN !== '1') {
  runAuditAction(process.env, process.argv)
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      const message = err instanceof Error ? err.message : String(err);
      console.log(`::error::Sumlator audit error: ${escapeAnnotation(message)}`);
      process.exitCode = 1;
    });
}
