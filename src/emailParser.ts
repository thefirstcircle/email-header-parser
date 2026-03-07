export interface EmailHeader {
  name: string;
  value: string;
}

export interface ReceivedHop {
  raw: string;
  from?: string;
  fromIp?: string;
  by?: string;
  with?: string;
  id?: string;
  timestamp?: string; // ISO string
  delay?: number;     // seconds relative to next hop (chronologically later hop)
}

export interface AuthResult {
  protocol: string; // spf, dkim, dmarc, arc
  result: string;   // pass, fail, softfail, none, neutral, permerror, temperror
  details?: string;
}

export interface ParsedEmail {
  headers: EmailHeader[];
  from?: string;
  to?: string;
  cc?: string;
  subject?: string;
  date?: string;
  messageId?: string;
  returnPath?: string;
  replyTo?: string;
  xMailer?: string;
  receivedHops: ReceivedHop[];
  authResults: AuthResult[];
  spamScore?: number;
  spamStatus?: string;
  securityWarnings: string[];
  dmarcAlignment?: DmarcAlignment;
  dkimDetails: DkimDetail[];
  arcChain: ArcHop[];
  forwarding: ForwardingInfo;
}

export interface DmarcAlignment {
  fromDomain: string;
  spfDomain?: string;
  spfResult?: string;
  spfAligned: boolean | null;
  dkimDomain?: string;
  dkimResult?: string;
  dkimAligned: boolean | null;
  dmarcResult?: string;
  dmarcPolicy?: string;
  verdict: string;
}

export interface DkimDetail {
  domain: string;
  selector: string;
  algorithm: string;
  canonicalization: string;
  signedHeaders: string[];
  fromSigned: boolean;
}

export interface ArcHop {
  instance: number;
  sealResult?: string;
  authResults: AuthResult[];
}

export interface ForwardingInfo {
  isMailingList: boolean;
  listId?: string;
  listHeaders: string[];
  isForwarded: boolean;
  forwardingIndicators: string[];
}

export function parseEmail(text: string): ParsedEmail {
  const headerText = extractHeaderSection(text);
  const headers = parseHeaders(headerText);

  const get = (name: string) =>
    headers.find(h => h.name.toLowerCase() === name.toLowerCase())?.value;
  const getAll = (name: string) =>
    headers.filter(h => h.name.toLowerCase() === name.toLowerCase()).map(h => h.value);

  const receivedHops = parseReceivedChain(getAll('Received'));
  const authResults = parseAuthResults(getAll('Authentication-Results'));
  const dkimDetails = parseDkimSignatures(getAll('DKIM-Signature'));
  const arcChain = parseArcChain(getAll('ARC-Seal'), getAll('ARC-Authentication-Results'));
  const forwarding = parseForwarding(headers);

  const rawSubject = get('Subject');
  const subject = rawSubject ? decodeRfc2047(rawSubject) : undefined;

  const spamScore = parseSpamScore(get('X-Spam-Score') ?? get('X-SpamScore'));
  const spamStatus = get('X-Spam-Status');

  const securityWarnings = buildSecurityWarnings(
    get('From'),
    get('Return-Path'),
    authResults,
    spamStatus,
  );

  const dmarcAlignment = buildDmarcAlignment(
    get('From'),
    get('Return-Path'),
    authResults,
    dkimDetails,
    getAll('Authentication-Results'),
  );

  return {
    headers,
    from: get('From'),
    to: get('To'),
    cc: get('Cc'),
    subject,
    date: get('Date'),
    messageId: get('Message-ID'),
    returnPath: get('Return-Path'),
    replyTo: get('Reply-To'),
    xMailer: get('X-Mailer'),
    receivedHops,
    authResults,
    spamScore,
    spamStatus,
    securityWarnings,
    dmarcAlignment,
    dkimDetails,
    arcChain,
    forwarding,
  };
}

// ---------------------------------------------------------------------------
// Header extraction + parsing
// ---------------------------------------------------------------------------

function extractHeaderSection(text: string): string {
  const match = text.match(/^([\s\S]*?)\r?\n\r?\n/);
  return match ? match[1] : text;
}

function parseHeaders(headerText: string): EmailHeader[] {
  const lines = headerText.split(/\r?\n/);
  const rawHeaders: string[] = [];

  for (const line of lines) {
    if (/^[ \t]/.test(line) && rawHeaders.length > 0) {
      // Folded continuation line
      rawHeaders[rawHeaders.length - 1] += ' ' + line.trim();
    } else if (line.trim()) {
      rawHeaders.push(line);
    }
  }

  const headers: EmailHeader[] = [];
  for (const raw of rawHeaders) {
    const colonIdx = raw.indexOf(':');
    if (colonIdx === -1) { continue; }
    headers.push({
      name: raw.slice(0, colonIdx).trim(),
      value: raw.slice(colonIdx + 1).trim(),
    });
  }
  return headers;
}

// ---------------------------------------------------------------------------
// Received chain
// ---------------------------------------------------------------------------

function parseReceivedChain(rawHeaders: string[]): ReceivedHop[] {
  const hops: ReceivedHop[] = rawHeaders.map(raw => {
    const hop: ReceivedHop = { raw };

    const fromMatch = raw.match(/\bfrom\s+(\S+)\s*(?:\(([^)]*)\))?/i);
    if (fromMatch) {
      hop.from = fromMatch[1];
      if (fromMatch[2]) {
        // Match bracketed IPv4 first, then bare IPv4, then bracketed IPv6
        const ipMatch = fromMatch[2].match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]|\b(\d{1,3}(?:\.\d{1,3}){3})\b|\[IPv6:([^\]]+)\]/i);
        if (ipMatch) { hop.fromIp = ipMatch[1] ?? ipMatch[2] ?? ipMatch[3]; }
      }
    }

    const byMatch = raw.match(/\bby\s+(\S+)/i);
    if (byMatch) { hop.by = byMatch[1]; }

    const withMatch = raw.match(/\bwith\s+(\S+)/i);
    if (withMatch) { hop.with = withMatch[1]; }

    const idMatch = raw.match(/\bid\s+(\S+)/i);
    if (idMatch) { hop.id = idMatch[1].replace(/;$/, ''); }

    // Timestamp is after the last semicolon
    const tsMatch = raw.match(/;\s*(.+)$/);
    if (tsMatch) {
      const d = new Date(tsMatch[1].trim());
      if (!isNaN(d.getTime())) { hop.timestamp = d.toISOString(); }
    }

    return hop;
  });

  // Received headers are newest-first. Calculate delay from each hop to the
  // next (chronologically later) hop.
  for (let i = 0; i < hops.length - 1; i++) {
    const curr = hops[i];
    const next = hops[i + 1]; // older hop
    if (curr.timestamp && next.timestamp) {
      const ms = new Date(curr.timestamp).getTime() - new Date(next.timestamp).getTime();
      curr.delay = Math.max(0, Math.round(ms / 1000));
    }
  }

  return hops;
}

// ---------------------------------------------------------------------------
// Authentication-Results
// ---------------------------------------------------------------------------

const AUTH_PROTOCOLS = new Set(['dkim', 'spf', 'dmarc', 'arc', 'bimi']);
const AUTH_RESULTS_RE = /\b([\w-]+)=(pass|fail|softfail|none|neutral|permerror|temperror|hardfail|best_guess_pass)\b/gi;

function parseAuthResults(rawHeaders: string[]): AuthResult[] {
  const results: AuthResult[] = [];
  for (const raw of rawHeaders) {
    let m: RegExpExecArray | null;
    AUTH_RESULTS_RE.lastIndex = 0;
    while ((m = AUTH_RESULTS_RE.exec(raw)) !== null) {
      const protocol = m[1].toLowerCase();
      if (AUTH_PROTOCOLS.has(protocol)) {
        results.push({ protocol, result: m[2].toLowerCase(), details: m[0] });
      }
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// Spam score
// ---------------------------------------------------------------------------

function parseSpamScore(raw: string | undefined): number | undefined {
  if (!raw) { return undefined; }
  const n = parseFloat(raw);
  return isNaN(n) ? undefined : n;
}

// ---------------------------------------------------------------------------
// Security warnings
// ---------------------------------------------------------------------------

function buildSecurityWarnings(
  from: string | undefined,
  returnPath: string | undefined,
  authResults: AuthResult[],
  spamStatus: string | undefined,
): string[] {
  const warnings: string[] = [];

  const fromDomain = extractDomain(from ?? '');
  const rpDomain = extractDomain(returnPath ?? '');
  if (fromDomain && rpDomain && fromDomain !== rpDomain) {
    warnings.push(`From domain (${fromDomain}) does not match Return-Path domain (${rpDomain})`);
  }

  for (const ar of authResults) {
    if (ar.protocol === 'spf' && ['fail', 'softfail', 'permerror'].includes(ar.result)) {
      warnings.push(`SPF ${ar.result}`);
    }
    if (ar.protocol === 'dkim' && ar.result !== 'pass') {
      warnings.push(`DKIM ${ar.result}`);
    }
    if (ar.protocol === 'dmarc' && ar.result !== 'pass') {
      warnings.push(`DMARC ${ar.result}`);
    }
  }

  if (spamStatus?.match(/^yes\b/i)) {
    warnings.push('Message flagged as spam by receiving server');
  }

  return warnings;
}

function extractDomain(str: string): string {
  const addr = str.match(/<([^>]+)>/)?.[1] ?? str.match(/[\w.+\-]+@[\w.\-]+/)?.[0] ?? '';
  return addr.split('@')[1]?.toLowerCase() ?? '';
}

// ---------------------------------------------------------------------------
// DKIM signature parsing
// ---------------------------------------------------------------------------

function dkimTag(raw: string, tag: string): string {
  const m = raw.match(new RegExp(`(?:^|;)\\s*${tag}=([^;]+)`, 'i'));
  return m ? m[1].trim() : '';
}

function parseDkimSignatures(rawHeaders: string[]): DkimDetail[] {
  return rawHeaders.flatMap(raw => {
    const domain = dkimTag(raw, 'd');
    if (!domain) { return []; }
    const hRaw = dkimTag(raw, 'h');
    const signedHeaders = hRaw ? hRaw.split(':').map(h => h.trim().toLowerCase()) : [];
    return [{
      domain,
      selector: dkimTag(raw, 's'),
      algorithm: dkimTag(raw, 'a') || 'rsa-sha256',
      canonicalization: dkimTag(raw, 'c') || 'simple/simple',
      signedHeaders,
      fromSigned: signedHeaders.includes('from'),
    }];
  });
}

// ---------------------------------------------------------------------------
// DMARC alignment
// ---------------------------------------------------------------------------

function orgDomain(domain: string): string {
  const parts = domain.toLowerCase().split('.');
  return parts.length >= 2 ? parts.slice(-2).join('.') : domain.toLowerCase();
}

function buildDmarcAlignment(
  fromRaw: string | undefined,
  returnPath: string | undefined,
  authResults: AuthResult[],
  dkimDetails: DkimDetail[],
  rawAuthHeaders: string[],
): DmarcAlignment | undefined {
  const fromDomain = extractDomain(fromRaw ?? '');
  if (!fromDomain) { return undefined; }
  const fromOrg = orgDomain(fromDomain);

  const spfAuth = authResults.find(a => a.protocol === 'spf');
  const spfDomain = extractDomain(returnPath ?? '');
  const spfAligned = spfAuth
    ? (spfDomain ? orgDomain(spfDomain) === fromOrg : false)
    : null;

  const dkimAuth = authResults.find(a => a.protocol === 'dkim');
  let dkimDomain: string | undefined;
  let dkimAligned: boolean | null = null;
  if (dkimAuth || dkimDetails.length > 0) {
    // Try to get d= from Authentication-Results details first
    for (const raw of rawAuthHeaders) {
      const m = raw.match(/header\.d=([\w.\-]+)/i);
      if (m) { dkimDomain = m[1]; break; }
    }
    if (!dkimDomain) { dkimDomain = dkimDetails[0]?.domain; }
    dkimAligned = dkimDomain ? orgDomain(dkimDomain) === fromOrg : false;
  }

  // Extract DMARC policy from raw Authentication-Results
  let dmarcPolicy: string | undefined;
  for (const raw of rawAuthHeaders) {
    const m = raw.match(/dmarc=\w+[^;]*\bp=(\w+)/i);
    if (m) { dmarcPolicy = m[1].toUpperCase(); break; }
  }

  const dmarcAuth = authResults.find(a => a.protocol === 'dmarc');
  const dmarcResult = dmarcAuth?.result;

  // Build plain-English verdict
  let verdict: string;
  if (dmarcResult === 'pass') {
    const via: string[] = [];
    if (spfAligned && spfAuth?.result === 'pass') { via.push('SPF'); }
    if (dkimAligned && dkimAuth?.result === 'pass') { via.push('DKIM'); }
    verdict = `DMARC passed${via.length ? ` via ${via.join(' and ')}` : ''}`;
    if (dmarcPolicy === 'NONE') { verdict += ' (monitoring mode — p=none)'; }
  } else if (dmarcResult === 'fail' || dmarcResult === 'hardfail') {
    const reasons: string[] = [];
    if (spfAuth) {
      if (spfAuth.result !== 'pass') { reasons.push(`SPF ${spfAuth.result}`); }
      else if (!spfAligned) { reasons.push(`SPF passed but didn't align (${spfDomain} vs ${fromDomain})`); }
    } else { reasons.push('no SPF result'); }
    if (dkimAuth) {
      if (dkimAuth.result !== 'pass') { reasons.push(`DKIM ${dkimAuth.result}`); }
      else if (!dkimAligned) { reasons.push(`DKIM passed but didn't align (${dkimDomain} vs ${fromDomain})`); }
    } else if (dkimDetails.length === 0) { reasons.push('no DKIM signature'); }
    const policy = dmarcPolicy ? ` — policy: ${dmarcPolicy}` : '';
    verdict = `DMARC failed: ${reasons.join('; ')}${policy}`;
  } else if (!dmarcAuth) {
    verdict = 'No DMARC result in headers';
  } else {
    verdict = `DMARC result: ${dmarcResult}`;
  }

  return {
    fromDomain,
    spfDomain: spfDomain || undefined,
    spfResult: spfAuth?.result,
    spfAligned,
    dkimDomain,
    dkimResult: dkimAuth?.result,
    dkimAligned,
    dmarcResult,
    dmarcPolicy,
    verdict,
  };
}

// ---------------------------------------------------------------------------
// ARC chain
// ---------------------------------------------------------------------------

function parseArcChain(arcSeals: string[], arcAuthResults: string[]): ArcHop[] {
  const hops = new Map<number, ArcHop>();

  for (const seal of arcSeals) {
    const i = parseInt(seal.match(/\bi=(\d+)/)?.[1] ?? '');
    if (isNaN(i)) { continue; }
    const cv = seal.match(/\bcv=(pass|fail|none)/i)?.[1]?.toLowerCase();
    hops.set(i, { instance: i, sealResult: cv, authResults: [] });
  }

  for (const aar of arcAuthResults) {
    const i = parseInt(aar.match(/\bi=(\d+)/)?.[1] ?? '');
    if (isNaN(i)) { continue; }
    const hop = hops.get(i) ?? { instance: i, authResults: [] };
    hop.authResults = parseAuthResultsText(aar);
    hops.set(i, hop);
  }

  return Array.from(hops.values()).sort((a, b) => a.instance - b.instance);
}

function parseAuthResultsText(raw: string): AuthResult[] {
  const results: AuthResult[] = [];
  const re = /\b([\w-]+)=(pass|fail|softfail|none|neutral|permerror|temperror|hardfail|best_guess_pass)\b/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(raw)) !== null) {
    const protocol = m[1].toLowerCase();
    if (AUTH_PROTOCOLS.has(protocol)) {
      results.push({ protocol, result: m[2].toLowerCase(), details: m[0] });
    }
  }
  return results;
}

// ---------------------------------------------------------------------------
// Forwarding / mailing list detection
// ---------------------------------------------------------------------------

function parseForwarding(headers: EmailHeader[]): ForwardingInfo {
  const get = (name: string) =>
    headers.find(h => h.name.toLowerCase() === name.toLowerCase())?.value;

  const listHeaderNames = ['list-id', 'list-unsubscribe', 'list-post', 'list-archive', 'list-help', 'list-subscribe'];
  const listHeaders = listHeaderNames
    .map(name => ({ name, value: get(name) }))
    .filter(h => h.value)
    .map(h => `${h.name}: ${h.value}`);

  const forwardingIndicators: string[] = [];
  for (const h of headers) {
    if (h.name.toLowerCase().startsWith('resent-')) {
      forwardingIndicators.push(`${h.name}: ${h.value}`);
    }
  }
  const xFwd = get('x-forwarded-to');
  if (xFwd) { forwardingIndicators.push(`X-Forwarded-To: ${xFwd}`); }
  const xOrig = get('x-original-to');
  if (xOrig) { forwardingIndicators.push(`X-Original-To: ${xOrig}`); }

  return {
    isMailingList: listHeaders.length > 0,
    listId: get('list-id'),
    listHeaders,
    isForwarded: forwardingIndicators.length > 0,
    forwardingIndicators,
  };
}

// ---------------------------------------------------------------------------
// RFC 2047 encoded-word decoding
// ---------------------------------------------------------------------------

export function decodeRfc2047(str: string): string {
  return str.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (_, charset, encoding, text) => {
    try {
      if (encoding.toUpperCase() === 'B') {
        return Buffer.from(text, 'base64').toString(
          charset.toLowerCase().replace('-', '') === 'utf8' ? 'utf8' : 'latin1',
        );
      } else {
        // Q encoding
        return text
          .replace(/_/g, ' ')
          .replace(/=([0-9A-Fa-f]{2})/g, (_: string, hex: string) =>
            String.fromCharCode(parseInt(hex, 16)),
          );
      }
    } catch {
      return str;
    }
  });
}
