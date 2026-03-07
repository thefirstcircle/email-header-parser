import * as vscode from 'vscode';
import { promises as dnsPromises } from 'dns';
import { parseEmail, ParsedEmail, ReceivedHop } from './emailParser';

export function activate(context: vscode.ExtensionContext) {
  context.subscriptions.push(
    vscode.commands.registerCommand('emailHeaderParser.showPanel', () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showErrorMessage('Open an .eml file first.');
        return;
      }
      const text = editor.document.getText();
      const parsed = parseEmail(text);
      EmailHeaderPanel.createOrShow(parsed, editor.document.fileName);
    }),
  );

  // Status bar item — always visible when an .eml is active
  const statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBarItem.command = 'emailHeaderParser.showPanel';
  statusBarItem.text = '$(mail) Parse Headers';
  statusBarItem.tooltip = 'Analyze email headers (Email: Parse Headers)';
  context.subscriptions.push(statusBarItem);

  // Notification — shown once per file per session
  const notifiedFiles = new Set<string>();

  function looksLikeEmail(text: string): boolean {
    const lines = text.split('\n').slice(0, 30);
    const emailHeaders = /^(Received|MIME-Version|Message-ID|Return-Path|Authentication-Results|DKIM-Signature|From|To|Subject|Date|Content-Type):/i;
    const anyHeader = /^[\w-]{2,}:\s/;
    let emailSpecific = 0;
    let headerCount = 0;
    for (const line of lines) {
      if (emailHeaders.test(line)) { emailSpecific++; }
      if (anyHeader.test(line)) { headerCount++; }
    }
    return emailSpecific >= 2 || (emailSpecific >= 1 && headerCount >= 4);
  }

  function tryUpgradeTxtToEml(editor: vscode.TextEditor) {
    const doc = editor.document;
    if (doc.languageId !== 'plaintext' && doc.languageId !== 'eml') { return; }
    if (doc.languageId === 'eml') {
      onEmailActivated(editor);
      return;
    }
    if (looksLikeEmail(doc.getText())) {
      vscode.languages.setTextDocumentLanguage(doc, 'eml').then(() => {
        onEmailActivated(editor);
      });
    } else {
      statusBarItem.hide();
    }
  }

  function onEmailActivated(editor: vscode.TextEditor) {
    statusBarItem.show();
    const key = editor.document.uri.toString();
    if (notifiedFiles.has(key)) { return; }
    notifiedFiles.add(key);
    vscode.window.showInformationMessage(
      'Email file detected — parse headers to analyze authentication and routing.',
      'Parse Headers',
    ).then(sel => {
      if (sel === 'Parse Headers') {
        vscode.commands.executeCommand('emailHeaderParser.showPanel');
      }
    });
  }

  function onEditorActivated(editor: vscode.TextEditor | undefined) {
    if (!editor) { statusBarItem.hide(); return; }
    const name = editor.document.fileName;
    if (name.endsWith('.eml')) {
      onEmailActivated(editor);
    } else if (name.endsWith('.txt') || editor.document.isUntitled) {
      tryUpgradeTxtToEml(editor);
    } else {
      statusBarItem.hide();
    }
  }

  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor(onEditorActivated),
  );

  // Watch for paste/edit events in plaintext files that may become emails
  context.subscriptions.push(
    vscode.workspace.onDidChangeTextDocument(e => {
      const editor = vscode.window.activeTextEditor;
      if (!editor || editor.document !== e.document) { return; }
      const name = e.document.fileName;
      if ((name.endsWith('.txt') || e.document.isUntitled) && e.document.languageId === 'plaintext') {
        tryUpgradeTxtToEml(editor);
      }
    }),
  );

  // Handle the case where a file is already active when the extension loads
  onEditorActivated(vscode.window.activeTextEditor);
}

export function deactivate() {}

// ---------------------------------------------------------------------------
// DNS helpers
// ---------------------------------------------------------------------------

async function resolveTxt(host: string, filter?: (r: string) => boolean): Promise<string | null> {
  try {
    const records = (await dnsPromises.resolveTxt(host)).map(r => r.join(''));
    return (filter ? records.find(filter) : records[0]) ?? null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Webview panel
// ---------------------------------------------------------------------------

class EmailHeaderPanel {
  static currentPanel: EmailHeaderPanel | undefined;
  private readonly _panel: vscode.WebviewPanel;
  private _disposables: vscode.Disposable[] = [];
  private _lastParsed: ParsedEmail | undefined;

  static createOrShow(parsed: ParsedEmail, fileName: string) {
    const column = vscode.ViewColumn.Beside;
    if (EmailHeaderPanel.currentPanel) {
      EmailHeaderPanel.currentPanel._panel.reveal(column);
      EmailHeaderPanel.currentPanel._update(parsed, fileName);
      EmailHeaderPanel.currentPanel.lookupDns(parsed);
      return;
    }
    const panel = vscode.window.createWebviewPanel(
      'emailHeaderParser',
      'Email Headers',
      column,
      { enableScripts: true, retainContextWhenHidden: true },
    );
    EmailHeaderPanel.currentPanel = new EmailHeaderPanel(panel, parsed, fileName);
    EmailHeaderPanel.currentPanel.lookupDns(parsed);
  }

  async lookupDns(parsed: ParsedEmail, showLoading = false) {
    this._lastParsed = parsed;
    if (showLoading) {
      this._panel.webview.postMessage({ type: 'dnsLoading' });
    }
    const fromDomain = parsed.dmarcAlignment?.fromDomain
      ?? parsed.from?.match(/@([\w.\-]+)/)?.[1]?.toLowerCase();
    if (!fromDomain) { return; }

    const [dmarc, spf, dkim] = await Promise.all([
      resolveTxt('_dmarc.' + fromDomain, r => r.toUpperCase().startsWith('V=DMARC1')),
      resolveTxt(fromDomain, r => r.toLowerCase().startsWith('v=spf1')),
      Promise.all(parsed.dkimDetails.map(async d => ({
        domain: d.domain,
        selector: d.selector,
        record: await resolveTxt(`${d.selector}._domainkey.${d.domain}`),
      }))),
    ]);

    this._panel.webview.postMessage({ type: 'dnsRecords', fromDomain, dmarc, spf, dkim });
  }

  private constructor(panel: vscode.WebviewPanel, parsed: ParsedEmail, fileName: string) {
    this._panel = panel;
    this._update(parsed, fileName);
    this._panel.onDidDispose(() => this.dispose(), null, this._disposables);
    this._panel.webview.onDidReceiveMessage(msg => {
      if (msg.type === 'refreshDns' && this._lastParsed) {
        this.lookupDns(this._lastParsed, true);
      }
    }, null, this._disposables);
  }

  private _update(parsed: ParsedEmail, fileName: string) {
    this._panel.webview.html = getWebviewContent(parsed, fileName);
  }

  dispose() {
    EmailHeaderPanel.currentPanel = undefined;
    this._panel.dispose();
    for (const d of this._disposables) { d.dispose(); }
    this._disposables = [];
  }
}

// ---------------------------------------------------------------------------
// HTML generation
// ---------------------------------------------------------------------------

function esc(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function authBadge(result: string): string {
  const pass = result === 'pass';
  const color = pass ? '#4caf50' : result === 'softfail' || result === 'none' ? '#ff9800' : '#f44336';
  return `<span class="badge" style="background:${color}">${esc(result)}</span>`;
}

function formatDelay(seconds: number): string {
  if (seconds < 60) { return `${seconds}s`; }
  if (seconds < 3600) { return `${Math.floor(seconds / 60)}m ${seconds % 60}s`; }
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

function renderSummary(p: ParsedEmail): string {
  const rows = [
    ['From', p.from],
    ['To', p.to],
    ['Cc', p.cc],
    ['Subject', p.subject],
    ['Date', p.date],
    ['Message-ID', p.messageId],
    ['Return-Path', p.returnPath],
    ['Reply-To', p.replyTo],
    ['X-Mailer', p.xMailer],
  ]
    .filter(([, v]) => v)
    .map(([k, v]) => `<tr><th>${esc(k!)}</th><td>${esc(v!)}</td></tr>`)
    .join('');
  return `<table class="info-table">${rows}</table>`;
}

function renderSecurity(p: ParsedEmail): string {
  const d = p.dmarcAlignment;

  // Warnings not already expressed in the DMARC verdict (e.g. domain mismatch, spam flag)
  const extraWarnings = p.securityWarnings.filter(w =>
    !w.startsWith('SPF') && !w.startsWith('DKIM') && !w.startsWith('DMARC'),
  );

  let html = '';

  if (d) {
    const verdictColor = d.dmarcResult === 'pass' ? '#4caf50'
      : d.dmarcResult === 'fail' || d.dmarcResult === 'hardfail' ? '#f44336'
      : '#ff9800';
    html += `<div class="verdict" style="border-left-color:${verdictColor}">${esc(d.verdict)}</div>`;
  }

  for (const w of extraWarnings) {
    html += `<div class="warning">&#9888; ${esc(w)}</div>`;
  }

  if (!d && !extraWarnings.length) {
    return '<p class="muted">Insufficient headers for authentication analysis.</p>';
  }

  if (d) {
    const rows: string[] = [];
    if (d.spfResult) {
      rows.push(`<tr><th>SPF</th><td>${authBadge(d.spfResult)}</td><td>${alignBadge(d.spfAligned, 'SPF')}</td><td>${d.spfDomain ? `<code>${esc(d.spfDomain)}</code>` : '<span class="muted">—</span>'}</td></tr>`);
    }
    if (d.dkimResult) {
      rows.push(`<tr><th>DKIM</th><td>${authBadge(d.dkimResult)}</td><td>${alignBadge(d.dkimAligned, 'DKIM')}</td><td>${d.dkimDomain ? `<code>${esc(d.dkimDomain)}</code>` : '<span class="muted">—</span>'}</td></tr>`);
    }
    if (d.dmarcResult) {
      rows.push(`<tr><th>DMARC</th><td>${authBadge(d.dmarcResult)}</td><td>${d.dmarcPolicy ? `<code>p=${esc(d.dmarcPolicy)}</code>` : '<span class="muted">—</span>'}</td><td><span class="muted">—</span></td></tr>`);
    }
    const arcResult = p.authResults.find(a => a.protocol === 'arc');
    if (arcResult) {
      rows.push(`<tr><th>ARC</th><td>${authBadge(arcResult.result)}</td><td><span class="muted">—</span></td><td><span class="muted">—</span></td></tr>`);
    }
    if (rows.length) {
      html += `<table class="info-table" style="margin-top:10px">
        <thead><tr><th>Protocol</th><th>Result</th><th>Alignment</th><th>Domain</th></tr></thead>
        <tbody>${rows.join('')}</tbody>
      </table>`;
    }
  }

  return html;
}

function renderSpam(p: ParsedEmail): string {
  if (p.spamScore === undefined && !p.spamStatus) {
    return '<p class="muted">No spam scoring headers found.</p>';
  }
  let html = '';
  if (p.spamScore !== undefined) {
    const color = p.spamScore > 5 ? '#f44336' : p.spamScore > 2 ? '#ff9800' : '#4caf50';
    html += `<div>Score: <strong style="color:${color}">${p.spamScore}</strong></div>`;
  }
  if (p.spamStatus) {
    html += `<div>Status: <code>${esc(p.spamStatus)}</code></div>`;
  }
  return html;
}

function renderHops(hops: ReceivedHop[]): string {
  if (!hops.length) {
    return '<p class="muted">No Received headers found.</p>';
  }
  return hops.map((hop, i) => {
    const delayHtml = hop.delay !== undefined
      ? `<span class="delay ${hop.delay > 30 ? 'delay-warn' : ''}">${formatDelay(hop.delay)} delay</span>`
      : '';
    const fields = [
      hop.from && `<span class="hop-label">from</span> ${esc(hop.from)}`,
      hop.fromIp && `<span class="hop-label">ip</span> ${esc(hop.fromIp)}`,
      hop.by && `<span class="hop-label">by</span> ${esc(hop.by)}`,
      hop.with && `<span class="hop-label">with</span> ${esc(hop.with)}`,
      hop.id && `<span class="hop-label">id</span> ${esc(hop.id)}`,
      hop.timestamp && `<span class="hop-label">at</span> ${esc(hop.timestamp)}`,
    ].filter(Boolean).join('<br>');

    return `
      <div class="hop">
        <div class="hop-header">
          <span class="hop-num">#${hops.length - i}</span>
          ${delayHtml}
        </div>
        <div class="hop-fields">${fields}</div>
      </div>`;
  }).join('');
}

function alignBadge(aligned: boolean | null, label: string): string {
  if (aligned === null) { return `<span class="badge" style="background:#555">no result</span>`; }
  const color = aligned ? '#4caf50' : '#f44336';
  const text = aligned ? `${label} aligned` : `${label} not aligned`;
  return `<span class="badge" style="background:${color}">${text}</span>`;
}


function renderDkimDetails(p: ParsedEmail): string {
  if (!p.dkimDetails.length) { return '<p class="muted">No DKIM-Signature headers found.</p>'; }
  return p.dkimDetails.map((d, i) => {
    const fromWarn = !d.fromSigned
      ? `<span class="badge" style="background:#f44336">From not signed!</span>`
      : `<span class="badge" style="background:#4caf50">From signed</span>`;
    const rows = [
      ['Signing domain (d=)', `<code>${esc(d.domain)}</code>`],
      ['Selector (s=)', `<code>${esc(d.selector)}</code>`],
      ['Algorithm (a=)', `<code>${esc(d.algorithm)}</code>`],
      ['Canonicalization (c=)', `<code>${esc(d.canonicalization)}</code>`],
      ['From header signed', fromWarn],
      ['Signed headers (h=)', `<code>${esc(d.signedHeaders.join(' : '))}</code>`],
    ].map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join('');
    const label = p.dkimDetails.length > 1 ? ` #${i + 1}` : '';
    return `<div style="margin-bottom:12px"><strong>Signature${label}</strong><table class="info-table" style="margin-top:6px">${rows}</table></div>`;
  }).join('');
}

function renderArcChain(p: ParsedEmail): string {
  if (!p.arcChain.length) { return '<p class="muted">No ARC headers found.</p>'; }
  return p.arcChain.map(hop => {
    const sealColor = hop.sealResult === 'pass' ? '#4caf50' : hop.sealResult === 'none' ? '#888' : '#f44336';
    const authStr = hop.authResults.length
      ? hop.authResults.map(a => `${a.protocol.toUpperCase()}: ${authBadge(a.result)}`).join('  ')
      : '<span class="muted">—</span>';
    return `
      <div class="hop">
        <div class="hop-header">
          <span class="hop-num">i=${hop.instance}</span>
          <span>ARC-Seal: <span class="badge" style="background:${sealColor}">${esc(hop.sealResult ?? '—')}</span></span>
        </div>
        <div class="hop-fields">${authStr}</div>
      </div>`;
  }).join('');
}

function renderForwarding(p: ParsedEmail): string {
  const { forwarding } = p;
  if (!forwarding.isMailingList && !forwarding.isForwarded) {
    return '<p class="ok">No mailing list or forwarding indicators detected.</p>';
  }
  let html = '';
  if (forwarding.isMailingList) {
    html += `<div class="warning">&#128231; Mailing list detected — DKIM may be broken by list modifications.</div>`;
    html += `<table class="info-table" style="margin-top:8px">${forwarding.listHeaders.map(h => {
      const [name, ...rest] = h.split(': ');
      return `<tr><th>${esc(name)}</th><td>${esc(rest.join(': '))}</td></tr>`;
    }).join('')}</table>`;
  }
  if (forwarding.isForwarded) {
    html += `<div class="warning" style="margin-top:8px">&#8594; Forwarding detected — SPF will likely fail.</div>`;
    html += `<table class="info-table" style="margin-top:8px">${forwarding.forwardingIndicators.map(h => {
      const [name, ...rest] = h.split(': ');
      return `<tr><th>${esc(name)}</th><td>${esc(rest.join(': '))}</td></tr>`;
    }).join('')}</table>`;
  }
  return html;
}

function renderAllHeaders(headers: { name: string; value: string }[]): string {
  const rows = headers
    .map(h => `<tr><th>${esc(h.name)}</th><td>${esc(h.value)}</td></tr>`)
    .join('');
  return `<table class="info-table raw-table">${rows}</table>`;
}

function getWebviewContent(p: ParsedEmail, fileName: string): string {
  const baseName = fileName.split(/[\\/]/).pop() ?? fileName;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Email Headers</title>
<style>
  :root {
    --bg: var(--vscode-editor-background);
    --fg: var(--vscode-editor-foreground);
    --border: var(--vscode-panel-border, #444);
    --section-bg: var(--vscode-sideBar-background, #1e1e1e);
    --th-bg: var(--vscode-editorGroupHeader-tabsBackground, #252526);
    --link: var(--vscode-textLink-foreground, #4fc3f7);
    --warn: #ff9800;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: var(--vscode-font-family, sans-serif);
    font-size: var(--vscode-font-size, 13px);
    background: var(--bg);
    color: var(--fg);
    padding: 16px;
  }
  h1 { font-size: 1.1em; margin-bottom: 16px; opacity: 0.8; word-break: break-all; }
  h2 {
    font-size: 0.85em;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    padding: 8px 0 4px;
    border-bottom: 1px solid var(--border);
    margin: 20px 0 10px;
    opacity: 0.7;
    cursor: pointer;
    user-select: none;
  }
  h2::before { content: attr(data-arrow); margin-right: 6px; }
  .section-body { overflow: hidden; }
  .info-table { width: 100%; border-collapse: collapse; font-size: 0.92em; }
  .info-table th {
    text-align: left;
    white-space: nowrap;
    padding: 4px 12px 4px 0;
    opacity: 0.65;
    vertical-align: top;
    font-weight: 500;
    width: 1%;
  }
  .info-table td { padding: 4px 0; word-break: break-all; vertical-align: top; }
  .info-table thead th {
    background: var(--th-bg);
    padding: 4px 8px;
    border-bottom: 1px solid var(--border);
    opacity: 1;
  }
  .info-table tbody tr:hover { background: rgba(255,255,255,0.04); }
  .raw-table th { min-width: 160px; }
  .badge {
    display: inline-block;
    padding: 1px 7px;
    border-radius: 10px;
    font-size: 0.85em;
    font-weight: 600;
    color: #fff;
  }
  .warning {
    background: rgba(255,152,0,0.12);
    border-left: 3px solid var(--warn);
    padding: 6px 10px;
    margin: 4px 0;
    border-radius: 2px;
  }
  .ok { color: #4caf50; }
  .muted { opacity: 0.5; }
  .hop {
    border: 1px solid var(--border);
    border-radius: 4px;
    margin: 6px 0;
    padding: 8px 12px;
    background: var(--section-bg);
  }
  .hop-header { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; }
  .hop-num { font-weight: 700; opacity: 0.6; }
  .hop-label { opacity: 0.55; font-size: 0.9em; }
  .hop-fields { line-height: 1.7; font-size: 0.9em; word-break: break-all; }
  .delay { font-size: 0.82em; padding: 1px 6px; border-radius: 8px; background: rgba(76,175,80,0.2); color: #4caf50; }
  .delay-warn { background: rgba(244,67,54,0.2); color: #f44336; }
  .verdict {
    border-left: 4px solid #888;
    padding: 8px 12px;
    margin-bottom: 12px;
    border-radius: 2px;
    background: rgba(255,255,255,0.04);
    font-weight: 500;
  }
</style>
</head>
<body>
<h1>&#128231; ${esc(baseName)}</h1>

<h2 data-arrow="&#9660;" onclick="toggle(this)">Summary</h2>
<div class="section-body">${renderSummary(p)}</div>

<h2 data-arrow="&#9660;" onclick="toggle(this)">Security &amp; Authentication</h2>
<div class="section-body">${renderSecurity(p)}</div>

<h2 data-arrow="&#9660;" onclick="toggle(this)">Received Chain (newest first)</h2>
<div class="section-body">${renderHops(p.receivedHops)}</div>

<h2 data-arrow="&#9660;" onclick="toggle(this)">DKIM Signatures</h2>
<div class="section-body">${renderDkimDetails(p)}</div>

<h2 data-arrow="&#9660;" onclick="toggle(this)">DNS Records <span id="dns-status" class="muted" style="font-size:0.82em;text-transform:none;letter-spacing:0;font-weight:400">(loading…)</span><button id="dns-refresh-btn" onclick="event.stopPropagation();refreshDns()" style="display:none;margin-left:8px;background:none;border:1px solid var(--border);color:var(--fg);border-radius:3px;padding:1px 7px;font-size:0.78em;cursor:pointer;opacity:0.7;vertical-align:middle" title="Re-query DNS records">&#8635; Refresh</button></h2>
<div class="section-body" id="dns-body"><p class="muted">Querying published DNS records for the sending domain…</p></div>

<h2 data-arrow="&#9654;" onclick="toggle(this)">ARC Chain</h2>
<div class="section-body" style="display:none">${renderArcChain(p)}</div>

<h2 data-arrow="&#9654;" onclick="toggle(this)">Forwarding / Mailing Lists</h2>
<div class="section-body" style="display:none">${renderForwarding(p)}</div>

<h2 data-arrow="&#9654;" onclick="toggle(this)">Spam Analysis</h2>
<div class="section-body" style="display:none">${renderSpam(p)}</div>

<h2 data-arrow="&#9654;" onclick="toggle(this)">All Headers (${p.headers.length})</h2>
<div class="section-body" style="display:none">${renderAllHeaders(p.headers)}</div>

<script>
  const vscodeApi = acquireVsCodeApi();

  function refreshDns() {
    const btn = document.getElementById('dns-refresh-btn');
    const status = document.getElementById('dns-status');
    const body = document.getElementById('dns-body');
    if (btn) { btn.style.display = 'none'; }
    if (status) { status.textContent = '(loading…)'; status.style.display = ''; }
    if (body) { body.innerHTML = '<p class="muted">Querying published DNS records for the sending domain…</p>'; }
    vscodeApi.postMessage({ type: 'refreshDns' });
  }

  function toggle(h2) {
    const body = h2.nextElementSibling;
    const collapsed = body.style.display === 'none';
    body.style.display = collapsed ? '' : 'none';
    h2.setAttribute('data-arrow', collapsed ? '\\u25BC' : '\\u25B6');
  }

  function escHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
  }

  function renderDnsRecord(label, host, record, type) {
    let html = '<div style="margin-bottom:20px">';

    // Header row: label + hostname + found badge
    html += '<div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px">';
    html += '<strong>' + escHtml(label) + '</strong>';
    html += '<code style="opacity:0.45;font-size:0.78em">' + escHtml(host) + '</code>';
    if (record) {
      html += '<span class="badge" style="background:#4caf50">found</span>';
    } else {
      html += '<span class="badge" style="background:#f44336">not found</span>';
    }
    html += '</div>';

    if (record) {
      // Green-tinted code box
      html += '<div style="background:rgba(76,175,80,0.08);border-left:3px solid #4caf50;border-radius:0 3px 3px 0;'
            + 'padding:8px 12px;margin-bottom:8px;word-break:break-all;font-size:0.82em;'
            + 'font-family:var(--vscode-editor-font-family,monospace)">' + escHtml(record) + '</div>';

      // Tag breakdown table
      const tags = record.split(';').map(t => t.trim()).filter(Boolean).map(t => {
        const eq = t.indexOf('=');
        return eq > -1 ? { tag: t.slice(0, eq).trim(), value: t.slice(eq + 1).trim() } : null;
      }).filter(Boolean);

      if (tags.length > 1) {
        html += '<table class="info-table"><tbody>';
        for (const t of tags) {
          let valHtml;
          if (type === 'dmarc' && t.tag.toLowerCase() === 'p') {
            const v = t.value.toLowerCase();
            const color = v === 'reject' ? '#4caf50' : v === 'quarantine' ? '#ff9800' : '#f44336';
            valHtml = '<span class="badge" style="background:' + color + '">' + escHtml(t.value) + '</span>';
          } else if (type === 'dkim' && t.tag.toLowerCase() === 'p' && t.value.length > 48) {
            valHtml = '<code title="' + escHtml(t.value) + '" style="cursor:help">'
                    + escHtml(t.value.slice(0, 48)) + '&hellip;</code>';
          } else {
            valHtml = '<code>' + escHtml(t.value) + '</code>';
          }
          html += '<tr><th><code>' + escHtml(t.tag) + '</code></th><td>' + valHtml + '</td></tr>';
        }
        html += '</tbody></table>';
      }
    }

    html += '</div>';
    return html;
  }

  window.addEventListener('message', event => {
    const msg = event.data;
    if (msg.type === 'dnsLoading') {
      // already handled by refreshDns() UI update
      return;
    }
    if (msg.type !== 'dnsRecords') { return; }
    const status = document.getElementById('dns-status');
    const btn = document.getElementById('dns-refresh-btn');
    const body = document.getElementById('dns-body');
    if (status) { status.style.display = 'none'; }
    if (btn) { btn.style.display = ''; }
    const d = msg.fromDomain || '';
    let html = '';
    html += renderDnsRecord('DMARC Policy', '_dmarc.' + d, msg.dmarc, 'dmarc');
    html += renderDnsRecord('SPF', d + ' TXT', msg.spf, 'spf');
    for (const k of (msg.dkim || [])) {
      html += renderDnsRecord('DKIM Public Key (' + escHtml(k.selector) + ')',
        k.selector + '._domainkey.' + k.domain, k.record, 'dkim');
    }
    if (body) { body.innerHTML = html; }
  });
</script>
</body>
</html>`;
}
