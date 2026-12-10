#!/usr/bin/env node
// safe-run scanner: looks for malware in a JavaScript or Python project and its packages before anything runs.
// Usage: node scanner.mjs scan <root> <stateFile> [--post-install] [--full] [--approve]
//        node scanner.mjs commit <stateFile>
//        node scanner.mjs pkgcheck <npm|pypi> <package spec>...   (checks packages named on the command line before they are downloaded)
// Exit codes: 0 clean, 10 warnings, 20 blocked, 30 internal error.
//
// Note: inside the patterns below, (?:) is an empty group. It matches nothing and changes nothing,
// but it keeps this file from containing the malware text it looks for, so the scanner never
// looks like malware itself and never needs to be "approved".

import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';

const SR = process.env.SAFE_RUN_HOME || path.join(os.homedir(), '.safe-run');
const OFFLINE = process.env.SAFE_RUN_OFFLINE === '1';
const color = process.stderr.isTTY;
const c = (code, s) => (color ? `\x1b[${code}m${s}\x1b[0m` : s);
const out = (s = '') => process.stderr.write(s + '\n');

// ---------------------------------------------------------------- settings
const PRUNE = new Set(['node_modules', '.git', 'dist', 'build', 'out', '.next', '.nuxt', '.svelte-kit', '.output',
  'coverage', '.turbo', '.cache', '.vercel', '.netlify', '.venv', 'venv', '__pycache__', '.expo', '.wrangler',
  '.parcel-cache', '.yarn', '.pnpm-store', 'Pods', 'DerivedData', '.gradle', 'target']);
const TEXT_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.json', '.vue', '.svelte',
  '.astro', '.html', '.htm', '.sh', '.bash', '.zsh', '.command', '.py', '.ps1', '.bat', '.cmd', '.yml', '.yaml', '.toml']);
const CODE_EXT = new Set(['.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.vue', '.svelte', '.astro',
  '.html', '.htm', '.sh', '.bash', '.zsh', '.command', '.py', '.ps1', '.bat', '.cmd']);
const MAX_FILE = 3 * 1024 * 1024;
const POPULAR = ('react react-dom next vue vite express lodash axios typescript webpack chalk debug commander moment dayjs ' +
  'dotenv eslint prettier jest mocha tailwindcss postcss autoprefixer sass styled-components ethers web3 viem wagmi ' +
  '@supabase/supabase-js firebase mongoose mongodb pg mysql2 redis ioredis socket.io socket.io-client uuid nanoid zod ' +
  'yup joi cors body-parser jsonwebtoken bcrypt bcryptjs nodemon ts-node tsx esbuild rollup parcel svelte ' +
  '@sveltejs/kit nuxt @angular/core rxjs graphql @apollo/client prisma @prisma/client sequelize knex framer-motion ' +
  'three d3 chart.js recharts react-router react-router-dom redux @reduxjs/toolkit zustand jotai swr ' +
  '@tanstack/react-query react-hook-form formik classnames clsx tailwind-merge lucide-react react-icons @mui/material ' +
  'antd bootstrap jquery underscore ramda date-fns luxon node-fetch cross-fetch got form-data multer sharp puppeteer ' +
  'playwright cheerio jsdom colors minimist yargs inquirer ora glob rimraf fs-extra semver cross-env concurrently ' +
  'husky lint-staged @types/node @types/react openai @anthropic-ai/sdk stripe @stripe/stripe-js twilio nodemailer ' +
  'aws-sdk @aws-sdk/client-s3 @sentry/react @sentry/node posthog-js bignumber.js bn.js @solana/web3.js ' +
  '@metamask/sdk @rainbow-me/rainbowkit @vitejs/plugin-react vitest @testing-library/react electron react-native ' +
  'expo netlify-cli vercel wrangler supports-color ansi-styles strip-ansi wrap-ansi color-convert is-arrayish ' +
  'error-ex simple-swizzle chalk-template js-yaml yaml qs ms whatwg-url tslib core-js regenerator-runtime').split(/\s+/);
const PY_POPULAR = ('requests numpy pandas django flask fastapi uvicorn gunicorn pydantic sqlalchemy boto3 botocore urllib3 ' +
  'certifi setuptools pip wheel six python-dateutil pyyaml cryptography pillow matplotlib scipy scikit-learn torch ' +
  'torchvision tensorflow keras transformers openai anthropic langchain httpx aiohttp beautifulsoup4 selenium pytest ' +
  'black ruff mypy jinja2 click rich typer celery redis psycopg2 psycopg2-binary psycopg pymongo supabase gradio ' +
  'streamlit opencv-python huggingface-hub tqdm colorama python-dotenv jupyter notebook ipython websockets paramiko ' +
  'pyjwt bcrypt passlib alembic marshmallow starlette onnxruntime insightface diffusers accelerate safetensors ' +
  'tokenizers sentence-transformers google-api-python-client google-auth stripe twilio sendgrid lxml openpyxl ' +
  'xlsxwriter pyodbc pymysql mysqlclient asyncpg motor tenacity loguru structlog sentry-sdk posthog youtube-dl yt-dlp ' +
  'discord.py python-telegram-bot tweepy pygame kivy pyqt5 pyside6 pyinstaller nuitka cython numba polars pyarrow').split(/\s+/);
const normPy = (n) => n.toLowerCase().replace(/[-_.]+/g, '-');

// ---------------------------------------------------------------- patterns
const P = {
  marker: /5-2095-(?:)du|global\.o\s*=\s*['"][0-9]+-[0-9]+-[a-z]+['"]|global\[['"]o['"]\]\s*=\s*['"]|global\[['"]!['"]\]\s*=\s*['"]|global\[['"]_V['"]\]\s*=\s*['"]/,
  padding: / {200,}\S/,
  tabPadding: /\t{100,}\S/,
  bidi: /[\u202A-\u202E\u2066-\u2069]/u,
  glassworm: /[\u{E0100}-\u{E01EF}]|[\uFE00-\uFE0E]{3,}/u,
  hangulFiller: /[\u3164\uFFA0]/u,
  zeroWidthRun: /[\u200B\u200C\u2060-\u2064]{3,}/u,
  tagRun: /(?<!\u{1F3F4})[\u{E0020}-\u{E007F}]{4,}/u,
  stealerHard: /Local Ext(?:)ension Settings|['"/\\]Login Data['"]|Library\/Keychains\/login\.keychain|\.config\/solana\/id\.json|exodus\.wallet|Electrum\/wallets|truffle(?:)hog|Shai-(?:)Hulud|bun_environ(?:)ment\.js|setup_(?:)bun\.js/,
  stealerSoft: /\.aws\/credentials|\.ssh\/id_(rsa|ed25519|ecdsa)|['"`/]\.npmrc['"`]|_auth(?:)Token|\.git-(?:)credentials|\.docker\/config\.json|\.kube\/config|security find-(?:)generic-password|nkbihfbeog(?:)aeaoehlefnkodbefgpgknn|bfnaelmome(?:)imhlpmgjnjophhpkkoljpa|hnfanknocf(?:)eofbddgcijnmhnfnkdnaad|ejbalbakop(?:)lchlghecdalmeeeajnimhm/,
  walletStoreUrl: /(webstore\/detail|chromewebstore\.google\.com\/detail)\/[^"'\s]*$/,
  exfil: /discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|\bpastebin\.com\/raw|\bpaste\.ee\b|\btransfer\.sh\b|\bngrok(-free)?\.(io|app)\b|\bwebhook\.site\b|\brequestbin\b|\bpipedream\.net\b|\binteractsh\b|\boast\.(fun|me|pro|site)\b|\bburpcollaborator\b/,
  rawIpUrl: /https?:\/\/(?!127\.0\.0\.1|0\.0\.0\.0|10\.|192\.168\.|localhost)\d{1,3}(\.\d{1,3}){3}(:\d{2,5})?/,
  chainRpc: /trongrid\.io|api\.shasta\.trongrid|aptoslabs\.com|bsc-dataseed|binance\.org|eth_getTransactionByHash|fullnode\.mainnet/,
  codeExec: /\beval\s*\(|new\s+Function\s*\(|String\.fromCharCode\s*\(|\batob\s*\(|Buffer\.from\([^)]*['"]base64['"]|\bvm\.run(InThisContext|InNewContext|InContext)|process\.binding\s*\(/,
  procSpawn: /child_process|\bexecSync\s*\(|\bspawnSync\s*\(|\bspawn\s*\(|(?<![.\w])exec\s*\(|execFile(Sync)?\s*\(/,
  netRaw: /require\(\s*['"](node:)?(net|dgram|tls)['"]\s*\)|from\s+['"](node:)?(net|dgram|tls)['"]/,
  envDump: /JSON\.stringify\(\s*process\.env\s*\)|Object\.(entries|keys)\(\s*process\.env\s*\)/,
  obfVar: /_0x[0-9a-f]{4,6}/g,
  hexRun: /(\\x[0-9a-fA-F]{2}){24,}/,
  b64Blob: /['"`][A-Za-z0-9+/]{3000,}={0,2}['"`]/,
  nmPre: /5-2095-(?:)du|global[.\[]|\x20{200}|\t{100}|[\u{E0020}-\u{E007F}\u{E0100}-\u{E01EF}]|Local Ext(?:)ension|Login(?:) Data|Keychains|solana\/id|exodus\.wallet|Electrum\/wallets|truffle(?:)hog|Shai-(?:)Hulud|bun_environ(?:)ment|setup_(?:)bun|_0x[0-9a-f]{4}|discord(app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|pastebin|ngrok|webhook\.site|pipedream|transfer\.sh|"(pre|post)?install"|b64decode|marshal\.loads|zlib\.decompress|__import__\(|exec\s*\(\s*(base64|zlib|codecs|requests|urllib)/u,
  glasswormLong: /[\u{E0100}-\u{E01EF}]{20,}/u,
  tagLong: /[\u{E0020}-\u{E007F}]{20,}/u,
  runsSomething: /\beval\s*\(|Function\s*\(|\batob\s*\(|fromCharCode|\brequire\s*\(|child_process|(?<![.\w])exec\s*\(|\bimport\s*\(|\bfetch\s*\(|XMLHttpRequest|\bsubprocess\b|__import__|\bspawn\s*\(/,
  pyExecDecoded: /\b(exec|eval)\s*\(\s*(base64|zlib|marshal|codecs|bytes\.fromhex|__import__|compile\s*\()|\b(exec|eval)\s*\([^)\n]{0,60}(b64decode|b32decode|a85decode|decompress|fromhex|marshal\.loads)|__import__\(\s*['"](base64|zlib|marshal|codecs)['"]\s*\)\.\w+\(|\bexec\s*\(\s*requests\.get|\bexec\s*\(\s*urllib/,
  pyMarshal: /marshal\.loads\s*\(|pickle\.loads\s*\(\s*(base64|zlib|requests|urllib)/,
  pyProc: /\bsubprocess\.|\bos\.system\s*\(|\bos\.popen\s*\(|\bpty\.spawn\s*\(|\bos\.exec[lv]p?e?\s*\(|\bos\.spawn[lv]p?e?\s*\(/,
  pyNet: /urllib\.request\.(urlopen|urlretrieve|Request)|\brequests\.(get|post|put)\s*\(|http\.client\.HTTPS?Connection|\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(|\bhttpx\.(get|post)\s*\(|urllib3\.PoolManager/,
  pySocket: /\bsocket\.socket\s*\(|\bsocket\.create_connection\s*\(/,
  pyEnvDump: /(json\.dumps|str|repr)\s*\(\s*(dict\s*\(\s*)?os\.environ\s*\)?\s*\)|os\.environ\.items\(\)[^\n]{0,80}(post|send|write|urlopen)/,
  pyCmdclass: /cmdclass\s*=\s*\{[^}]*['"](install|develop|egg_info|bdist_wheel)['"]/,
  shellPipe: /(curl|wget)\s[^|;&]*\|\s*(ba|z)?sh\b|powershell\s+(-e|-enc|-encodedcommand)\s|iex\s*\(\s*(iwr|irm|new-object)/i,
};
const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare', 'postprepare', 'prepublish', 'prepack', 'postpack'];

// ---------------------------------------------------------------- helpers
const sha = (s) => crypto.createHash('sha1').update(s).digest('hex');
// A project's own git settings must never start a program while we check it: fsmonitor is
// switched off for every git command here, and worktree diffs are skipped when the project
// sets filters or diff programs (see riskyGit).
const GIT_SAFE = ['-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false'];
const git = (root, args) => { try { return execFileSync('git', [...GIT_SAFE, '-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 256 * 1024 * 1024 }); } catch { return ''; } };
const LFS_OK = /^filter\.lfs\.(clean git-lfs clean -- %f|smudge git-lfs smudge -- %f|process git-lfs filter-process)$/;
const riskyGit = (root) => git(root, ['config', '--local', '--includes', '--get-regexp', '^(filter\\..*\\.(clean|smudge|process)|diff\\..*\\.(textconv|command))$'])
  .split('\n').filter(Boolean).some((l) => !LFS_OK.test(l));
const readJSON = (f, d) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return d; } };
const rel = (root, f) => path.relative(root, f) || path.basename(f);
const visible = (s) => s.replace(/[\u200B-\u200F\u202A-\u202E\u2060-\u2069\u3164\uFFA0\uFEFF]|[\u{E0000}-\u{E01EF}]|[\uFE00-\uFE0F]/gu,
  (ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase()}>`);
const excerpt = (line) => { let s = visible(line).replace(/\s{20,}/g, ' <long run of spaces> ').trim(); return s.length > 140 ? s.slice(0, 137) + '...' : s; };
const lineAt = (text, idx) => { let n = 1; for (let i = 0; i < idx && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const lineText = (text, idx) => { const a = text.lastIndexOf('\n', idx) + 1; let b = text.indexOf('\n', idx); if (b < 0) b = text.length; return text.slice(a, b); };
function lev(a, b) {
  if (Math.abs(a.length - b.length) > 1) return 9;
  const m = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) m[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++)
  {
    m[i][j] = Math.min(m[i - 1][j] + 1, m[i][j - 1] + 1, m[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) m[i][j] = Math.min(m[i][j], m[i - 2][j - 2] + 1);
  }
  return m[a.length][b.length];
}
// After the first lookup that times out or can't connect, all later lookups in this run are
// skipped, so a bad or captive Wi-Fi costs one short wait instead of several long ones.
let netDown = false;
async function fetchJSON(url, opts = {}, ms = 6000) {
  if (netDown) return { status: 0, body: null };
  const r = typeof fetch === 'function' ? await modernFetchJSON(url, opts, ms) : await legacyFetchJSON(url, opts, ms);
  if (r.status === 0) netDown = true;
  return r;
}
async function modernFetchJSON(url, opts, ms) {
  const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), ms);
  try { const r = await fetch(url, { ...opts, signal: ctl.signal }); return { status: r.status, body: r.ok ? await r.json() : null }; }
  catch { return { status: 0, body: null }; } finally { clearTimeout(t); }
}
async function legacyFetchJSON(url, opts = {}, ms = 6000) { // for Node 16 and older
  const mod = await import(url.startsWith('https:') ? 'node:https' : 'node:http');
  return new Promise((resolve) => {
    const req = mod.request(url, { method: opts.method || 'GET', headers: opts.headers || {}, timeout: ms }, (res) => {
      let data = ''; res.setEncoding('utf8'); res.on('data', (d) => (data += d));
      res.on('end', () => { let body = null; if (res.statusCode >= 200 && res.statusCode < 300) { try { body = JSON.parse(data); } catch {} } resolve({ status: res.statusCode, body }); });
    });
    req.on('timeout', () => req.destroy()); req.on('error', () => resolve({ status: 0, body: null }));
    if (opts.body) req.write(opts.body); req.end();
  });
}
async function pool(items, n, fn) { const q = [...items]; await Promise.all(Array.from({ length: n }, async () => { while (q.length) await fn(q.shift()); })); }

// ---------------------------------------------------------------- findings
const findings = [];
function add(level, kind, file, line, detail, extra = '') {
  const key = sha([kind, file, (detail || '').replace(/\s+/g, ' ').slice(0, 200)].join('|'));
  if (findings.some((f) => f.key === key)) return;
  findings.push({ level, kind, file, line, detail: detail || '', extra, key });
}

// ---------------------------------------------------------------- file walk
function walk(root, onFile, { pruneNodeModules = true } = {}) {
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop(); let ents;
    try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    for (const e of ents) {
      if (e.name.startsWith('._')) continue;
      const p = path.join(dir, e.name);
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (PRUNE.has(e.name) && (pruneNodeModules || e.name !== 'node_modules')) continue; stack.push(p); }
      else if (e.isFile()) onFile(p, e.name);
    }
  }
}
function readText(f) {
  let st; try { st = fs.statSync(f); } catch { return null; }
  if (st.size > MAX_FILE || st.size === 0) return null;
  const buf = fs.readFileSync(f);
  if (buf.subarray(0, 8000).includes(0)) return null;
  return buf.toString('utf8');
}
function binaryKind(f) {
  try {
    const fd = fs.openSync(f, 'r'); const b = Buffer.alloc(4); fs.readSync(fd, b, 0, 4, 0); fs.closeSync(fd);
    const h = b.toString('hex');
    if (['feedface', 'feedfacf', 'cefaedfe', 'cffaedfe', 'cafebabe'].includes(h)) return 'Mac program';
    if (h === '7f454c46') return 'Linux program';
    if (h.startsWith('4d5a')) return 'Windows program';
  } catch {}
  return null;
}

// ---------------------------------------------------------------- per-file checks
function isConfigFile(name) { return /\.config\.(c|m)?(j|t)s$|^\.\w+rc(\.(c|m)?js)?$|^(gulpfile|gruntfile)\.|^vite\.|^webpack\./i.test(name); }

function scanText(root, f, name, text, ctx) {
  const nm = ctx === 'nm';
  if (nm && !P.nmPre.test(text)) return;
  const r = rel(root, f);
  const ext = path.extname(name).toLowerCase();
  const isCode = CODE_EXT.has(ext);
  const isConfig = isConfigFile(name);
  const inScripts = /(^|\/)(scripts|bin|tools)\//.test(r);
  const lines = text.split('\n');
  const minified = /\.min\.(js|mjs|cjs)$/.test(name) || (lines.length < 50 && text.length > 20000) || (text.length / Math.max(lines.length, 1) > 400);
  const hit = (re) => { const m = re.exec(text); return m ? { line: lineAt(text, m.index), txt: lineText(text, m.index) } : null; };
  let h;

  // known malware and hiding tricks: always stop
  if ((h = hit(P.marker))) add('block', 'Known malware marker from the attack', r, h.line, excerpt(h.txt));
  if (isCode || ext === '.json') {
    if ((h = hit(P.padding)) || (h = hit(P.tabPadding))) add('block', 'Code hidden after a long run of spaces', r, h.line, excerpt(h.txt));
  }
  if ((h = hit(nm ? P.glasswormLong : P.glassworm))) add('block', 'Invisible characters that can hide code (GlassWorm trick)', r, h.line, excerpt(h.txt));
  if ((h = hit(nm ? P.tagLong : P.tagRun))) add('block', 'Invisible tag characters hiding text', r, h.line, excerpt(h.txt));
  if (!nm && isCode && (h = hit(P.zeroWidthRun))) add('block', 'A run of invisible zero-width characters', r, h.line, excerpt(h.txt));
  if (isCode && (h = hit(P.bidi))) add(nm ? 'warn' : 'block', 'Hidden text-direction characters (Trojan Source trick)', r, h.line, excerpt(h.txt));
  if (isCode && (h = hit(P.hangulFiller))) add(nm ? 'warn' : 'block', 'Invisible look-alike character used as a variable name', r, h.line, excerpt(h.txt));
  if ((h = hit(P.stealerHard))) add('block', 'Code that goes after passwords, wallets or tokens', r, h.line, excerpt(h.txt));

  // things that should never be in a build config file
  if (!nm && isConfig) {
    for (const [re, why] of [[P.codeExec, 'Config file runs hidden or decoded code'], [P.chainRpc, 'Config file talks to a blockchain (how the attack fetched its payload)'],
      [P.exfil, 'Config file sends data to a drop site'], [P.rawIpUrl, 'Config file connects to a bare IP address'], [P.netRaw, 'Config file opens raw network connections'],
      [P.envDump, 'Config file collects all your secret keys'], [P.stealerSoft, 'Config file reads credentials']]) {
      if ((h = hit(re))) add('block', why, r, h.line, excerpt(h.txt));
    }
    if ((h = hit(P.procSpawn))) add('warn', 'Config file starts other programs', r, h.line, excerpt(h.txt));
  }

  // obfuscation
  if (isCode && !minified) {
    const obf = (text.match(P.obfVar) || []).length;
    if (obf >= 20) add(nm ? 'warn' : (isConfig || inScripts ? 'block' : 'warn'), 'Deliberately scrambled (obfuscated) code', r, 0, `${obf} scrambled names like _0x1a2b`);
    if (!nm && (h = hit(P.hexRun))) add(isConfig ? 'block' : 'warn', 'Long run of hex-encoded text (hidden code?)', r, h.line, excerpt(h.txt));
    if (!nm && (h = hit(P.b64Blob)) && !/data:[a-z]+\/[a-z0-9.+-]+;base64,$/i.test(text.slice(Math.max(0, text.indexOf(h.txt) - 40), text.indexOf(h.txt) + 1)))
      add(isConfig ? 'block' : 'warn', 'Very long encoded blob inside code', r, h.line, excerpt(h.txt));
    if (!nm) {
      const lens = lines.map((l) => l.length).sort((a, b) => a - b); const median = lens[Math.floor(lens.length / 2)] || 0;
      const longIdx = ext === '.html' || ext === '.htm' ? -1 : lines.findIndex((l) => l.length > 3000 && P.runsSomething.test(l));
      if (longIdx >= 0 && median < 120 && ext !== '.json') add(isConfig ? 'block' : 'warn', 'One extremely long line hidden in normal code', r, longIdx + 1, excerpt(lines[longIdx]));
    }
  }

  // node_modules: stealer-ish combos and obfuscation with execution
  if (nm && isCode) {
    const obf = (text.match(P.obfVar) || []).length;
    if (obf >= 20 && (P.procSpawn.test(text) || P.codeExec.test(text))) add('warn', 'Package has scrambled code that runs programs', r, 0, `${obf} scrambled names`);
    if (P.exfil.test(text) && (h = hit(P.exfil))) add('warn', 'Package sends data to a drop site', r, h.line, excerpt(h.txt));
  }

  // project code: credential reads and drop sites in normal source
  if (!nm && isCode && !isConfig) {
    if ((h = hit(P.stealerSoft)) && !P.walletStoreUrl.test(text.slice(Math.max(0, text.indexOf(h.txt)), text.indexOf(h.txt) + h.txt.length)))
      add(inScripts ? 'block' : 'warn', 'Code reads credentials or wallet data', r, h.line, excerpt(h.txt));
    if ((h = hit(P.exfil))) add('warn', 'Code sends data to a drop site', r, h.line, excerpt(h.txt));
    if ((h = hit(P.envDump))) add('warn', 'Code collects all environment secrets', r, h.line, excerpt(h.txt));
    if ((h = hit(P.chainRpc)) && inScripts) add('warn', 'Script talks to a blockchain node', r, h.line, excerpt(h.txt));
  }

  // Python
  if (ext === '.py' || ext === '.pth') {
    const autoRun = /^(setup|conftest|sitecustomize|usercustomize)\.py$/.test(name) || ext === '.pth';
    if ((h = hit(P.pyExecDecoded))) add('block', 'Python code that decodes and runs hidden code', r, h.line, excerpt(h.txt));
    if (!nm) {
      if ((h = hit(P.pyMarshal))) add(autoRun ? 'block' : 'warn', 'Python code loads compiled or pickled code from data', r, h.line, excerpt(h.txt));
      if (autoRun) {
        if ((h = hit(P.pyNet))) add('block', `${name} connects to the internet (it runs automatically)`, r, h.line, excerpt(h.txt));
        if ((h = hit(P.pyProc))) add(name === 'setup.py' ? 'warn' : 'block', `${name} starts other programs (it runs automatically)`, r, h.line, excerpt(h.txt));
        if (name === 'setup.py' && (h = hit(P.pyCmdclass))) add('warn', 'setup.py replaces the install step with its own code', r, h.line, excerpt(h.txt));
        if (/^(sitecustomize|usercustomize)\.py$/.test(name)) add('warn', `${name} runs every time Python starts`, r, 0, name);
      }
      if ((h = hit(P.pyEnvDump))) add('warn', 'Python code collects all environment secrets', r, h.line, excerpt(h.txt));
      if ((h = hit(P.stealerSoft))) add(autoRun || inScripts ? 'block' : 'warn', 'Python code reads credentials or wallet data', r, h.line, excerpt(h.txt));
      if ((h = hit(P.exfil))) add(autoRun ? 'block' : 'warn', 'Python code sends data to a drop site', r, h.line, excerpt(h.txt));
    } else {
      if (P.pyEnvDump.test(text) && P.pyNet.test(text) && (h = hit(P.pyEnvDump))) add('warn', 'Package collects environment secrets and connects to the internet', r, h.line, excerpt(h.txt));
      if ((h = hit(P.exfil))) add('warn', 'Package sends data to a drop site', r, h.line, excerpt(h.txt));
    }
    if (ext === '.pth') checkPth(root, f, r, text, nm);
  }

  // special files
  if (!nm) {
    if (/(^|\/)\.vscode\/tasks\.json$/.test(r) && /"runOn"\s*:\s*"folderOpen"/.test(text))
      add('block', 'VS Code task that runs by itself when you open the folder', r, lineAt(text, text.search(/"runOn"/)), 'runOn: folderOpen');
    if (/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(r)) {
      if ((h = hit(/toJSON\(\s*secrets\s*\)/))) add('block', 'GitHub workflow dumps all repo secrets', r, h.line, excerpt(h.txt));
      if ((h = hit(/secrets\.[A-Z0-9_]+[^\n]*(curl|wget|https?:\/\/)/))) add('warn', 'GitHub workflow sends a secret to a web address', r, h.line, excerpt(h.txt));
      if (/pull_request_target/.test(text) && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head/.test(text)) add('warn', 'GitHub workflow runs untrusted pull request code with secrets', r, 0, 'pull_request_target + PR head checkout');
      if ((h = hit(P.shellPipe))) add('warn', 'GitHub workflow downloads and runs a script', r, h.line, excerpt(h.txt));
    }
    if (name === 'package.json') checkPackageJson(root, f, r, text);
    if (/\.(sh|bash|zsh|command|ps1|bat|cmd|py)$/.test(name) && (h = hit(P.shellPipe))) add(inScripts || isConfig ? 'block' : 'warn', 'Script downloads and runs code from the internet', r, h.line, excerpt(h.txt));
  } else if (name === 'package.json') {
    const pj = readJSON(f, {}); const s = pj.scripts || {};
    for (const k of ['preinstall', 'install', 'postinstall']) if (s[k] && (P.shellPipe.test(s[k]) || /node\s+-e|base64|https?:\/\//.test(s[k])))
      add('block', 'Package install script downloads or runs code', r, 0, `${k}: ${excerpt(s[k])}`);
  }
}

const PTH_OK = /^(distutils-precedence|_virtualenv|__editable__\..*|.*-nspkg|easy-install|setuptools\.pth|matplotlib|protobuf|google_.*|zope\..*|pywin32|_distutils_hack|coloredlogs|aws_.*|virtualenv)\.pth$/i;
function checkPth(root, f, r, text, nm) {
  const run = text.split('\n').filter((l) => /^\s*import[\s\t]/.test(l));
  if (!run.length) return;
  const bad = run.find((l) => P.pyExecDecoded.test(l) || P.pyNet.test(l) || P.pyProc.test(l) || /exec\s*\(|eval\s*\(|base64|urllib|socket|subprocess|os\.system/.test(l));
  if (bad) add('block', '.pth file runs hidden code every time Python starts', r, 0, excerpt(bad));
  else if (!PTH_OK.test(path.basename(f))) add('warn', '.pth file runs code every time Python starts', r, 0, excerpt(run[0]));
}

function checkPackageJson(root, f, r, text) {
  let pj; try { pj = JSON.parse(text); } catch { return; }
  const scripts = pj.scripts || {};
  for (const [k, v] of Object.entries(scripts)) {
    if (typeof v !== 'string') continue;
    const life = LIFECYCLE.includes(k);
    if (P.shellPipe.test(v) || (/node\s+(-e|--eval)\b/.test(v) && /base64|atob|Buffer|fromCharCode|http/.test(v)))
      add('block', life ? 'Install script downloads or runs hidden code' : 'npm script downloads or runs hidden code', r, 0, `${k}: ${excerpt(v)}`);
    else if (life && /curl|wget|https?:\/\/|node\s+-e|eval|base64/.test(v)) add('block', 'Install script downloads or runs code', r, 0, `${k}: ${excerpt(v)}`);
    else if (life) add('warn', 'Install script (runs on npm install)', r, 0, `${k}: ${excerpt(v)}`);
  }
  for (const sect of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    for (const [n, spec] of Object.entries(pj[sect] || {})) {
      if (typeof spec === 'string' && /^(https?:|git\+|git:|github:|gitlab:|bitbucket:|[\w-]+\/[\w.-]+(#.*)?$)/.test(spec) && !/^workspace:|^file:|^link:|^npm:/.test(spec))
        add('warn', 'Package installed from outside the npm registry', r, 0, `${n}: ${spec}`);
    }
  }
}

function checkNpmrc(root, f) {
  const r = rel(root, f); const text = readText(f) || '';
  if (/^\s*script-shell\s*=/m.test(text)) add('block', '.npmrc swaps the program that runs npm scripts', r, 0, excerpt(text.match(/^\s*script-shell\s*=.*$/m)[0]));
  const reg = text.match(/^\s*(@[\w-]+:)?registry\s*=\s*(\S+)/m);
  if (reg && !/registry\.npmjs\.org|registry\.yarnpkg\.com|npm\.pkg\.github\.com/.test(reg[2])) add('warn', '.npmrc points npm at a different package server', r, 0, reg[0].trim());
  if (/^\s*ignore-scripts\s*=\s*false/m.test(text)) add('warn', '.npmrc turns install scripts back on', r, 0, 'ignore-scripts=false');
  if (/_auth(?:)Token\s*=\s*[^$\s]{10,}/.test(text)) add('warn', '.npmrc has a real access token saved in the project', r, 0, 'auth token');
}

// ---------------------------------------------------------------- lockfiles
function parseLockfiles(lockfiles) {
  const pkgs = new Map(); // "name@version" (npm) or "pypi:name@version" -> {eco, name, version, script, lock}
  const put = (name, version, lock, script = false, eco = 'npm') => {
    if (!name || !version || /^(link|file|workspace):/.test(version)) return;
    if (eco === 'pypi') name = normPy(name);
    const k = `${eco === 'pypi' ? 'pypi:' : ''}${name}@${version}`; const prev = pkgs.get(k);
    pkgs.set(k, { eco, name, version, lock, script: script || (prev && prev.script) || false });
  };
  for (const lf of lockfiles) {
    const base = path.basename(lf);
    let text; try { text = fs.readFileSync(lf, 'utf8'); } catch { continue; }
    if (base === 'package-lock.json' || base === 'npm-shrinkwrap.json') {
      let j; try { j = JSON.parse(text); } catch { continue; }
      for (const [k, v] of Object.entries(j.packages || {})) {
        if (!k.includes('node_modules/') || v.link) continue;
        put(v.name || k.slice(k.lastIndexOf('node_modules/') + 13), v.version, lf, !!v.hasInstallScript);
      }
      const walkV1 = (deps) => { for (const [n, v] of Object.entries(deps || {})) { put(n, v.version, lf); walkV1(v.dependencies); } };
      if (!j.packages) walkV1(j.dependencies);
    } else if (base === 'pnpm-lock.yaml') {
      const ls = text.split('\n'); let inPk = false, cur = null;
      for (const l of ls) {
        if (/^(packages|snapshots):\s*$/.test(l)) { inPk = l.startsWith('packages'); cur = null; continue; }
        if (/^\S/.test(l)) { inPk = false; cur = null; continue; }
        if (!inPk) continue;
        let m = l.match(/^ {2}'?\/?((?:@[^/@\s']+\/)?[^@/\s'(]+)[@/]([0-9][^:'(\s]*)/);
        if (m) { cur = `${m[1]}@${m[2]}`; put(m[1], m[2], lf); continue; }
        if (cur && /^\s{4}requiresBuild:\s*true/.test(l)) { const p = pkgs.get(cur); if (p) p.script = true; }
      }
    } else if (base === 'yarn.lock') {
      const ls = text.split('\n'); let name = null;
      for (const l of ls) {
        if (/^\S/.test(l) && !l.startsWith('#')) {
          const first = l.replace(/:$/, '').split(',')[0].trim().replace(/^"|"$/g, '');
          const m = first.match(/^(@?[^@]+)@/); name = m ? m[1] : null; continue;
        }
        const v = l.match(/^\s+version:?\s+"?([^"\s]+)"?/); if (v && name) { put(name, v[1], lf); name = null; }
      }
    } else if (base === 'bun.lock') {
      for (const m of text.matchAll(/"((?:@[^/"]+\/)?[^@"]+)@([0-9][^"]*)"/g)) put(m[1], m[2], lf);
    } else if (/^requirements.*\.txt$|\.requirements\.txt$|^constraints.*\.txt$/.test(base)) {
      for (const l of text.split('\n')) { const m = l.match(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*===?\s*([A-Za-z0-9.!+_-]+)/); if (m) put(m[1], m[3], lf, false, 'pypi'); }
    } else if (base === 'uv.lock' || base === 'poetry.lock' || base === 'pdm.lock') {
      for (const m of text.matchAll(/\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g)) put(m[1], m[2], lf, false, 'pypi');
    } else if (base === 'Pipfile.lock') {
      let j; try { j = JSON.parse(text); } catch { continue; }
      for (const sect of ['default', 'develop']) for (const [n, v] of Object.entries(j[sect] || {})) if (v && typeof v.version === 'string') put(n, v.version.replace(/^==/, ''), lf, false, 'pypi');
    }
  }
  return pkgs;
}

// ---------------------------------------------------------------- network checks
async function osvCheck(pkgs) {
  if (OFFLINE || !pkgs.size) return { ok: true, vulns: 0 };
  const cacheF = path.join(SR, 'osv-cache.json'); const cache = readJSON(cacheF, {}); const now = Date.now();
  const ck = (p) => `${p.eco === 'pypi' ? 'pypi:' : ''}${p.name}@${p.version}`;
  const todo = [...pkgs.values()].filter((p) => !cache[ck(p)] || now - cache[ck(p)].t > 12 * 3600e3);
  let ok = true;
  for (let i = 0; i < todo.length; i += 1000) {
    const chunk = todo.slice(i, i + 1000);
    const r = await fetchJSON((process.env.SAFE_RUN_OSV_URL || 'https://api.osv.dev/v1/querybatch'), { method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((p) => ({ package: { name: p.name, ecosystem: p.eco === 'pypi' ? 'PyPI' : 'npm' }, version: p.version })) }) }, 8000);
    if (!r.body || !Array.isArray(r.body.results)) { ok = false; break; }
    r.body.results.forEach((res, j) => {
      const ids = (res.vulns || []).map((v) => v.id);
      cache[ck(chunk[j])] = { t: now, mal: ids.filter((x) => x.startsWith('MAL-')), n: ids.filter((x) => !x.startsWith('MAL-')).length };
    });
  }
  try { fs.writeFileSync(cacheF, JSON.stringify(cache)); } catch {}
  let vulns = 0;
  for (const p of pkgs.values()) {
    const e = cache[ck(p)]; if (!e) continue;
    if (e.mal.length) add('block', `Package is on the list of known MALICIOUS ${p.eco === 'pypi' ? 'Python' : 'npm'} packages`, '', 0, `${p.name}@${p.version} (${e.mal.join(', ')})`);
    vulns += e.n;
  }
  if (!ok) add('info', 'Could not reach the online malicious-package database (offline?), so packages were only checked locally', '', 0, 'api.osv.dev', 'net');
  return { ok, vulns };
}

async function registryCheck(addedAll) {
  if (OFFLINE || !addedAll.length) return;
  const added = addedAll.filter((p) => p.eco !== 'pypi');
  await pypiCheck(addedAll.filter((p) => p.eco === 'pypi'));
  if (!added.length) return;
  const list = added.slice(0, 80); const now = Date.now(); let failed = 0;
  const byName = new Map(); for (const p of list) { if (!byName.has(p.name)) byName.set(p.name, []); byName.get(p.name).push(p); }
  await pool([...byName.keys()], 6, async (name) => {
    const r = await fetchJSON(`${process.env.SAFE_RUN_REGISTRY || 'https://registry.npmjs.org'}/${name.replace('/', '%2F')}`, {}, 6000);
    if (r.status === 404) { for (const p of byName.get(name)) add('block', 'Package no longer exists on npm (often removed for malware)', '', 0, `${p.name}@${p.version}`); return; }
    if (!r.body) { failed++; return; }
    for (const p of byName.get(name)) {
      const v = r.body.versions && r.body.versions[p.version];
      if (!v) { add('block', 'This package version was removed from npm (often removed for malware)', '', 0, `${p.name}@${p.version}`); continue; }
      if (/^0\.0\.1-security/.test(p.version) || /security holding package/i.test(r.body.description || '')) { add('block', 'npm replaced this package because it was malware', '', 0, `${p.name}@${p.version}`); continue; }
      const t = r.body.time && Date.parse(r.body.time[p.version]);
      if (t && now - t < 72 * 3600e3) add('warn', 'Brand-new package version (under 3 days old). Most hijacked releases are caught in this window', '', 0, `${p.name}@${p.version}, published ${Math.round((now - t) / 3600e3)} hours ago`);
      const s = (v.scripts || {});
      const inst = ['preinstall', 'install', 'postinstall'].filter((k) => s[k]);
      if (inst.length) add('warn', 'New package runs its own install script', '', 0, `${p.name}@${p.version}: ${inst.map((k) => `${k}: ${excerpt(s[k])}`).join('; ')}`);
      if (typeof v.deprecated === 'string' && /malware|malicious|compromised|security/i.test(v.deprecated)) add('block', 'npm marked this version as compromised', '', 0, `${p.name}@${p.version}: ${excerpt(v.deprecated)}`);
      const created = r.body.time && Date.parse(r.body.time.created);
      if (created && now - created < 30 * 24 * 3600e3) add('warn', 'Package itself is less than 30 days old', '', 0, `${p.name} (created ${new Date(created).toISOString().slice(0, 10)})`);
    }
  });
  if (failed) add('info', `Could not look up ${failed} new package(s) on npm (offline?)`, '', 0, '', 'net');
}

async function pypiCheck(added) {
  if (!added.length) return;
  const now = Date.now(); let failed = 0;
  const byName = new Map(); for (const p of added.slice(0, 80)) { if (!byName.has(p.name)) byName.set(p.name, []); byName.get(p.name).push(p); }
  await pool([...byName.keys()], 6, async (name) => {
    const r = await fetchJSON(`${process.env.SAFE_RUN_PYPI || 'https://pypi.org/pypi'}/${encodeURIComponent(name)}/json`, {}, 6000);
    if (r.status === 404) { for (const p of byName.get(name)) add('block', 'Python package no longer exists on PyPI (often removed for malware)', '', 0, `${p.name}==${p.version}`); return; }
    if (!r.body) { failed++; return; }
    const rel_ = r.body.releases || {};
    let first = Infinity;
    for (const files of Object.values(rel_)) for (const f of files || []) { const t = Date.parse(f.upload_time_iso_8601 || f.upload_time); if (t && t < first) first = t; }
    for (const p of byName.get(name)) {
      const files = rel_[p.version];
      if (!files || !files.length) { add('block', 'This Python package version was removed from PyPI (often removed for malware)', '', 0, `${p.name}==${p.version}`); continue; }
      if (files.every((f) => f.yanked)) {
        const why = files.find((f) => f.yanked_reason) || {};
        add(/malware|malicious|compromis|security/i.test(why.yanked_reason || '') ? 'block' : 'warn', 'This Python package version was pulled back (yanked) by its author', '', 0, `${p.name}==${p.version}${why.yanked_reason ? ': ' + excerpt(why.yanked_reason) : ''}`);
      }
      const t = Math.min(...files.map((f) => Date.parse(f.upload_time_iso_8601 || f.upload_time)).filter(Boolean));
      if (t && now - t < 72 * 3600e3) add('warn', 'Brand-new package version (under 3 days old). Most hijacked releases are caught in this window', '', 0, `${p.name}==${p.version}, published ${Math.round((now - t) / 3600e3)} hours ago`);
      if (files.every((f) => f.packagetype === 'sdist')) add('warn', 'New Python package installs from source (its setup code runs on install)', '', 0, `${p.name}==${p.version}`);
    }
    if (first !== Infinity && now - first < 30 * 24 * 3600e3) add('warn', 'Package itself is less than 30 days old', '', 0, `${name} (first release ${new Date(first).toISOString().slice(0, 10)})`);
  });
  if (failed) add('info', `Could not look up ${failed} new package(s) on PyPI (offline?)`, '', 0, '', 'net');
}

function typosquatCheck(added, directNames) {
  for (const p of added) {
    const list = p.eco === 'pypi' ? PY_POPULAR.map(normPy) : POPULAR; const pop = new Set(list);
    if (!directNames.has((p.eco === 'pypi' ? 'pypi:' : '') + p.name) || pop.has(p.name)) continue;
    const n = p.name.toLowerCase(); const nb = n.replace(/^@[^/]+\//, ''); const flat = (s) => s.replace(/[-_.]/g, '');
    for (const q of list) {
      const qb = q.replace(/^@[^/]+\//, '');
      if (nb.length < 4 || qb.length < 4) continue;
      if (lev(n, q) === 1 || (n !== q && flat(nb) === flat(qb) && n.startsWith('@') === q.startsWith('@')) || (nb === qb && n !== q && !n.startsWith('@types/'))) {
        add('warn', 'Package name looks like a copy of a popular package (typo-squat?)', '', 0, `${p.name} looks like ${q}`); break;
      }
    }
  }
}

// ---------------------------------------------------------------- git checks
function gitChecks(root, state) {
  if (!git(root, ['rev-parse', '--git-dir']).trim()) return;
  const cfg = git(root, ['config', '--local', '--includes', '--list']);
  const fsm = cfg.match(/^core\.fsmonitor=(.+)$/m);
  if (fsm && !/^(true|false)$/.test(fsm[1].trim())) add('block', 'Git is set to run a program every time git runs (core.fsmonitor)', '.git/config', 0, fsm[0]);
  for (const m of cfg.matchAll(/^filter\.[^.]+\.(clean|smudge|process)=(.+)$/gm)) if (!LFS_OK.test(m[0].replace('=', ' '))) add('warn', 'Git filter runs a program on checkout', '.git/config', 0, m[0]);
  const hooksPath = (cfg.match(/^core\.hookspath=(.+)$/mi) || [])[1];
  const hooksDir = hooksPath ? path.resolve(root, hooksPath.trim()) : path.join(git(root, ['rev-parse', '--git-dir']).trim().replace(/^(?!\/)/, root + '/'), 'hooks');
  try {
    for (const h of fs.readdirSync(hooksDir)) {
      if (h.endsWith('.sample') || h.startsWith('.') || h === '_') continue;
      const p = path.join(hooksDir, h); const t = readText(p) || '';
      const lvl = P.shellPipe.test(t) || P.codeExec.test(t) || P.exfil.test(t) || P.rawIpUrl.test(t) ? 'block' : 'warn';
      add(lvl, 'Git hook (runs automatically on commit/checkout)', rel(root, p), 0, excerpt(t.split('\n').filter((l) => l.trim() && !l.startsWith('#'))[0] || h));
    }
  } catch {}
  const head = git(root, ['rev-parse', 'HEAD']).trim();
  const old = state.head;
  if (old && head && old !== head && git(root, ['cat-file', '-t', old]).trim() === 'commit') {
    try { execFileSync('git', [...GIT_SAFE, '-C', root, 'merge-base', '--is-ancestor', old, head], { stdio: 'ignore' }); }
    catch { add('warn', 'Git history was rewritten since the last check (what a force-push attack looks like)', '', 0, `was ${old.slice(0, 7)}, now ${head.slice(0, 7)}. See: git log ${old.slice(0, 7)}..HEAD`); }
    const newAuthors = new Set(git(root, ['log', '--format=%ae', `${old}..${head}`]).split('\n').filter(Boolean));
    const known = new Set(git(root, ['log', '-n', '5000', '--format=%ae', old]).split('\n').filter(Boolean));
    for (const a of newAuthors) if (!known.has(a)) add('warn', 'Commits from someone new to this project', '', 0, a);
  }
}

// lines added since the last approved commit (and uncommitted), checked for risky code
function diffCheck(root, state) {
  if (!state.head || !git(root, ['cat-file', '-t', state.head]).trim()) return;
  const target = riskyGit(root) ? ['HEAD'] : []; // with risky filters, compare commits only (never the working files)
  const diff = git(root, ['diff', '--unified=0', '--no-color', '--no-ext-diff', '--no-textconv', '--ignore-submodules=all', state.head, ...target, '--', '.', ':(exclude)**/node_modules/**', ':(exclude)**/dist/**',
    ':(exclude)**/*.lock', ':(exclude)**/package-lock.json', ':(exclude)**/pnpm-lock.yaml', ':(exclude)**/.venv/**', ':(exclude)**/venv/**', ':(exclude)**/*.min.js', ':(exclude)**/*.map']);
  let file = null, ln = 0, shown = 0;
  const risky = [[P.codeExec, 'runs decoded or generated code'], [P.procSpawn, 'starts other programs'], [P.netRaw, 'opens raw network connections'],
    [P.exfil, 'sends data to a drop site'], [P.rawIpUrl, 'connects to a bare IP address'], [P.envDump, 'collects all environment secrets'],
    [P.stealerSoft, 'reads credentials or wallet data'], [P.chainRpc, 'talks to a blockchain node'], [/os\.homedir\(\)|process\.env\.HOME|~\/\./, 'reads files in your home folder']];
  const pyRisky = [[P.pyExecDecoded, 'decodes and runs hidden code'], [/\b(exec|eval)\s*\(|compile\s*\(|importlib\.import_module\s*\(|__import__\s*\(/, 'runs generated code'],
    [P.pyProc, 'starts other programs'], [P.pySocket, 'opens raw network connections'], [P.exfil, 'sends data to a drop site'], [P.rawIpUrl, 'connects to a bare IP address'],
    [P.pyEnvDump, 'collects all environment secrets'], [P.stealerSoft, 'reads credentials or wallet data'], [P.pyMarshal, 'loads compiled or pickled code'],
    [/os\.path\.expanduser\(|Path\.home\(\)|os\.environ\[['"]HOME['"]\]/, 'reads files in your home folder'], [P.chainRpc, 'talks to a blockchain node']];
  for (const l of diff.split('\n')) {
    if (l.startsWith('+++ ')) { file = l.slice(6); continue; }
    const m = l.match(/^@@ -\S+ \+(\d+)/); if (m) { ln = +m[1]; continue; }
    if (!file || !l.startsWith('+') || l.startsWith('+++')) continue;
    const ext = path.extname(file).toLowerCase();
    if (CODE_EXT.has(ext) || ext === '.json' || ext === '.yml' || ext === '.yaml' || ext === '.pth' || ext === '.toml') {
      for (const [re, why] of (ext === '.py' || ext === '.pth' ? pyRisky : risky)) if (re.test(l)) { if (shown++ < 25) add('warn', `New code ${why}`, file, ln, excerpt(l.slice(1))); break; }
    }
    ln++;
  }
}

function clamCheck(root, state) {
  if (!state.head) return;
  let clam = ''; try { clam = execFileSync('sh', ['-c', 'command -v clamdscan || command -v clamscan'], { encoding: 'utf8' }).trim(); } catch {}
  if (!clam) return;
  const changed = new Set([...git(root, ['diff', '--name-only', '--no-ext-diff', '--ignore-submodules=all', state.head, ...(riskyGit(root) ? ['HEAD'] : [])]).split('\n'), ...git(root, ['ls-files', '-o', '--exclude-standard']).split('\n')].filter(Boolean));
  const targets = [...changed].map((f) => path.join(root, f)).filter((f) => { try { return fs.statSync(f).isFile() && !TEXT_EXT.has(path.extname(f).toLowerCase()); } catch { return false; } }).slice(0, 200);
  if (!targets.length) return;
  try { execFileSync(clam, ['--no-summary', '-i', ...targets], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], timeout: 180000 }); }
  catch (e) { for (const l of String(e.stdout || '').split('\n')) { const m = l.match(/^(.+): (.+) FOUND$/); if (m) add('block', 'Virus scanner found malware', rel(root, m[1]), 0, m[2]); } }
}

// ---------------------------------------------------------------- node_modules scan
function scanNodeModules(root, lockfiles, onlyNames) {
  const dirs = new Set(lockfiles.map((l) => path.join(path.dirname(l), 'node_modules')));
  dirs.add(path.join(root, 'node_modules'));
  let files = 0;
  for (const nmDir of dirs) {
    if (!fs.existsSync(nmDir)) continue;
    const targets = [];
    if (onlyNames) {
      for (const n of onlyNames) {
        targets.push(path.join(nmDir, n));
        const pn = path.join(nmDir, '.pnpm');
        if (fs.existsSync(pn)) for (const d of fs.readdirSync(pn)) if (d.startsWith(n.replace('/', '+') + '@')) targets.push(path.join(pn, d, 'node_modules', n));
      }
    } else targets.push(nmDir);
    for (const t of targets) {
      if (!fs.existsSync(t)) continue;
      const stack = [t];
      while (stack.length) {
        const d = stack.pop(); let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
        for (const e of ents) {
          const p = path.join(d, e.name);
          if (e.isSymbolicLink()) continue;
          if (e.isDirectory()) { if (e.name !== '.cache') stack.push(p); continue; }
          if (!e.isFile()) continue;
          if (/^(bun_environ(?:)ment|setup_(?:)bun)\.js$/.test(e.name)) add('block', 'Package contains a known worm file (the Shai Hulud npm worm)', rel(root, p), 0, e.name);
          const ext = path.extname(e.name).toLowerCase();
          if (!(CODE_EXT.has(ext) || e.name === 'package.json')) continue;
          const text = readText(p); if (text === null) continue;
          files++; scanText(root, p, e.name, text, 'nm');
        }
      }
    }
  }
  return files;
}

// ---------------------------------------------------------------- Python environments
function findVenvs(root) {
  const found = new Set(); const check = (d) => { if (fs.existsSync(path.join(d, 'pyvenv.cfg'))) found.add(d); };
  const kids = (d) => { try { return fs.readdirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory() && !['node_modules', '.git'].includes(e.name)).map((e) => path.join(d, e.name)); } catch { return []; } };
  check(root);
  for (const a of kids(root)) { check(a); for (const b of kids(a)) check(b); }
  return [...found];
}
function sitePackages(venv) {
  const out = [];
  for (const lib of ['lib', 'Lib']) {
    const d = path.join(venv, lib); if (!fs.existsSync(d)) continue;
    if (fs.existsSync(path.join(d, 'site-packages'))) out.push(path.join(d, 'site-packages'));
    try { for (const e of fs.readdirSync(d)) if (/^python/.test(e) && fs.existsSync(path.join(d, e, 'site-packages'))) out.push(path.join(d, e, 'site-packages')); } catch {}
  }
  return out;
}
function installedDists(sp) {
  const res = [];
  try {
    for (const e of fs.readdirSync(sp)) {
      const m = e.match(/^(.+?)-([^-]+)\.(dist-info|egg-info)$/);
      if (m) res.push({ eco: 'pypi', name: normPy(m[1]), version: m[2], lock: sp, dir: path.join(sp, e), script: false });
    }
  } catch {}
  return res;
}
function scanSitePackages(root, venvs, onlyNames) {
  let files = 0;
  for (const v of venvs) for (const sp of sitePackages(v)) {
    // .pth files run every time Python starts: always check them
    try { for (const e of fs.readdirSync(sp)) if (e.endsWith('.pth')) { const t = readText(path.join(sp, e)); if (t) { files++; checkPth(root, path.join(sp, e), rel(root, path.join(sp, e)), t, true); } } } catch {}
    let targets = [];
    if (onlyNames) {
      for (const d of installedDists(sp)) {
        if (!onlyNames.has(d.name)) continue;
        const rec = readText(path.join(d.dir, 'RECORD')) || '';
        for (const l of rec.split('\n')) { const fp = l.split(',')[0]; if (fp && /\.(py|pth)$/.test(fp)) targets.push(path.resolve(sp, fp)); }
        const top = readText(path.join(d.dir, 'top_level.txt'));
        if (!rec && top) for (const t of top.split('\n').filter(Boolean)) targets.push(path.join(sp, t));
      }
    } else targets = [sp];
    for (const t of targets) {
      let st; try { st = fs.statSync(t); } catch { continue; }
      if (st.isFile()) { const tx = readText(t); if (tx) { files++; scanText(root, t, path.basename(t), tx, 'nm'); } continue; }
      const stack = [t];
      while (stack.length) {
        const d = stack.pop(); let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { continue; }
        for (const e of ents) {
          const p = path.join(d, e.name);
          if (e.isSymbolicLink()) continue;
          if (e.isDirectory()) { if (e.name !== '__pycache__') stack.push(p); continue; }
          if (!e.isFile() || !/\.py$/.test(e.name)) continue;
          const tx = readText(p); if (tx === null) continue;
          files++; scanText(root, p, e.name, tx, 'nm');
        }
      }
    }
  }
  return files;
}

// ---------------------------------------------------------------- main scan
async function scan(root, stateFile, opts) {
  const state = readJSON(stateFile, {});
  const first = !state.packages || state.packages.length === 0;
  let files = 0; const lockfiles = []; const directNames = new Set();
  walk(root, (f, name) => {
    if (['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'uv.lock', 'poetry.lock', 'pdm.lock', 'Pipfile.lock'].includes(name)
      || /^requirements.*\.txt$|^constraints.*\.txt$/.test(name)) lockfiles.push(f);
    if (/^requirements.*\.txt$/.test(name)) { const t = readText(f) || ''; for (const l of t.split('\n')) { const m = l.match(/^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/); if (m) directNames.add('pypi:' + normPy(m[1])); } }
    if (name === 'pyproject.toml') { const t = readText(f) || ''; for (const m of t.matchAll(/^\s*"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*[<>=!~;"]/gm)) directNames.add('pypi:' + normPy(m[1]));
      for (const m of t.matchAll(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*["{]/gm)) directNames.add('pypi:' + normPy(m[1])); }
    if (/^\.npmrc$/.test(name)) checkNpmrc(root, f);
    if (name === 'package.json') { const pj = readJSON(f, {}); for (const s of ['dependencies', 'devDependencies', 'optionalDependencies']) for (const n of Object.keys(pj[s] || {})) directNames.add(n); }
    const ext = path.extname(name).toLowerCase();
    if (ext === '.pth') { const t = readText(f); if (t !== null) { files++; scanText(root, f, name, t, 'project'); } return; }
    if (!TEXT_EXT.has(ext) && !name.startsWith('.')) {
      const bk = binaryKind(f);
      if (bk) add('warn', `${bk} file inside the project`, rel(root, f), 0, name);
      return;
    }
    if (!TEXT_EXT.has(ext)) return;
    const text = readText(f); if (text === null) return;
    files++; scanText(root, f, name, text, 'project');
  });

  gitChecks(root, state);
  diffCheck(root, state);
  clamCheck(root, state);

  const pkgs = parseLockfiles(lockfiles);
  const venvs = findVenvs(root);
  for (const v of venvs) for (const sp of sitePackages(v)) for (const d of installedDists(sp)) { const k = `pypi:${d.name}@${d.version}`; if (!pkgs.has(k)) pkgs.set(k, d); }
  const approvedPk = new Set(state.packages || []);
  const added = [...pkgs.entries()].filter(([k]) => !approvedPk.has(k)).map(([, v]) => v);
  if (!first && added.length) {
    const scripted = added.filter((p) => p.script);
    if (scripted.length) add('warn', 'New package(s) that run install scripts', '', 0, scripted.slice(0, 15).map((p) => `${p.name}@${p.version}`).join(', '));
    add('info', `${added.length} new or updated package(s) since the last check`, '', 0, added.slice(0, 12).map((p) => `${p.name}@${p.version}`).join(', ') + (added.length > 12 ? ', ...' : ''));
    typosquatCheck(added, directNames);
  }
  const osv = await osvCheck(pkgs);
  if (!first) await registryCheck(added);
  let nmFiles = 0;
  if (opts.postInstall || first || opts.full) {
    const all = first || opts.full;
    nmFiles = scanNodeModules(root, lockfiles, all ? null : new Set(added.filter((p) => p.eco !== 'pypi').map((p) => p.name)));
    nmFiles += scanSitePackages(root, venvs, all ? null : new Set(added.filter((p) => p.eco === 'pypi').map((p) => p.name)));
  }

  // results
  const allow = new Set(state.allow || []);
  const shown = findings.filter((f) => !allow.has(f.key) || f.extra === 'net');
  const block = shown.filter((f) => f.level === 'block'); const warn = shown.filter((f) => f.level === 'warn'); const info = shown.filter((f) => f.level === 'info');
  const fmt = (f) => `   - ${f.kind}${f.file ? `: ${f.file}${f.line ? `:${f.line}` : ''}` : ''}${f.detail ? `\n       ${f.detail}` : ''}`;
  const name = path.basename(root);
  for (const f of info) out(c('2', `[safe-run] ${f.kind}${f.detail ? ': ' + f.detail : ''}`));
  if (block.length) {
    out(c('1;31', `[safe-run] STOPPED. Possible malware in ${name}:`));
    block.forEach((f) => out(c('31', fmt(f))));
    if (warn.length) { out(c('1;33', '[safe-run] Also worth a look:')); warn.forEach((f) => out(fmt(f))); }
    out(c('1;31', '[safe-run] Nothing was run. Open those files and look before doing anything else.'));
    out(c('1;31', '[safe-run] If you are sure it is safe, run:  safe-run approve'));
  } else if (warn.length) {
    out(c('1;33', `[safe-run] Worth a look before running ${name}:`));
    warn.forEach((f) => out(fmt(f)));
  } else {
    out(c('1;36', '[safe-run]') + ` Clean: ${files} project files${nmFiles ? `, ${nmFiles} package files` : ''}, ${pkgs.size} packages checked against the malware database${osv.ok ? '' : ' (database offline)'}.`);
  }
  if (osv.vulns && !block.length) out(c('2', `[safe-run] Note: ${osv.vulns} known security bug(s) in your packages (not malware). Run "npm audit" or "pip-audit" when you have time.`));

  const keep = (f) => f.extra !== 'net' && (opts.approve || f.level === 'warn' || f.level === 'info');
  const next = { fp: process.env.SAFE_RUN_FP || '', head: git(root, ['rev-parse', 'HEAD']).trim(), packages: [...pkgs.keys()],
    allow: [...new Set([...(state.allow || []), ...findings.filter(keep).map((f) => f.key)])], checked: new Date().toISOString() };
  fs.writeFileSync(stateFile + '.pending', JSON.stringify(next));
  return block.length ? 20 : warn.length ? 10 : 0;
}

// ---------------------------------------------------------------- packages named on the command line
async function pkgcheck(eco, specs) {
  const list = [];
  for (const s of specs) {
    if (!s || /^[.~/]|:\/\/|^git\+|^file:|^link:|\.(tgz|tar\.gz|whl|zip)$/.test(s)) continue;
    if (eco === 'npm') {
      const m = s.match(/^((?:@[^/@]+\/)?[^@/]+)(?:@(.+))?$/); if (!m) continue;
      list.push({ eco, name: m[1], want: m[2] && /^\d+\.\d+\.\d+([-+].*)?$/.test(m[2]) ? m[2] : null });
    } else {
      const name = s.split(/[\[<>=!~;@ ]/)[0]; if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(name)) continue;
      const pin = s.match(/===?\s*([A-Za-z0-9.!+_-]+)/); list.push({ eco, name: normPy(name), want: pin ? pin[1] : null });
    }
  }
  if (!list.length || OFFLINE) return 0;
  const pkgs = new Map();
  await pool(list, 6, async (p) => {
    let version = p.want;
    if (!version) {
      const url = p.eco === 'npm' ? `${process.env.SAFE_RUN_REGISTRY || 'https://registry.npmjs.org'}/${p.name.replace('/', '%2F')}` : `${process.env.SAFE_RUN_PYPI || 'https://pypi.org/pypi'}/${encodeURIComponent(p.name)}/json`;
      const r = await fetchJSON(url, {}, 6000);
      if (r.status === 404) { add('block', `"${p.name}" does not exist on ${p.eco === 'npm' ? 'npm' : 'PyPI'} (removed for malware, or a typo)`, '', 0, p.name); return; }
      if (!r.body) return;
      version = p.eco === 'npm' ? (r.body['dist-tags'] || {}).latest : (r.body.info || {}).version;
    }
    if (version) pkgs.set(`${p.eco === 'pypi' ? 'pypi:' : ''}${p.name}@${version}`, { eco: p.eco, name: p.name, version, lock: '', script: false });
  });
  const vals = [...pkgs.values()];
  typosquatCheck(vals, new Set(vals.map((p) => (p.eco === 'pypi' ? 'pypi:' : '') + p.name)));
  await osvCheck(pkgs);
  await registryCheck(vals);
  const block = findings.filter((f) => f.level === 'block'); const warn = findings.filter((f) => f.level === 'warn');
  const fmt = (f) => `   - ${f.kind}${f.detail ? `\n       ${f.detail}` : ''}`;
  if (netDown) out(c('33', `[safe-run] Could not reach the package databases (offline?), so ${list.map((p) => p.name).join(', ')} could not be looked up before downloading.`));
  if (block.length) {
    out(c('1;31', `[safe-run] STOPPED before downloading ${list.map((p) => p.name).join(', ')}:`)); block.forEach((f) => out(c('31', fmt(f))));
    out(c('1;31', '[safe-run] Nothing was downloaded. If you are sure, run it again with SAFE_RUN_SKIP=1 in front.'));
    return 20;
  }
  if (warn.length) { out(c('1;33', `[safe-run] Worth a look before installing ${list.map((p) => p.name).join(', ')}:`)); warn.forEach((f) => out(fmt(f))); return 10; }
  return 0;
}

// ---------------------------------------------------------------- cli
const [mode, a1, a2, ...rest] = process.argv.slice(2);
try {
  if (mode === 'scan') {
    const code = await scan(path.resolve(a1), a2, { postInstall: rest.includes('--post-install'), approve: rest.includes('--approve'), full: rest.includes('--full') });
    process.exit(code);
  } else if (mode === 'pkgcheck') {
    process.exit(await pkgcheck(a1 === 'pypi' ? 'pypi' : 'npm', [a2, ...rest].filter(Boolean)));
  } else if (mode === 'commit') {
    fs.renameSync(a1 + '.pending', a1); process.exit(0);
  } else { out('usage: scanner.mjs scan <root> <state> [--post-install] [--approve] | commit <state>'); process.exit(30); }
} catch (e) { out(c('1;31', `[safe-run] scanner error: ${e.message}`)); process.exit(30); }
