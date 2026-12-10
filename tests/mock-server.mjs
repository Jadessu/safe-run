// Fake npm registry, PyPI and malware database for the tests. Never used outside tests.
import http from 'node:http';
const now = new Date().toISOString(); const old = '2020-01-01T00:00:00.000Z';
const BAD = new Set(['evil-pkg', 'evil-py']);
http.createServer((req, res) => {
  if (req.url.startsWith('/hang')) return; // never answers: a dead or captive Wi-Fi
  let body = ''; req.on('data', (d) => (body += d)); req.on('end', () => {
    res.setHeader('content-type', 'application/json');
    if (req.url.startsWith('/osv')) {
      const q = JSON.parse(body).queries;
      return res.end(JSON.stringify({ results: q.map((x) => (BAD.has(x.package.name) ? { vulns: [{ id: 'MAL-2026-1234' }] } : {})) }));
    }
    if (req.url.startsWith('/pypi/')) {
      const name = decodeURIComponent(req.url.split('/')[2]);
      if (name === 'gone-py') { res.statusCode = 404; return res.end('{}'); }
      const fresh = name === 'fresh-py';
      const type = name === 'sdist-py' ? 'sdist' : 'bdist_wheel';
      return res.end(JSON.stringify({ info: { name, version: '1.0.0' },
        releases: { '1.0.0': [{ upload_time_iso_8601: fresh ? now : old, packagetype: type, yanked: false }] } }));
    }
    const name = decodeURIComponent(req.url.split('/').pop());
    if (name === 'gone-pkg') { res.statusCode = 404; return res.end('{}'); }
    const fresh = name === 'fresh-pkg';
    return res.end(JSON.stringify({ name, description: 'x', 'dist-tags': { latest: '1.0.0' }, time: { created: fresh ? now : old, '1.0.0': fresh ? now : old },
      versions: { '1.0.0': { scripts: name === 'scripty' ? { postinstall: 'node build.js' } : {} } } }));
  });
}).listen(4873);
