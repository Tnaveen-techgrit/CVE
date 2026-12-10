// Small HTTP API that ties the modules together.
//   POST /token           -> issues a demo token
//   POST /render (Bearer) -> renders {template, data} from the request body
const http = require('http');
const { issueToken, verifyToken } = require('./auth');
const { renderEmail, greetingName } = require('./email');

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      try { resolve(body ? JSON.parse(body) : {}); } catch (err) { reject(err); }
    });
  });
}

function send(res, status, payload) {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'POST' && req.url === '/token') {
      return send(res, 200, { token: issueToken({ id: 'demo', role: 'user' }) });
    }
    if (req.method === 'POST' && req.url === '/render') {
      const token = (req.headers.authorization || '').replace(/^Bearer /, '');
      const user = verifyToken(token);
      const body = await readJson(req);
      const html = renderEmail(body.template, { name: greetingName(body.user || {}), ...body.data });
      return send(res, 200, { user: user.sub, html });
    }
    send(res, 404, { error: 'not found' });
  } catch (err) {
    send(res, 400, { error: err.message });
  }
});

if (require.main === module) {
  const port = Number(process.env.PORT) || 3000;
  server.listen(port, () => console.log(`listening on http://localhost:${port}`));
}

module.exports = { server };
