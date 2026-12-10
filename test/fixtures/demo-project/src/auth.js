// Token handling. Uses jsonwebtoken 8.5.1 (vulnerable: GHSA-qwph-4952-7xr6 and others).
const jwt = require('jsonwebtoken');

const SECRET = process.env.JWT_SECRET || 'dev-only-secret';

function issueToken(user) {
  return jwt.sign({ sub: user.id, role: user.role }, SECRET, { expiresIn: '1h' });
}

// Verifies a token taken straight from the Authorization header.
// No `algorithms` list is pinned, which is exactly what the 8.x advisories exploit.
function verifyToken(token) {
  return jwt.verify(token, SECRET);
}

module.exports = { issueToken, verifyToken };
