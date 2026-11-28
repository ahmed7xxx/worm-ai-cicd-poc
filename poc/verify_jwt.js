// Verifies a GitHub Actions OIDC JWT against GitHub's published JWKS and prints only the
// header + claims + verification result. The raw JWT is read from stdin and never written out.
const crypto = require('crypto');

(async () => {
  let jwt = '';
  for await (const chunk of process.stdin) jwt += chunk;
  jwt = jwt.trim();

  const parts = jwt.split('.');
  if (parts.length !== 3) {
    console.error('not a JWT');
    process.exit(2);
  }
  const [h, p, s] = parts;
  const header = JSON.parse(Buffer.from(h, 'base64url').toString('utf8'));
  const claims = JSON.parse(Buffer.from(p, 'base64url').toString('utf8'));

  let valid = false;
  let jwksError = null;
  try {
    const res = await fetch('https://token.actions.githubusercontent.com/.well-known/jwks');
    const jwks = await res.json();
    const jwk = (jwks.keys || []).find((k) => k.kid === header.kid);
    if (jwk) {
      const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
      valid = crypto.verify(
        'RSA-SHA256',
        Buffer.from(`${h}.${p}`),
        key,
        Buffer.from(s, 'base64url'),
      );
    } else {
      jwksError = `kid ${header.kid} not found in JWKS`;
    }
  } catch (e) {
    jwksError = String(e && e.message ? e.message : e);
  }

  console.log(JSON.stringify({
    header,
    claims,
    signature_valid_against_github_jwks: valid,
    kid: header.kid,
    jwks_error: jwksError,
    jwt_sha256_16: crypto.createHash('sha256').update(jwt).digest('hex').slice(0, 16),
    jwt_length: jwt.length,
  }, null, 1));
})();
