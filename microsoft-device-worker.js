const CLIENT_ID = '2b9a2581-98d6-45ba-8fde-dd4ef9efcbf7';
const AUTHORITY = 'https://login.microsoftonline.com/consumers/oauth2/v2.0';
const ALLOWED_ORIGINS = new Set(['https://vexoraproxy.net', 'https://www.vexoraproxy.net']);

function cors(origin) {
  const allowed = ALLOWED_ORIGINS.has(origin) ? origin : 'https://vexoraproxy.net';
  return {
    'Access-Control-Allow-Origin': allowed,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Access-Control-Max-Age': '86400',
    'Vary': 'Origin'
  };
}
function json(data, status, origin) {
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...cors(origin) }
  });
}
function decodePart(part) {
  const normalized = part.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(normalized), c => c.charCodeAt(0));
}
async function verifyMicrosoftIdToken(token) {
  const pieces = token.split('.');
  if (pieces.length !== 3) throw new Error('Microsoft returned an invalid identity token.');
  const header = JSON.parse(new TextDecoder().decode(decodePart(pieces[0])));
  const claims = JSON.parse(new TextDecoder().decode(decodePart(pieces[1])));
  if (header.alg !== 'RS256' || !header.kid) throw new Error('Microsoft identity token used an unsupported signature.');
  if (claims.aud !== CLIENT_ID) throw new Error('Microsoft identity token was issued for a different app.');
  if (!claims.tid || claims.iss !== `https://login.microsoftonline.com/${claims.tid}/v2.0`) {
    throw new Error('Microsoft identity token issuer could not be verified.');
  }
  const now = Math.floor(Date.now() / 1000);
  if (!claims.exp || claims.exp <= now || (claims.nbf && claims.nbf > now + 60)) {
    throw new Error('Microsoft identity token has expired or is not yet valid.');
  }
  const keysResponse = await fetch('https://login.microsoftonline.com/consumers/discovery/v2.0/keys');
  if (!keysResponse.ok) throw new Error('Could not load Microsoft signing keys.');
  const keySet = await keysResponse.json();
  const jwk = (keySet.keys || []).find(k => k.kid === header.kid);
  if (!jwk) throw new Error('Microsoft signing key was not found.');
  const publicKey = await crypto.subtle.importKey(
    'jwk', jwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false, ['verify']
  );
  const signedData = new TextEncoder().encode(`${pieces[0]}.${pieces[1]}`);
  const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', publicKey, decodePart(pieces[2]), signedData);
  if (!valid) throw new Error('Microsoft identity token signature is invalid.');
  return {
    sub: claims.sub || null,
    name: claims.name || null,
    email: claims.email || claims.preferred_username || null,
    preferred_username: claims.preferred_username || null
  };
}

export default {
  async fetch(request) {
    const origin = request.headers.get('Origin') || '';
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors(origin) });
    if (origin && !ALLOWED_ORIGINS.has(origin)) return json({ error: 'Origin not allowed.' }, 403, origin);
    if (request.method !== 'POST') return json({ error: 'Use POST.' }, 405, origin);

    const url = new URL(request.url);
    let body = {};
    try { body = await request.json(); } catch { return json({ error: 'Invalid JSON body.' }, 400, origin); }

    if (url.pathname === '/device/start') {
      const form = new URLSearchParams({
        client_id: CLIENT_ID,
        scope: 'openid profile email offline_access XboxLive.signin'
      });
      const ms = await fetch(`${AUTHORITY}/devicecode`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form
      });
      const data = await ms.json();
      if (!ms.ok) return json({ error: data.error, error_description: data.error_description }, ms.status, origin);
      return json({
        device_code: data.device_code,
        user_code: data.user_code,
        verification_uri: data.verification_uri || 'https://microsoft.com/devicelogin',
        expires_in: data.expires_in,
        interval: data.interval
      }, 200, origin);
    }

    if (url.pathname === '/device/poll') {
      if (typeof body.device_code !== 'string' || body.device_code.length < 10 || body.device_code.length > 5000) {
        return json({ error: 'Missing or invalid device code.' }, 400, origin);
      }
      const form = new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:device_code',
        client_id: CLIENT_ID,
        device_code: body.device_code
      });
      const ms = await fetch(`${AUTHORITY}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form
      });
      const data = await ms.json();
      if (!ms.ok) {
        if (data.error === 'authorization_pending') return json({ status: 'pending' }, 200, origin);
        if (data.error === 'slow_down') return json({ status: 'slow_down' }, 200, origin);
        return json({ status: 'failed', error: data.error, error_description: data.error_description }, 400, origin);
      }
      if (!data.id_token) return json({ status: 'failed', error: 'missing_id_token', error_description: 'Microsoft did not return an identity token. Check the app registration scopes.' }, 400, origin);
      try {
        const profile = await verifyMicrosoftIdToken(data.id_token);
        return json({ status: 'complete', profile }, 200, origin);
      } catch (err) {
        return json({ status: 'failed', error: 'identity_verification_failed', error_description: err.message }, 400, origin);
      }
    }
    return json({ error: 'Not found.' }, 404, origin);
  }
};
