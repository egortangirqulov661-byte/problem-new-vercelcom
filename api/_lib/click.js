import { createHash } from 'node:crypto';
import { isAllowed } from './hosts.js';

const LIMIT = 1024;
const SLOTS = Object.freeze({ left: 7, right: 7, top: 5, bottom: 5, carousel: 6 });
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const HOSTNAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,58}[a-z0-9])$/;
const JSON_TYPE = /^application\/json(?:[ \t]*;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8"))?$/i;
const reply = status => new Response(null, {
  status,
  headers: {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...(status === 405 ? { Allow: 'POST' } : {})
  }
});

function approvedHost(request) {
  const { headers } = request;
  const raw = headers.get('host');
  if (!raw || raw.length > 257) return null;
  const host = raw.toLowerCase().replace(/:443$/, '');
  if (!HOSTNAME.test(host) || headers.get('origin') !== 'https://' + host) return null;
  const site = headers.get('sec-fetch-site');
  if (site !== null && site !== 'same-origin') return null;

  // Vercel's Node bridge may reconstruct an internal http URL for an HTTPS request.
  const url = new URL(request.url);
  const forwarded = headers.get('x-forwarded-proto');
  if (url.host !== host || url.username || url.password ||
      (forwarded !== null && forwarded !== 'https') ||
      !(url.protocol === 'https:' || (url.protocol === 'http:' && forwarded === 'https'))) return null;
  const digest = createHash('sha256').update(host, 'ascii').digest('hex');
  return isAllowed(digest) ? digest : null;
}

function parseCity(headers) {
  const encoded = headers.get('x-vercel-ip-city');
  if (!encoded || encoded.length > 864) return null;
  try {
    const city = decodeURIComponent(encoded.replace(/\+/g, ' ')).normalize('NFC').trim();
    if (city.length > 96 || !/^[\p{L}][\p{L}\p{M}\p{N} .’'()-]*$/u.test(city)) return null;
    return city;
  } catch {
    return null;
  }
}

function validate(event) {
  if (!event || typeof event !== 'object' || Array.isArray(event) ||
      Object.keys(event).some(key => !['eventId', 'zone', 'id', 'source'].includes(key)) ||
      typeof event.eventId !== 'string' || !UUID.test(event.eventId) ||
      typeof event.zone !== 'string' || !Object.hasOwn(SLOTS, event.zone) ||
      !Number.isInteger(event.id) || event.id < 1 || event.id > SLOTS[event.zone]) return false;
  if (event.source === undefined) return true;
  if (typeof event.source !== 'string' || event.source.length > 253 ||
      !/^[a-zA-Z0-9.-]+$/.test(event.source)) return false;
  event.source = event.source.toLowerCase();
  if (!HOSTNAME.test(event.source)) return false;
  try {
    return new URL('https://' + event.source).hostname === event.source;
  } catch {
    return false;
  }
}

async function readEvent(request) {
  const { headers, body } = request;
  if (!JSON_TYPE.test(headers.get('content-type') ?? '') ||
      (headers.get('content-encoding') ?? 'identity').toLowerCase() !== 'identity') {
    return reply(415);
  }
  const length = headers.get('content-length');
  if (length !== null) {
    if (!/^(0|[1-9][0-9]*)$/.test(length)) return reply(400);
    if (Number(length) > LIMIT) return reply(413);
  }
  if (!body) return reply(400);
  const bytes = new Uint8Array(LIMIT);
  const reader = body.getReader();
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.byteLength > LIMIT) {
        void reader.cancel().catch(() => {});
        return reply(413);
      }
      bytes.set(value, size);
      size += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  if (!size || (length !== null && Number(length) !== size)) return reply(400);
  const raw = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, size));
  const event = JSON.parse(raw);
  return validate(event) ? event : reply(400);
}

export async function handleClick(request, store, trustedGeo) {
  if (request.method !== 'POST') return reply(405);
  let event, hostHash;
  try {
    hostHash = approvedHost(request);
    if (!hostHash) return reply(403);
    event = await readEvent(request);
    if (event instanceof Response) return event;
  } catch {
    return reply(400);
  }
  if (!store) return reply(503);
  try {
    await store({
      eventId: event.eventId,
      hostHash,
      zone: event.zone,
      slotId: event.id,
      sourceHost: event.source ?? null,
      city: trustedGeo ? parseCity(request.headers) : null
    });
    return reply(204);
  } catch {
    // Driver errors can contain the connection string or bound values.
    return reply(503);
  }
}

export const insertClick = (sql, { eventId, hostHash, zone, slotId, sourceHost, city }) =>
  sql.query(
    'INSERT INTO public.ad_click_events (event_id, host_sha256, zone, slot_id, source_host, city) ' +
    'VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (event_id) DO NOTHING',
    [eventId, hostHash, zone, slotId, sourceHost, city]
  );
