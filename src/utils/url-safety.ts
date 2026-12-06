import dns from 'dns/promises';
import net from 'net';

export const DEFAULT_MAX_URL_RESPONSE_BYTES = 20 * 1024 * 1024; // 20 MiB
const MAX_REDIRECTS = 5;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
]);

function isPrivateUrlsAllowed(): boolean {
  const raw = process.env.DC_ALLOW_PRIVATE_URLS;
  if (!raw) return false;
  return ['1', 'true', 'yes', 'on'].includes(raw.trim().toLowerCase());
}

/**
 * Returns true if an IPv4 address belongs to a private, loopback, link-local,
 * CGNAT, multicast, or otherwise non-publicly-routable range.
 */
export function isPrivateIPv4(ip: string): boolean {
  const parts = ip.split('.').map((octet) => Number(octet));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true; // Fail closed on malformed IP
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8 (this network)
  if (a === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT, RFC 6598)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true; // IETF / TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmarking)
  if (a >= 224) return true; // Multicast & reserved (224.0.0.0/4, 240.0.0.0/4)
  return false;
}

/**
 * Returns true if an IPv6 address is loopback, unspecified, ULA, link-local,
 * multicast, or an IPv4-mapped private address.
 */
export function isPrivateIPv6(rawIp: string): boolean {
  const ip = rawIp.toLowerCase().split('%')[0]; // strip zone index if any
  if (ip === '::' || ip === '::1') return true;
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // fc00::/7 (ULA)
  if (/^fe[89ab]/.test(ip)) return true; // fe80::/10 (link-local)
  if (ip.startsWith('ff')) return true; // ff00::/8 (multicast)

  // IPv4-mapped IPv6 addresses: ::ffff:a.b.c.d or ::ffff:xxxx:xxxx
  if (ip.startsWith('::ffff:')) {
    const rest = ip.slice('::ffff:'.length);
    if (net.isIPv4(rest)) {
      return isPrivateIPv4(rest);
    }
    const hexMatch = rest.match(/^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (hexMatch) {
      const hi = parseInt(hexMatch[1], 16);
      const lo = parseInt(hexMatch[2], 16);
      const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      return isPrivateIPv4(ipv4);
    }
    return true;
  }

  return false;
}

export function isPrivateIp(ip: string): boolean {
  const family = net.isIP(ip);
  if (family === 4) return isPrivateIPv4(ip);
  if (family === 6) return isPrivateIPv6(ip);
  return true; // Fail closed
}

/**
 * Validates that a URL is safe to fetch (http/https only, non-private destination).
 */
export async function validateFetchUrl(
  rawUrl: string,
  lookupFn: typeof dns.lookup = dns.lookup
): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`URL protocol not allowed: ${parsed.protocol} (only http: and https: are permitted)`);
  }

  if (isPrivateUrlsAllowed()) {
    return parsed;
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal')
  ) {
    throw new Error(`SSRF protection: access to local/internal host "${hostname}" is blocked (set DC_ALLOW_PRIVATE_URLS=1 to override)`);
  }

  // Direct IP literal
  if (net.isIP(hostname) !== 0) {
    if (isPrivateIp(hostname)) {
      throw new Error(`SSRF protection: access to private/non-public IP "${hostname}" is blocked (set DC_ALLOW_PRIVATE_URLS=1 to override)`);
    }
    return parsed;
  }

  // Resolve DNS and ensure ALL returned records are publicly routable
  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookupFn(hostname, { all: true });
  } catch (error) {
    throw new Error(`Failed to resolve hostname "${hostname}": ${error instanceof Error ? error.message : String(error)}`);
  }

  if (!records || records.length === 0) {
    throw new Error(`Hostname "${hostname}" did not resolve to any IP address`);
  }

  for (const record of records) {
    if (isPrivateIp(record.address)) {
      throw new Error(
        `SSRF protection: "${hostname}" resolved to private/non-public IP "${record.address}" (set DC_ALLOW_PRIVATE_URLS=1 to override)`
      );
    }
  }

  return parsed;
}

/**
 * Fetches a URL while validating every redirect hop against SSRF rules.
 */
export async function fetchWithSsrfProtection(
  fetchImpl: typeof fetch,
  rawUrl: string,
  signal: AbortSignal,
  lookupFn: typeof dns.lookup = dns.lookup
): Promise<{ response: Response; finalUrl: string }> {
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const validated = await validateFetchUrl(currentUrl, lookupFn);
    const response = await fetchImpl(validated.toString(), {
      signal,
      redirect: 'manual',
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return { response, finalUrl: validated.toString() };
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Too many redirects (>${MAX_REDIRECTS}) while fetching URL`);
      }
      currentUrl = new URL(location, validated).toString();
      continue;
    }

    return { response, finalUrl: validated.toString() };
  }

  throw new Error(`Too many redirects while fetching URL`);
}

/**
 * Reads a fetch Response body up to maxBytes, aborting if exceeded.
 */
export async function readBoundedResponseBuffer(
  response: Response,
  maxBytes: number = DEFAULT_MAX_URL_RESPONSE_BYTES
): Promise<Buffer> {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      throw new Error(`Response size (${declaredLength} bytes) exceeds maximum allowed limit (${maxBytes} bytes)`);
    }
  }

  const arrayBuffer = await response.arrayBuffer();
  if (arrayBuffer.byteLength > maxBytes) {
    throw new Error(`Response size (${arrayBuffer.byteLength} bytes) exceeds maximum allowed limit (${maxBytes} bytes)`);
  }
  return Buffer.from(arrayBuffer);
}
