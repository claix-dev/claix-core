// SSRF guard for the customer database dial. The strict rule (public unicast only) is
// what a multi-tenant host needs; Core defaults to SsrfPolicy below.

type Cidr4 = [number, number];

const BLOCKED_V4: Cidr4[] = [
  [ip4("0.0.0.0"), 8],
  [ip4("10.0.0.0"), 8],
  [ip4("100.64.0.0"), 10],
  [ip4("127.0.0.0"), 8],
  [ip4("168.63.129.16"), 32],
  [ip4("169.254.0.0"), 16],
  [ip4("172.16.0.0"), 12],
  [ip4("192.0.0.0"), 24],
  [ip4("192.0.2.0"), 24],
  [ip4("192.88.99.0"), 24],
  [ip4("192.168.0.0"), 16],
  [ip4("198.18.0.0"), 15],
  [ip4("198.51.100.0"), 24],
  [ip4("203.0.113.0"), 24],
  [ip4("224.0.0.0"), 4],
  [ip4("240.0.0.0"), 4],
];

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".lan",
  ".home",
  ".corp",
  ".home.arpa",
  ".in-addr.arpa",
  ".ip6.arpa",
  ".test",
  ".example",
  ".invalid",
  ".onion",
];

function ip4(text: string): number {
  const parts = text.split(".").map(Number);
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

export function parseIPv4(text: string): number | null {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(text)) return null;
  const parts = text.split(".").map(Number);
  if (parts.some((part) => part > 255)) return null;
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

/** Returns the 8 hextets of an IPv6 address, or null if it is not one. */
export function parseIPv6(text: string): number[] | null {
  let value = text.trim().toLowerCase();
  if (value.startsWith("[") && value.endsWith("]")) value = value.slice(1, -1);
  if (value.includes("%")) return null;
  if (!value.includes(":")) return null;

  let tail: number[] = [];
  const lastColon = value.lastIndexOf(":");
  const maybeV4 = value.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const v4 = parseIPv4(maybeV4);
    if (v4 === null) return null;
    tail = [v4 >>> 16, v4 & 0xffff];
    value = value.slice(0, lastColon + 1) + "0";
  }

  const halves = value.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part === "" ? [] : part.split(":"));
  const head = parse(halves[0]);
  const rest = halves.length === 2 ? parse(halves[1]) : [];
  const groups = [...head, ...rest];
  if (groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;

  const expectedGroups = 8 - (tail.length ? 1 : 0);
  let hextets: number[];
  if (halves.length === 2) {
    const missing = expectedGroups - groups.length;
    if (missing < 1) return null;
    hextets = [...head, ...Array(missing).fill("0"), ...rest].map((g) => parseInt(g, 16));
  } else {
    if (groups.length !== expectedGroups) return null;
    hextets = groups.map((g) => parseInt(g, 16));
  }

  if (tail.length) hextets = [...hextets.slice(0, 6), ...tail];
  return hextets.length === 8 ? hextets : null;
}

function v4Blocked(address: number): boolean {
  if (address === 0xffffffff) return true;
  return BLOCKED_V4.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((address & mask) >>> 0) === ((base & mask) >>> 0);
  });
}

function embeddedV4(h: number[], from: number): number {
  return ((h[from] << 16) | h[from + 1]) >>> 0;
}

function v6Blocked(h: number[]): boolean {
  const allZeroPrefix = (count: number) => h.slice(0, count).every((x) => x === 0);

  if (allZeroPrefix(7) && (h[7] === 0 || h[7] === 1)) return true;
  // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
  if (allZeroPrefix(5) && h[5] === 0xffff) return v4Blocked(embeddedV4(h, 6));
  if (allZeroPrefix(6)) return v4Blocked(embeddedV4(h, 6));
  // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
  if (h[0] === 0x64 && h[1] === 0xff9b) {
    if (h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return v4Blocked(embeddedV4(h, 6));
    if (h[2] === 1) return true;
  }
  // 6to4 2002::/16 embeds an IPv4 address
  if (h[0] === 0x2002) return v4Blocked(embeddedV4(h, 1));
  // Teredo 2001::/32, documentation 2001:db8::/32, ORCHID 2001:10::/28 and 2001:20::/28
  if (h[0] === 0x2001 && (h[1] === 0 || h[1] === 0xdb8 || (h[1] & 0xfff0) === 0x10 || (h[1] & 0xfff0) === 0x20)) {
    return true;
  }
  // Discard-only 100::/64
  if (h[0] === 0x100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  // Unique local fc00::/7 (includes fd00:ec2::254 metadata), link-local fe80::/10, site-local fec0::/10, multicast ff00::/8
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  if ((h[0] & 0xffc0) === 0xfe80) return true;
  if ((h[0] & 0xffc0) === 0xfec0) return true;
  if ((h[0] & 0xff00) === 0xff00) return true;
  // Only global unicast 2000::/3 is reachable on the public internet
  return (h[0] & 0xe000) !== 0x2000;
}

/** True when the address must never be dialed (private, loopback, link-local, metadata, reserved, malformed). */
export function isBlockedAddress(address: string): boolean {
  const v4 = parseIPv4(address);
  if (v4 !== null) return v4Blocked(v4);
  const v6 = parseIPv6(address);
  if (v6 !== null) return v6Blocked(v6);
  return true;
}

export function isIpLiteral(host: string): boolean {
  return parseIPv4(host) !== null || parseIPv6(host) !== null || /^[\d.]+$/.test(host) || host.includes(":");
}

const HOSTNAME_RE = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

/** Hostname-only policy: DNS name with a public-looking TLD, never an IP literal or an internal suffix. */
export function isAllowedHostname(host: string): boolean {
  if (host !== host.toLowerCase() || isIpLiteral(host)) return false;
  if (!HOSTNAME_RE.test(host)) return false;
  const dotted = `.${host}`;
  return !BLOCKED_HOST_SUFFIXES.some((suffix) => dotted.endsWith(suffix));
}

export type Resolution =
  | { ok: true; address: string; addresses: string[] }
  | { ok: false; reason: "dns_failed" | "host_not_allowed" };

/**
 * Picks the address to dial. Every resolved address must be public: one private record is enough
 * to reject the host, so a split-horizon or rebinding answer cannot sneak a private target in.
 */
export function chooseAddress(v4: string[], v6: string[]): Resolution {
  const addresses = [...v4, ...v6];
  if (addresses.length === 0) return { ok: false, reason: "dns_failed" };
  if (addresses.some(isBlockedAddress)) return { ok: false, reason: "host_not_allowed" };
  return { ok: true, address: v4[0] ?? v6[0], addresses };
}

/**
 * Core dials one database the operator configured, usually on the same machine or Docker
 * network, so private and loopback targets are allowed by default. Cloud-provider metadata endpoints
 * stay blocked unless explicitly enabled: a leaked or misconfigured host must not reach them.
 */
export type SsrfPolicy = { allowPrivate: boolean; allowMetadata: boolean };

// Link-local (AWS/GCP/Azure/OpenStack IMDS) plus the provider-specific addresses outside it:
// Alibaba 100.100.100.200, Azure wire server 168.63.129.16, Oracle/others 192.0.0.192.
const METADATA_V4: Cidr4[] = [
  [ip4("169.254.0.0"), 16],
  [ip4("100.100.100.200"), 32],
  [ip4("168.63.129.16"), 32],
  [ip4("192.0.0.192"), 32],
];
const NEVER_V4: Cidr4[] = [[ip4("0.0.0.0"), 8], [ip4("224.0.0.0"), 4], [ip4("240.0.0.0"), 4]];
const LOCAL_HOST_RE = /^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))*$/;

function inCidrs(address: number, cidrs: Cidr4[]): boolean {
  return cidrs.some(([base, bits]) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return ((address & mask) >>> 0) === ((base & mask) >>> 0);
  });
}

function v4AllowedPrivate(address: number, policy: SsrfPolicy): boolean {
  if (address === 0xffffffff || inCidrs(address, NEVER_V4)) return false;
  if (inCidrs(address, METADATA_V4)) return policy.allowMetadata;
  return true;
}

/** Address check under the operator's policy. Without allowPrivate, only public unicast targets are allowed. */
export function isAddressAllowed(address: string, policy: SsrfPolicy): boolean {
  if (!policy.allowPrivate) {
    if (!isBlockedAddress(address)) return true;
    const v4 = parseIPv4(address);
    return v4 !== null && policy.allowMetadata && inCidrs(v4, METADATA_V4);
  }
  const v4 = parseIPv4(address);
  if (v4 !== null) return v4AllowedPrivate(v4, policy);
  const h = parseIPv6(address);
  if (h === null) return false;
  if (h.every((x) => x === 0)) return false;
  if ((h[0] & 0xff00) === 0xff00) return false;
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) return v4AllowedPrivate(embeddedV4(h, 6), policy);
  // IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::a.b.c.d) forms carry an IPv4 address the
  // same way: judge the embedded address, so ::169.254.169.254 is not a way around the metadata block.
  if (h.slice(0, 6).every((x) => x === 0) && h[6] !== 0) return v4AllowedPrivate(embeddedV4(h, 6), policy);
  if (h[0] === 0x0064 && h[1] === 0xff9b && h.slice(2, 6).every((x) => x === 0)) return v4AllowedPrivate(embeddedV4(h, 6), policy);
  // fd00:ec2::254 is the AWS IMDS IPv6 endpoint.
  if (h[0] === 0xfd00 && h[1] === 0x0ec2 && h.slice(2, 7).every((x) => x === 0) && h[7] === 0x254) return policy.allowMetadata;
  return true;
}

export function isHostnameAllowed(host: string, policy: SsrfPolicy): boolean {
  if (!policy.allowPrivate) return isAllowedHostname(host) || (isIpLiteral(host) && isAddressAllowed(host, policy));
  if (isIpLiteral(host)) return parseIPv4(host) !== null || parseIPv6(host) !== null;
  return host === host.toLowerCase() && LOCAL_HOST_RE.test(host);
}

/** Like chooseAddress, under the operator's policy. Every resolved record must pass. */
export function chooseAddressFor(addresses: string[], policy: SsrfPolicy): Resolution {
  if (addresses.length === 0) return { ok: false, reason: "dns_failed" };
  if (!addresses.every((address) => isAddressAllowed(address, policy))) return { ok: false, reason: "host_not_allowed" };
  const v4 = addresses.find((address) => parseIPv4(address) !== null);
  return { ok: true, address: v4 ?? addresses[0], addresses };
}

/** Single-label names (compose service names), localhost and loopback literals. */
export function isLocalHost(host: string): boolean {
  if (host === "localhost" || host === "::1" || host === "[::1]") return true;
  const v4 = parseIPv4(host);
  if (v4 !== null) return (v4 >>> 24) === 127;
  return !isIpLiteral(host) && !host.includes(".");
}
