/** Which addresses may use admin permissions. Kept free of dependencies so it is easy to check. */

/** An address as its bits, or undefined if it isn't one. IPv4 addresses inside IPv6 count as IPv4. */
function parse(address: string): { bits: bigint; size: 32 | 128 } | undefined {
  const v4 = /^(?:::ffff:)?(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(address);
  if (v4) {
    const parts = v4.slice(1).map(Number);
    return parts.some((part) => part > 255) ? undefined : { bits: parts.reduce((sum, part) => (sum << 8n) | BigInt(part), 0n), size: 32 };
  }
  if (!/^[0-9a-f:]+$/i.test(address)) return undefined;
  const halves = address.split('::');
  if (halves.length > 2) return undefined;
  const groups = (half: string | undefined) => (half ? half.split(':') : []);
  const [head, tail] = [groups(halves[0]), groups(halves[1])];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 2 ? missing < 1 : missing !== 0) return undefined;
  const all = [...head, ...Array<string>(missing).fill('0'), ...tail];
  if (all.some((group) => !/^[0-9a-f]{1,4}$/i.test(group))) return undefined;
  return { bits: all.reduce((sum, group) => (sum << 16n) | BigInt(`0x${group}`), 0n), size: 128 };
}

export type Network = { bits: bigint; size: 32 | 128; prefix: number };

/** Reads a comma-separated list of addresses and CIDR ranges. Throws on a mistake, because ignoring one would open or close too much. */
export function parseNetworks(list: string): Network[] {
  return list.split(',').map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    const [address = '', length, rest] = entry.split('/');
    const parsed = parse(address);
    const prefix = length === undefined ? parsed?.size : /^\d{1,3}$/.test(length) ? Number(length) : NaN;
    if (!parsed || rest !== undefined || prefix === undefined || !(prefix >= 0 && prefix <= parsed.size)) throw new Error(`ADMIN_NETWORKS contains "${entry}", which is not an address or range`);
    return { ...parsed, prefix };
  });
}

export function inNetworks(networks: Network[], address: string): boolean {
  const parsed = parse(address);
  if (!parsed) return false;
  return networks.some(({ bits, size, prefix }) => size === parsed.size && bits >> BigInt(size - prefix) === parsed.bits >> BigInt(size - prefix));
}
