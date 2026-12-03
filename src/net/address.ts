import { isIP } from 'node:net';

/** True when the text is an IPv4 or IPv6 address (no brackets). */
export function isIpAddress(text: string): boolean {
  return isIP(text) !== 0;
}
