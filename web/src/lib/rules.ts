import type { Endpoint, Rule } from './types'

export function validPorts(text: string): boolean {
  const parts = text.split(',').map((p) => p.trim())
  if (parts.length > 64) return false
  return parts.every((p) => {
    const m = /^(\d{1,5})(?:-(\d{1,5}))?$/.exec(p)
    if (!m) return false
    const lo = Number(m[1]),
      hi = Number(m[2] ?? m[1])
    return lo >= 1 && hi <= 65535 && lo <= hi
  })
}

export function validCIDR(text: string): boolean {
  const [addr, len, extra] = text.split('/')
  if (!addr || extra !== undefined || (len !== undefined && !/^\d{1,3}$/.test(len))) return false
  const v6 = addr.includes(':')
  if (len !== undefined && Number(len) > (v6 ? 128 : 32)) return false
  if (!v6) {
    const octets = addr.split('.')
    return octets.length === 4 && octets.every((o) => /^(0|[1-9]\d{0,2})$/.test(o) && Number(o) <= 255)
  }
  if (!/^[0-9a-fA-F:]+$/.test(addr) || addr.includes(':::')) return false
  const halves = addr.split('::')
  if (halves.length > 2) return false
  const groups = halves.flatMap((h) => (h ? h.split(':') : []))
  if (!groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false
  return halves.length === 2 ? groups.length < 8 : groups.length === 8
}

const machine = (e: Endpoint) => e.type === 'server' || e.type === 'group'

/** WireGuard needs an agent at both ends. */
export const canUseWireGuard = (sources: Endpoint[], targets: Endpoint[]) => [...sources, ...targets].every(machine)

export type RuleErrorKey = 'rule.errName' | 'rule.errSource' | 'rule.errTarget' | 'rule.errPorts' | 'rule.errPath' | 'rule.errCidr' | 'rule.errMany'

// The hub refuses more on either side of one rule.
const MAX_ENDPOINTS = 32

export function validateRule(rule: Rule): Partial<Record<'name' | 'source' | 'target' | 'ports' | 'path', RuleErrorKey>> {
  const errors: ReturnType<typeof validateRule> = {}
  if (!rule.name.trim()) errors.name = 'rule.errName'
  if (rule.sources.some((e) => e.type === 'cidr' && !validCIDR(e.value ?? ''))) errors.source = 'rule.errCidr'
  else if (!rule.sources.length || rule.sources.some((e) => e.type !== 'any' && !e.value)) errors.source = 'rule.errSource'
  else if (rule.sources.length > MAX_ENDPOINTS) errors.source = 'rule.errMany'
  if (!rule.targets.length || !rule.targets.every((e) => machine(e) && e.value)) errors.target = 'rule.errTarget'
  else if (rule.targets.length > MAX_ENDPOINTS) errors.target = 'rule.errMany'
  if (!validPorts(rule.ports)) errors.ports = 'rule.errPorts'
  if (rule.path === 'wireguard' && !canUseWireGuard(rule.sources, rule.targets)) errors.path = 'rule.errPath'
  return errors
}
