import { useQuery, useQueryClient } from '@tanstack/react-query'
import { lookup, type T } from './i18n'
import type { Endpoint, Group, Rule, Server } from './types'
import { visible } from './untrusted'

export function endpointText(t: T, e: Endpoint, servers: Server[], groups: Group[]): string {
  switch (e.type) {
    case 'any':
      return t('rule.type.any')
    case 'server':
      return visible(servers.find((s) => s.id === e.value)?.name ?? e.value)
    case 'group':
      return `${t('rule.type.group')} ${visible(groups.find((g) => g.id === e.value)?.name ?? e.value)}`
    case 'list':
      return lookup(t, 'rule.list', e.value ?? '')
    default:
      return visible(e.value)
  }
}

export const endpointsText = (t: T, list: Endpoint[], servers: Server[], groups: Group[]) => list.map((e) => endpointText(t, e, servers, groups)).join(', ')

/** Whether the endpoint stands for this server. */
export const names = (e: Endpoint, server: Pick<Server, 'id' | 'group_ids'>) =>
  (e.type === 'server' && e.value === server.id) || (e.type === 'group' && (server.group_ids ?? []).includes(e.value ?? ''))

export const appliesTo = (rule: Rule, server: Pick<Server, 'id' | 'group_ids'>) => rule.targets.some((e) => names(e, server))

export function opensPort(rule: Rule, port: number, protocol: string): boolean {
  return (
    rule.protocol === protocol &&
    rule.ports.split(',').some((part) => {
      const [first, last] = part.split('-').map(Number)
      return port >= (first ?? 0) && port <= (last ?? first ?? 0)
    })
  )
}

export const newRule = (patch: Partial<Rule> = {}): Rule => ({
  id: `new-${crypto.randomUUID()}`,
  name: '',
  sources: [],
  targets: [],
  protocol: 'tcp',
  ports: '',
  path: (localStorage.getItem('warden.path') as Rule['path'] | null) ?? 'ip',
  locked: false,
  ...patch,
})

/** The unapplied table lives in the query cache, so navigating away keeps it. */
export function useDraft() {
  const client = useQueryClient()
  const draft = useQuery<Rule[] | null>({
    queryKey: ['draft'],
    queryFn: () => null,
    staleTime: Infinity,
    gcTime: Infinity,
    refetchInterval: false,
    initialData: null,
  }).data
  return [draft, (rules: Rule[] | null) => client.setQueryData(['draft'], rules)] as const
}
