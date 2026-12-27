import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, get, getPage } from './api'
import type { Group, Operation, Role, Server, Session } from './types'

export function useList<T>(key: unknown[], path: string, enabled = true, refetchInterval?: number) {
  const q = useInfiniteQuery({
    queryKey: [...key, path],
    queryFn: ({ pageParam }) => getPage<T>(path, pageParam),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    enabled,
    ...(refetchInterval && { refetchInterval }),
  })
  return { ...q, data: q.data?.pages.flatMap((p) => p.items) }
}
export const useGet = <T>(key: unknown[], path: string, enabled = true) => useQuery({ queryKey: key, queryFn: () => get<T>(path), enabled })

/** Follows an operation until it is no longer running. */
export const useOperation = (id: string | undefined) =>
  useQuery({
    queryKey: ['operation', id],
    queryFn: () => get<Operation>(`/operations/${encodeURIComponent(id!)}`),
    enabled: !!id,
    refetchInterval: (q) => (!q.state.data || q.state.data.status === 'running' ? 1500 : false),
  })

export const useServers = () => useList<Server>(['servers'], '/servers')
export const useGroups = () => useList<Group>(['groups'], '/groups')

export const useSession = () =>
  useQuery({
    queryKey: ['session'],
    queryFn: () => get<Session>('/session'),
    retry: false,
    staleTime: 60_000,
    // Signed out, nothing may swap the screen by itself: setup shows recovery
    // codes exactly once, after the session already exists.
    refetchInterval: (q) => (q.state.data ? 60_000 : false),
    refetchOnWindowFocus: (q) => !!q.state.data,
    refetchOnReconnect: (q) => !!q.state.data,
  })

const rank: Record<Role, number> = { viewer: 0, operator: 1, owner: 2 }
/** False on a standby hub: nothing but takeover can be changed there. */
export function useCan(role: Role): boolean {
  const s = useSession().data
  return !!s && !s.hub.standby && rank[s.user.role] >= rank[role]
}

/** A change that needs no approval; refetches the given queries. */
export function useChange<V = void, R = unknown>(fn: (v: V) => { method: string; path: string; body?: unknown }, invalidate: unknown[][] = []) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (v: V) => {
      const r = fn(v)
      return api<R>(r.method, r.path, r.body)
    },
    onSuccess: () => Promise.all(invalidate.map((queryKey) => client.invalidateQueries({ queryKey }))),
  })
}
