import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { describe, expect, it } from 'vitest'
import { axisLabels } from '../src/lib/format'
import { FleetMap } from '../src/components/FleetMap'
import type { Connections, Incident, Server } from '../src/lib/types'

describe('fleet map', () => {
  const server = (id: string, over: Partial<Server> = {}): Server => ({
    id,
    name: id,
    status: 'online',
    group_ids: [],
    public_ips: ['203.0.113.1'],
    private_ips: [],
    mesh_ip: '',
    os: 'Debian',
    agent_version: '1',
    last_seen_at: new Date().toISOString(),
    cpu_percent: 5,
    memory_percent: 5,
    disk_percent: 5,
    firewall_mode: 'enforce',
    is_relay: false,
    is_controller: false,
    traps_enabled: false,
    safe_mode: false,
    unconfirmed_ips: [],
    bans_enforced: true,
    ...over,
  })
  const map = (servers: Server[], edges: Connections['edges'] = [], incidents: Incident[] = []) =>
    render(
      <MemoryRouter>
        <FleetMap servers={servers} edges={edges} incidents={incidents} />
      </MemoryRouter>,
    ).container

  it('draws two links between the same pair apart, whichever way they point', () => {
    const wires = [
      ...map(
        [server('a'), server('b')],
        [
          { from: 'a', to: 'b', path: 'wireguard', route: 'direct', status: 'ok' },
          { from: 'b', to: 'a', path: 'ip', route: 'direct', status: 'down' },
        ],
      ).querySelectorAll('[data-wire]'),
    ]
    expect(wires).toHaveLength(2)
    expect(wires[0]!.getAttribute('d')).not.toBe(wires[1]!.getAttribute('d'))
    expect(wires.map((w) => w.hasAttribute('data-down'))).toEqual([false, true])
  })
  it('says the worst thing about each server, and shows no old figures for one that is gone', () => {
    const incident = { id: 'i', server_id: 'a', severity: 'critical', status: 'open' } as Incident
    map(
      [server('a', { disk_percent: 95 }), server('b', { disk_percent: 95 }), server('c', { status: 'offline', cpu_percent: 77 }), server('d')],
      [],
      [incident],
    )
    expect(screen.getByText('Critical incident')).toBeTruthy()
    expect(screen.getByText('Disk at 95%')).toBeTruthy()
    expect(screen.queryByText('77%')).toBeNull()
    expect(screen.getByText('Healthy')).toBeTruthy()
  })
})

describe('chart time axis', () => {
  const at = (day: number, hour: number) => new Date(2026, 11, day, hour, 0).getTime() / 1000
  it('is 24-hour, names the day where it changes, day before month', () => {
    expect(axisLabels([at(3, 13), at(3, 15)])).toEqual(['13:00', '15:00'])
    expect(axisLabels([at(3, 23), at(4, 0), at(4, 1)])).toEqual(['23:00\n03/12', '00:00\n04/12', '01:00'])
    expect(axisLabels([at(3, 0), at(4, 0)])).toEqual(['03/12', '04/12'])
  })
})
