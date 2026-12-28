import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { RuleForm } from '../src/components/RuleForm'
import { validCIDR, validPorts, validateRule } from '../src/lib/rules'
import type { Rule } from '../src/lib/types'

const rule: Rule = {
  id: 'r',
  name: '',
  sources: [{ type: 'any' }],
  targets: [{ type: 'server', value: '' }],
  protocol: 'tcp',
  ports: '',
  path: 'ip',
  locked: false,
}
const good: Rule = { ...rule, name: 'db', sources: [{ type: 'server', value: 'a' }], targets: [{ type: 'server', value: 'b' }], ports: '5432' }

describe('rule validation', () => {
  it.each([
    ['80', true],
    ['80,443,8000-8010', true],
    ['65535', true],
    ['', false],
    ['0', false],
    ['65536', false],
    ['90-80', false],
    ['80,', false],
    ['http', false],
  ])('ports %s', (text, ok) => {
    expect(validPorts(text)).toBe(ok)
  })
  it.each([
    ['203.0.113.7', true],
    ['198.51.100.0/24', true],
    ['2001:db8::1', true],
    ['2001:db8::/32', true],
    ['203.0.113.256', false],
    ['203.0.113.0/33', false],
    ['10.0.0', false],
    ['2001:db8:::1', false],
    ['example.com', false],
    ['', false],
  ])('address %s', (text, ok) => {
    expect(validCIDR(text)).toBe(ok)
  })
  it('refuses WireGuard without servers at both ends, and a CIDR target', () => {
    expect(validateRule(good)).toEqual({})
    expect(validateRule({ ...good, sources: [{ type: 'any' }], path: 'wireguard' }).path).toBe('rule.errPath')
    expect(validateRule({ ...good, targets: [{ type: 'cidr', value: '10.0.0.0/8' }] }).target).toBe('rule.errTarget')
  })
  it('shows errors, then saves several targets by ID', async () => {
    const save = vi.fn()
    render(
      <RuleForm
        rule={{ ...rule, targets: [] }}
        servers={[{ id: 'b', name: 'db-tortoise' }]}
        groups={[{ id: 'g', name: 'web' }]}
        isNew
        onSave={save}
        onClose={() => {}}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: 'Save to draft' }))
    expect(screen.getByText('Enter a rule name.')).toBeTruthy()
    expect(screen.getByText(/Ports are 1 to 65535/)).toBeTruthy()
    expect(save).not.toHaveBeenCalled()
    fireEvent.change(screen.getByRole('textbox', { name: /Name/ }), { target: { value: ' web ' } })
    fireEvent.click(screen.getByRole('button', { name: /Choose groups or servers/ }))
    fireEvent.click(await screen.findByRole('menuitemcheckbox', { name: 'web' }))
    fireEvent.click(screen.getByRole('menuitemcheckbox', { name: 'db-tortoise' }))
    fireEvent.change(screen.getByRole('textbox', { name: /Ports/ }), { target: { value: '80, 443' } })
    expect(screen.queryByRole('option', { name: 'WireGuard' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Save to draft' }))
    expect(save).toHaveBeenCalledWith(
      expect.objectContaining({
        name: 'web',
        ports: '80,443',
        path: 'ip',
        sources: [{ type: 'any' }],
        targets: [
          { type: 'group', value: 'g' },
          { type: 'server', value: 'b' },
        ],
      }),
    )
  })
})
