import { Link } from 'react-router'

/** Section tabs that scroll sideways on narrow screens instead of collapsing. */
export function Tabs({ label, items }: { label: string; items: { to: string; text: string; current: boolean }[] }) {
  return (
    <nav className="tabs" aria-label={label}>
      {items.map((i) => <Link key={i.to} to={i.to} aria-current={i.current ? 'page' : undefined}>{i.text}</Link>)}
    </nav>
  )
}
