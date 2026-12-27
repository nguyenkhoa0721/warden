/** A card's place on the fleet map, in columns and rows. */
export interface Cell {
  col: number
  row: number
}

export const CARD = { w: 272, h: 156, gapX: 56, gapY: 48 }
type Point = [number, number]

const left = (c: Cell) => c.col * (CARD.w + CARD.gapX)
const top = (c: Cell) => c.row * (CARD.h + CARD.gapY)

/** Straight runs joined by rounded corners. */
function rounded(points: Point[]): string {
  const [start, ...rest] = points.filter((p, i) => i === 0 || p[0] !== points[i - 1]![0] || p[1] !== points[i - 1]![1])
  let d = `M${start![0]} ${start![1]}`
  let previous = start!
  rest.forEach((p, i) => {
    const next = rest[i + 1]
    if (!next) {
      d += `L${p[0]} ${p[1]}`
      return
    }
    const cut = (to: Point): Point => {
      const length = Math.hypot(to[0] - p[0], to[1] - p[1]) || 1
      const r = Math.min(10, length / 2)
      return [p[0] + ((to[0] - p[0]) / length) * r, p[1] + ((to[1] - p[1]) / length) * r]
    }
    const [a, b] = [cut(previous), cut(next)]
    d += `L${a[0]} ${a[1]}Q${p[0]} ${p[1]} ${b[0]} ${b[1]}`
    previous = p
  })
  return d
}

/**
 * The path of a link between two cards. It runs in the gaps between cards, so it
 * never passes behind one it has nothing to do with. The lane, -2 to 2, keeps
 * links that share a gap apart.
 */
export function wire(from: Cell, to: Cell, lane: number): string {
  const [a, b] = from.row < to.row || (from.row === to.row && from.col <= to.col) ? [from, to] : [to, from]
  const x = (c: Cell) => left(c) + CARD.w / 2 + lane * 14
  const below = top(a) + CARD.h
  const gap = below + CARD.gapY / 2 + lane * 6
  if (a.row === b.row) {
    if (b.col - a.col === 1) {
      const y = top(a) + CARD.h / 2 + lane * 14
      return rounded([
        [left(a) + CARD.w, y],
        [left(b), y],
      ])
    }
    return rounded([
      [x(a), below],
      [x(a), gap],
      [x(b), gap],
      [x(b), below],
    ])
  }
  if (b.row - a.row === 1)
    return rounded([
      [x(a), below],
      [x(a), gap],
      [x(b), gap],
      [x(b), top(b)],
    ])
  const side = (b.col > 0 ? left(b) - CARD.gapX / 2 : left(b) + CARD.w + CARD.gapX / 2) + lane * 6
  const above = top(b) - CARD.gapY / 2 + lane * 6
  return rounded([
    [x(a), below],
    [x(a), gap],
    [side, gap],
    [side, above],
    [x(b), above],
    [x(b), top(b)],
  ])
}
