/**
 * Resolves CSS colours for canvas drawing. Theme variables may hold light-dark()
 * or color-mix(), which a canvas cannot read but a computed colour can.
 */
export function colourReader(parent: HTMLElement): { read: (value: string) => string; done: () => void } {
  const probe = document.createElement('span')
  probe.hidden = true
  parent.append(probe)
  return {
    read: (value) => {
      probe.style.color = value
      return getComputedStyle(probe).color || 'currentcolor'
    },
    done: () => probe.remove(),
  }
}
