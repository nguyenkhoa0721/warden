/** Cuts the middle out of long paths, keeping where they start and which file they name. */
export function shortenPaths(text: string, max = 40): string {
  return text.replace(/\/[^\s"'“”‘’()]+/g, (path) => {
    if (path.length <= max) return path
    const tail = Math.ceil((max - 1) * 0.6)
    return `${path.slice(0, max - 1 - tail)}…${path.slice(-tail)}`
  })
}
