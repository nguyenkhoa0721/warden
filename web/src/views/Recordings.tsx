import { useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Terminal as Xterm } from '@xterm/xterm'
import { Pause, Play, RotateCcw } from 'lucide-react'
import { Link, useParams } from 'react-router'
import { ActivityTabs } from '../components/ActivityTabs'
import { Cut, Loaded, PageTitle, Time } from '../components/common'
import { List, long } from '../components/table'
import { enc, get } from '../lib/api'
import { parseCast, type Cast } from '../lib/cast'
import { bytes, countdown } from '../lib/format'
import { useT } from '../lib/i18n'
import { useCan, useList } from '../lib/queries'
import type { TerminalCast, TerminalRecording } from '../lib/types'
import { visible } from '../lib/untrusted'
import { themeColours, watchTheme } from '../lib/xterm-theme'
import { Button } from '../ui/button'
import { Segmented } from '../ui/controls'
import { Callout } from '../ui/feedback'

// A full page load: the hub allows the inline styles xterm.js needs only on
// documents under /terminal/.
const address = (id: string) => `/terminal/recording/${enc(id)}`

const useRecordings = (enabled: boolean) => useList<TerminalRecording>(['recordings'], '/terminal-recordings', enabled)

export function Recordings() {
  const t = useT()
  const owner = useCan('owner')
  const query = useRecordings(owner)
  if (!owner) return <p>{t('audit.ownerOnly')}</p>
  return (
    <>
      <PageTitle title={t('nav.recordings')} />
      <ActivityTabs current="recordings" />
      <Loaded query={query} empty={t('rec.empty')}>
        {(rows) => (
          <List
            label={t('nav.recordings')}
            rows={rows}
            hasMore={query.hasNextPage}
            onMore={() => void query.fetchNextPage()}
            onRow={(r) => window.location.assign(address(r.id))}
            columns={[
              {
                header: t('rec.started'),
                field: 'started_at',
                sortable: true,
                rowHeader: true,
                renderCell: (r) => (
                  <a href={address(r.id)}>
                    <Time at={r.started_at} />
                  </a>
                ),
              },
              { header: t('common.server'), field: 'server_name', ...long, renderCell: (r) => <Cut title={visible(r.server_name, 200)} /> },
              { header: t('rec.login'), field: 'login', renderCell: (r) => <Cut title={visible(r.login, 64)} short /> },
              { header: t('chg.actor'), field: 'actor', renderCell: (r) => <Cut title={visible(r.actor, 200)} short /> },
              { header: t('rec.size'), field: 'size_bytes', sortable: true, align: 'end', renderCell: (r) => bytes(r.size_bytes) },
            ]}
          />
        )}
      </Loaded>
    </>
  )
}

export function Recording() {
  const t = useT()
  const { id = '' } = useParams()
  const owner = useCan('owner')
  const about = useRecordings(owner).data?.find((r) => r.id === id)
  const query = useQuery({
    queryKey: ['recording', id],
    queryFn: () => get<TerminalCast>(`/terminal-recordings/${enc(id)}`),
    enabled: owner,
    // Each read is written to the audit log, so read once.
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
  if (!owner) return <p>{t('audit.ownerOnly')}</p>
  return (
    <>
      <PageTitle title={t('rec.title', { name: visible(about?.server_name ?? id, 100) })}>
        <Link to="/recordings">{t('rec.all')}</Link>
      </PageTitle>
      {about ? (
        <p className="mb-4 text-xs text-muted-foreground">
          {t('rec.info', { actor: visible(about.actor, 100), login: visible(about.login, 64) })} <Time at={about.started_at} />
        </p>
      ) : null}
      <Loaded query={query}>{(data) => <Player key={data.id} text={data.cast} />}</Loaded>
    </>
  )
}

/**
 * A screen that shows what was printed and does nothing else: no input, no
 * links to follow, and no sequence that reaches the clipboard.
 */
function screen(el: HTMLElement, cast: Cast) {
  const term = new Xterm({
    cols: cast.cols,
    rows: cast.rows,
    fontSize: 13,
    scrollback: 5000,
    disableStdin: true,
    theme: themeColours(),
    linkHandler: { activate: () => {} },
  })
  // Hyperlinks and clipboard writes are swallowed.
  for (const code of [8, 52]) term.parser.registerOscHandler(code, () => true)
  term.open(el)
  return term
}

function Player({ text }: { text: string }) {
  const t = useT()
  const cast = useMemo(() => parseCast(text), [text])
  const ref = useRef<HTMLDivElement>(null)
  const term = useRef<Xterm>(undefined)
  const next = useRef(0)
  const [playing, setPlaying] = useState(true)
  const [speed, setSpeed] = useState('1')
  const [run, setRun] = useState(0)
  const [position, setPosition] = useState(0)
  const length = cast?.events.at(-1)?.at ?? 0

  useEffect(() => {
    if (!cast) return
    const x = screen(ref.current!, cast)
    term.current = x
    next.current = 0
    const unwatch = watchTheme(() => {
      x.options.theme = themeColours()
    })
    return () => {
      unwatch()
      x.dispose()
    }
  }, [cast])

  useEffect(() => {
    if (!cast || !playing) return
    const { events } = cast
    let timer: ReturnType<typeof setTimeout>
    const wait = () => {
      const i = next.current
      if (i >= events.length) return setPlaying(false)
      const gap = events[i]!.at - (events[i - 1]?.at ?? 0)
      timer = setTimeout(step, (gap * 1000) / Number(speed))
    }
    const step = () => {
      const x = term.current!
      // What falls within one frame is written together.
      const until = events[next.current]!.at + 0.016 * Number(speed)
      let at = 0
      while (next.current < events.length && events[next.current]!.at <= until) {
        const e = events[next.current++]!
        at = e.at
        // Resizing waits its turn behind the output already queued.
        if ('output' in e) x.write(e.output)
        else x.write('', () => x.resize(e.resize.cols, e.resize.rows))
      }
      setPosition(at)
      wait()
    }
    wait()
    return () => clearTimeout(timer)
    // oxlint-disable-next-line react/exhaustive-effect-dependencies -- a restart is the trigger.
  }, [cast, playing, speed, run])

  if (!cast) return <Callout tone="bad" title={t('rec.unreadable')} />

  const restart = () => {
    const x = term.current!
    // A full reset, in order behind what is still queued.
    x.write('\x1bc', () => x.resize(cast.cols, cast.rows))
    next.current = 0
    setPosition(0)
    setPlaying(true)
    setRun((n) => n + 1)
  }
  const ended = !playing && position >= length
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <Button
          icon={playing ? <Pause size={14} aria-hidden="true" /> : <Play size={14} aria-hidden="true" />}
          onClick={() => (ended ? restart() : setPlaying(!playing))}
        >
          {t(playing ? 'rec.pause' : 'rec.play')}
        </Button>
        <Button icon={<RotateCcw size={14} aria-hidden="true" />} onClick={restart}>
          {t('rec.restart')}
        </Button>
        <Segmented label={t('rec.speed')} value={speed} onChange={setSpeed} options={['1', '2', '4'].map((v) => ({ value: v, text: `${v}×` }))} />
        <span className="ml-auto text-xs text-muted-foreground tabular-nums">
          {countdown(position * 1000)} / {countdown(length * 1000)}
        </span>
      </div>
      <div className="h-terminal min-h-80 overflow-auto rounded-lg border border-border bg-background p-3" ref={ref} />
    </>
  )
}
