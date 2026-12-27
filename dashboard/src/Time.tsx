const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' })

export function Time({ at }: { at: string }) {
  const date = new Date(at)
  const seconds = Math.round((date.getTime() - Date.now()) / 1000)
  const age = Math.abs(seconds)
  const text =
    age < 60 ? relative.format(seconds, 'second')
    : age < 3600 ? relative.format(Math.round(seconds / 60), 'minute')
    : age < 86400 ? relative.format(Math.round(seconds / 3600), 'hour')
    : relative.format(Math.round(seconds / 86400), 'day')
  return (
    <time dateTime={at} title={date.toLocaleString()}>
      {text}
    </time>
  )
}
