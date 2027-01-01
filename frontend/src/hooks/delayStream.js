import { API_HEADERS, fetchController } from '../utils.js'

// iVnc buffers each response and times out long requests.
const BATCH_SIZE = 100

async function readBatch(names, signal, onHeader, onResult) {
  const response = await fetchController('/api/delays', {
    method: 'POST',
    headers: API_HEADERS,
    body: JSON.stringify({ names }),
    signal,
  })
  if (!response.ok || !response.body) throw new Error('Delay test unavailable')

  const reader = response.body.getReader()
  const decoder = new TextDecoder('utf-8', { fatal: true })
  const remaining = new Set(names)
  let buffer = ''
  let header

  try {
    while (true) {
      const { value, done } = await reader.read()
      buffer += decoder.decode(value, { stream: !done })
      const lines = buffer.split('\n')
      buffer = done ? '' : lines.pop()
      for (const line of lines) {
        if (!line.trim()) continue
        const entry = JSON.parse(line)
        if (!header) {
          const { total, now, saved } = entry
          if (!Number.isInteger(total) || total < 0 || total > names.length || typeof now !== 'string'
            || (saved !== null && typeof saved !== 'string')) throw new Error('Invalid delay header')
          header = { total, now, saved }
          onHeader(header)
        } else if (entry.done === true) {
          if (names.length - remaining.size !== header.total) throw new Error('Incomplete delay test')
          return
        } else {
          const { name, delay } = entry
          if (!remaining.delete(name)
            || (delay !== null && (!Number.isFinite(delay) || delay < 0))) throw new Error('Invalid delay result')
          onResult(name, delay)
        }
      }
      if (done) throw new Error('Missing delay completion')
    }
  } finally {
    reader.cancel().catch(() => {})
  }
}

export async function readDelays(names, signal, onProgress) {
  let selection
  let selectionChanged = false
  let fastest = null
  let count = 0
  let total = names.length

  for (let offset = 0; offset < names.length; offset += BATCH_SIZE) {
    const batch = names.slice(offset, offset + BATCH_SIZE)
    await readBatch(batch, signal, (header) => {
      if (!selection) selection = { now: header.now, saved: header.saved }
      else if (header.now !== selection.now || header.saved !== selection.saved) selectionChanged = true
      total += header.total - batch.length
      onProgress(count, total)
    }, (name, delay) => {
      onProgress(++count, total, name, delay)
      if (delay !== null && (!fastest || delay < fastest.delay
        || (delay === fastest.delay && name === selection.now))) {
        fastest = { name, delay }
      }
    })
  }
  return { ...selection, selectionChanged, total, fastest }
}
