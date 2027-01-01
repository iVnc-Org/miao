import { useEffect, useRef, useState } from 'react'

export function usePrograms(active, names, corePid) {
  const [report, setReport] = useState(null)
  const failures = useRef(0)
  const refresh = useRef(null)
  // Ask about git for the HTTPS chip even when it isn't in the draft.
  const query = (names.includes('git') || names.length >= 64 ? names : [...names, 'git']).join(',')
  const current = useRef(query)

  useEffect(() => {
    current.current = query
    refresh.current?.()
  }, [query])

  useEffect(() => {
    if (!active) {
      failures.current = 0
      setReport(null)
      return
    }

    let pending
    let debounce
    const cancel = () => {
      clearTimeout(debounce)
      pending?.abort()
    }
    const load = async () => {
      cancel()
      if (document.hidden) return
      const request = new AbortController()
      pending = request
      try {
        const response = await fetch(`/api/programs?names=${encodeURIComponent(current.current)}`, { signal: request.signal })
        if (!response.ok) throw new Error()
        const { success, data } = await response.json()
        if (!success || !Array.isArray(data?.programs) || !Array.isArray(data?.names)) throw new Error()
        if (request.signal.aborted) return
        failures.current = 0
        setReport({ ...data, corePid })
      } catch {
        if (request.signal.aborted) return
        failures.current += 1
        if (failures.current === 2) setReport(null)
      }
    }
    refresh.current = () => {
      cancel()
      debounce = setTimeout(load, 300)
    }
    load()
    const timer = setInterval(load, 5000)
    document.addEventListener('visibilitychange', load)
    return () => {
      refresh.current = null
      cancel()
      clearInterval(timer)
      document.removeEventListener('visibilitychange', load)
    }
  }, [active, corePid])

  return report
}
