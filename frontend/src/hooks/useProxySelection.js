import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { useI18n } from '../i18n.jsx'
import { API_HEADERS, CoreUnresponsive, fetchController } from '../utils.js'

export function useProxySelection({
  status, primaryGroup, fetchStatus, testGroupDelays, selectProxy, setNodeInventory, showToast,
}) {
  const { t } = useI18n()
  const active = useRef(null)
  const pendingSwitch = useRef(null)
  const userAction = useRef(0)
  const previousStatus = useRef(status)
  const [setupRequested, setSetupRequested] = useState(false)
  const [setupNote, setSetupNote] = useState(null)
  const [choosing, setChoosing] = useState(false)
  const current = primaryGroup?.now

  const cancelChoice = useCallback(() => {
    userAction.current++
    setSetupRequested(false)
    if (active.current) active.current.cancelled = true
    setSetupNote((note) => note?.testing ? null : note)
  }, [])

  useLayoutEffect(() => {
    if (active.current) active.current.cancelled = true
    setSetupNote((note) => note?.node === current ? note : null)
  }, [current, status.mode, status.running, status.pid])

  useEffect(() => () => {
    userAction.current++
    active.current?.controller.abort()
  }, [])

  const switchProxy = useCallback(async (group, name, run) => {
    if (!status.running) return false
    if (!run) cancelChoice()

    // Never let a slow automatic PUT land after a click.
    const request = (pendingSwitch.current || Promise.resolve()).then(async () => {
      if (run?.cancelled) return false
      const response = await fetchController(`/api/clash/proxies/${encodeURIComponent(group)}`, {
        method: 'PUT',
        headers: API_HEADERS,
        body: JSON.stringify({ name, if_unchanged: run?.condition }),
      })
      if (run && response.status === 409) return false
      if (!response.ok) throw new Error('Switch failed')
      return true
    }).catch((error) => {
      if (!run?.cancelled && pendingSwitch.current === request) {
        showToast(t(error instanceof CoreUnresponsive ? 'status.unresponsiveTitle' : 'toast.switchFailed'), 'error')
      }
      return false
    })
    pendingSwitch.current = request
    const switched = await request
    if (pendingSwitch.current !== request) return false
    pendingSwitch.current = null
    if (!switched || run?.cancelled) return false

    selectProxy(group, name)
    setNodeInventory((previous) => ({ ...previous, current: name }))
    if (!run) showToast(t('toast.switchNode', { name }), 'success')
    return true
  }, [cancelChoice, selectProxy, setNodeInventory, showToast, status.running, t])

  const runTest = useCallback(async (pick, setup = false) => {
    if (active.current || pendingSwitch.current || !status.running || !primaryGroup) return
    const run = { controller: new AbortController(), cancelled: false }
    active.current = run
    setChoosing(pick)
    if (setup) setSetupNote({ testing: true, node: current, key: 'proxy.setupTesting' })
    try {
      const { now, saved, total, fastest, selectionChanged } = await testGroupDelays(primaryGroup.all, run.controller.signal)
      if (!pick || run.cancelled || selectionChanged || now !== current) return
      if (!fastest) {
        showToast(t('proxy.noneAnswered', { total }), 'info')
        if (setup) setSetupNote({ node: now, key: 'proxy.noneAnswered', vars: { total } })
        return
      }
      const already = fastest.name === now
      if (!already) {
        // A restart in another panel can keep both the live and saved names.
        const latest = await fetchStatus()
        if (run.cancelled || !latest?.running || latest.mode !== status.mode || latest.pid !== status.pid) return
        run.condition = { now, saved }
        if (!await switchProxy('proxy', fastest.name, run) || run.cancelled) return
      }
      showToast(t(already ? 'proxy.alreadyFastest' : 'proxy.usingFastest', fastest), 'success')
      if (setup) setSetupNote({ node: fastest.name, key: 'proxy.usingFastest', vars: fastest })
    } catch (error) {
      if (!run.controller.signal.aborted) {
        showToast(t(error instanceof CoreUnresponsive ? 'status.unresponsiveTitle' : 'proxy.testFailed'), 'error')
      }
    } finally {
      active.current = null
      setChoosing(false)
      if (setup) setSetupNote((note) => note?.testing ? null : note)
    }
  }, [current, fetchStatus, primaryGroup, showToast, status.mode, status.pid, status.running, switchProxy, t, testGroupDelays])

  const chooseAfterSetup = useCallback(async (refresh) => {
    const action = userAction.current
    await refresh
    if (action === userAction.current) setSetupRequested(true)
  }, [])

  useEffect(() => {
    const previous = previousStatus.current
    previousStatus.current = status
    if (previous.mode !== status.mode || (previous.running && (!status.running || previous.pid !== status.pid))) {
      cancelChoice()
      return
    }
    if (setupRequested && status.running && primaryGroup?.all?.length) {
      setSetupRequested(false)
      runTest(true, true)
    }
  }, [setupRequested, status, primaryGroup, runTest, cancelChoice])

  return {
    switchProxy, cancelChoice, chooseAfterSetup, choosing,
    setupMessage: setupNote && t(setupNote.key, setupNote.vars),
    testAll: () => runTest(false),
    useFastest: () => runTest(true),
  }
}
