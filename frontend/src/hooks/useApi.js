import { useState, useCallback, useEffect, useRef, useMemo } from 'react'
import { API_HEADERS, CoreUnresponsive, fetchController } from '../utils.js'
import { useI18n } from '../i18n.jsx'
import { useWebSocket } from './useWebSocket.js'
import { readDelays } from './delayStream.js'

const DELAY_RESULTS_STORAGE_KEY = 'miao.delay-results.v1'
const CONNECTIVITY_RESULTS_STORAGE_KEY = 'miao.connectivity-results.v1'

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function readStoredResults(key, isValidResult) {
  try {
    const parsed = JSON.parse(window.localStorage.getItem(key) || '{}')
    if (!isRecord(parsed)) return {}
    return Object.fromEntries(
      Object.entries(parsed).filter(([, value]) => isValidResult(value))
    )
  } catch {
    return {}
  }
}

function storeResults(key, results) {
  try {
    window.localStorage.setItem(key, JSON.stringify(results))
  } catch {
    // Storage can be disabled or full; live test results should still work in memory.
  }
}

function isValidDelay(value) {
  return Number.isFinite(value) && value >= -1
}

function isValidConnectivityResult(value) {
  if (!isRecord(value) || typeof value.success !== 'boolean') return false
  return !value.success || (Number.isFinite(value.latency_ms) && value.latency_ms >= 0)
}

export function useToast() {
  const [toasts, setToasts] = useState([])
  const toastIdRef = useRef(0)

  const showToast = useCallback((message, tone = 'info') => {
    const id = ++toastIdRef.current
    setToasts((prev) => [...prev, { id, message, tone }])
    window.setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id))
    }, 3500)
  }, [])

  return { toasts, showToast }
}

export function useApi(loadingState) {
  const { loadingAction, setLoadingAction } = loadingState
  const requestId = useRef(0)

  const apiCall = useCallback(async (endpoint, options = {}, action = '') => {
    const id = ++requestId.current
    setLoadingAction(action)
    try {
      const response = await fetch(`/api/${endpoint}`, { headers: API_HEADERS, ...options })
      const payload = await response.json()
      if (!response.ok || !payload.success) {
        const error = new Error(payload.message || 'Request failed')
        error.data = payload.data
        error.status = response.status
        throw error
      }
      return payload
    } finally {
      if (requestId.current === id) setLoadingAction('')
    }
  }, [setLoadingAction])

  return { apiCall, loadingAction }
}

export function useStatus() {
  const [status, setStatus] = useState({
    running: false,
    pid: null,
    uptime_secs: null,
    initializing: false,
    mode: 'global',
    config_source: null,
    warning: null
  })

  const fetchStatus = useCallback(async () => {
    try {
      const response = await fetch('/api/status')
      const payload = await response.json()
      if (payload.success && payload.data) {
        setStatus(payload.data)
        return payload.data
      }
    } catch {
      // ignore
    }
    return null
  }, [])

  return { status, setStatus, fetchStatus }
}

export function useAutostart(apiCall) {
  const [autostart, setAutostart] = useState(null)

  const fetchAutostart = useCallback(async () => {
    try {
      const response = await fetch('/api/autostart')
      const payload = await response.json()
      if (payload.success && payload.data) {
        setAutostart(payload.data)
        return payload.data
      }
    } catch {
      // ignore
    }
    return null
  }, [])

  const toggleAutostart = useCallback(async (enabled) => {
    try {
      const result = await apiCall('autostart', {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }, 'autostart')
      setAutostart(result.data)
    } catch (error) {
      const current = await fetchAutostart()
      if (current?.file && error.data?.code === current.reason?.code) {
        error.data = { ...error.data, file: current.file }
      }
      throw error
    }
  }, [apiCall, fetchAutostart])

  return { autostart, fetchAutostart, toggleAutostart }
}

export function useSubs() {
  const [subs, setSubs] = useState([])

  const fetchSubs = useCallback(async () => {
    try {
      const response = await fetch('/api/subs')
      const payload = await response.json()
      if (payload.success && payload.data) {
        setSubs(payload.data)
        return payload.data
      }
    } catch {
      // ignore
    }
  }, [])

  return { subs, setSubs, fetchSubs }
}

export function useNodes() {
  const [nodes, setNodes] = useState([])

  const fetchNodes = useCallback(async () => {
    try {
      const response = await fetch('/api/nodes')
      const payload = await response.json()
      if (payload.success && payload.data) setNodes(payload.data)
    } catch {
      // ignore
    }
  }, [])

  return { nodes, setNodes, fetchNodes }
}

export function useNodeInventory() {
  const [nodeInventory, setNodeInventory] = useState({ nodes: [], current: null })

  const fetchNodeInventory = useCallback(async () => {
    try {
      const response = await fetch('/api/proxies')
      const payload = await response.json()
      if (payload.success && payload.data) {
        const inventory = {
          nodes: Array.isArray(payload.data.nodes) ? payload.data.nodes : [],
          current: payload.data.current || null,
        }
        setNodeInventory(inventory)
        return inventory
      }
    } catch {
      // ignore
    }
    return null
  }, [])

  return { nodeInventory, setNodeInventory, fetchNodeInventory }
}

export const DEFAULT_PROCESS_PROXY = {
  mode: 'blacklist',
  match: {
    names: [],
    paths: [],
    path_regex: [],
  },
  dns_follow_process: true,
  bypass_action: 'bypass',
}

export function normalizeProcessProxyConfig(config) {
  return {
    ...DEFAULT_PROCESS_PROXY,
    ...(config || {}),
    match: {
      ...DEFAULT_PROCESS_PROXY.match,
      ...((config && config.match) || {}),
    },
  }
}

export function useProcessProxy() {
  const [processProxy, setProcessProxy] = useState(DEFAULT_PROCESS_PROXY)

  const fetchProcessProxy = useCallback(async () => {
    try {
      const response = await fetch('/api/tun-process')
      const payload = await response.json()
      if (payload.success && payload.data) {
        const config = normalizeProcessProxyConfig(payload.data)
        setProcessProxy(config)
        return config
      }
    } catch {
      // ignore
    }
    return null
  }, [])

  return { processProxy, setProcessProxy, fetchProcessProxy }
}

// 与后端 DEFAULT_SHARE_LISTEN 保持一致，默认供局域网设备直接连接。
export const DEFAULT_POOL = {
  listen: '0.0.0.0',
  base_port: 50000,
  username: '',
  password: '',
}

export function normalizePoolConfig(config) {
  return {
    ...DEFAULT_POOL,
    ...(config || {}),
  }
}

export function usePool(mode) {
  const [pool, setPoolState] = useState(DEFAULT_POOL)
  const [poolEndpoints, setPoolEndpoints] = useState([])
  const [testingPoolPort, setTestingPoolPort] = useState(null)
  const [poolTestResult, setPoolTestResult] = useState(null)
  const modeRef = useRef(mode)
  const poolTestRequestRef = useRef(0)

  useEffect(() => {
    modeRef.current = mode
    if (mode !== 'pool') {
      poolTestRequestRef.current += 1
      setPoolEndpoints([])
      setTestingPoolPort(null)
      setPoolTestResult(null)
    }
  }, [mode])

  const setPool = useCallback((config) => {
    const normalized = normalizePoolConfig(config)
    setPoolState(normalized)
    return normalized
  }, [])

  const fetchPool = useCallback(async () => {
    try {
      const response = await fetch('/api/share')
      const payload = await response.json()
      if (payload.success && payload.data) {
        return setPool(payload.data)
      }
    } catch {
      // ignore
    }
    return null
  }, [setPool])

  const fetchPoolEndpoints = useCallback(async (modeOverride) => {
    if ((modeOverride || modeRef.current) !== 'pool') {
      setPoolEndpoints([])
      return []
    }
    try {
      const response = await fetch('/api/share/endpoints')
      const payload = await response.json()
      if (payload.success && Array.isArray(payload.data)) {
        setPoolEndpoints(payload.data)
        return payload.data
      }
    } catch {
      // ignore
    }
    return []
  }, [])

  const testPoolEndpoint = useCallback(async (endpoint) => {
    const requestId = ++poolTestRequestRef.current
    setTestingPoolPort(endpoint.port)
    setPoolTestResult(null)
    try {
      const response = await fetch('/api/share/test', {
        method: 'POST',
        headers: API_HEADERS,
        body: JSON.stringify({ tag: endpoint.tag, port: endpoint.port }),
      })
      let payload
      try {
        payload = await response.json()
      } catch {
        throw new Error(`Node test failed (HTTP ${response.status})`)
      }
      if (!response.ok || !payload.success || !payload.data) {
        throw new Error(payload.message || `Node test failed (HTTP ${response.status})`)
      }
      if (requestId === poolTestRequestRef.current && modeRef.current === 'pool') {
        setPoolTestResult(payload.data)
      }
      return payload.data
    } catch (error) {
      if (requestId !== poolTestRequestRef.current) return null
      throw error
    } finally {
      if (requestId === poolTestRequestRef.current) {
        setTestingPoolPort((current) => current === endpoint.port ? null : current)
      }
    }
  }, [])

  const clearPoolTestResult = useCallback(() => {
    setPoolTestResult(null)
  }, [])

  return {
    pool,
    setPool,
    poolEndpoints,
    fetchPool,
    fetchPoolEndpoints,
    testingPoolPort,
    poolTestResult,
    testPoolEndpoint,
    clearPoolTestResult,
  }
}

export function useProxies(status) {
  const [proxies, setProxies] = useState({})
  const requestId = useRef(0)
  const pending = useRef(null)

  const clashApiBase = useMemo(() => '/api/clash', [])

  const fetchProxies = useCallback(async (refresh = false) => {
    // The first read can still be pending when the polling timer fires.
    if (pending.current && !refresh) return
    const id = ++requestId.current
    pending.current = id
    try {
      const response = await fetch(`${clashApiBase}/proxies`)
      if (!response.ok) return
      const payload = await response.json()
      if (id === requestId.current && payload.proxies) setProxies(payload.proxies)
    } catch {
      // A timeout can precede the hang verdict. Keep the last live selection.
    } finally {
      if (pending.current === id) pending.current = null
    }
  }, [clashApiBase])

  const selectProxy = useCallback((group, name) => {
    // A poll started before the PUT may still report the previous selection.
    requestId.current++
    setProxies((previous) => previous[group]
      ? { ...previous, [group]: { ...previous[group], now: name } }
      : previous)
  }, [])

  const selectorGroups = useMemo(() => {
    const groups = {}
    Object.entries(proxies || {}).forEach(([name, proxy]) => {
      if (proxy?.type === 'Selector') groups[name] = proxy
    })
    return groups
  }, [proxies])

  const primaryGroupName = selectorGroups.proxy ? 'proxy' : Object.keys(selectorGroups)[0]
  const primaryGroup = primaryGroupName ? selectorGroups[primaryGroupName] : null

  // 服务停止时清空 proxies
  const stopped = !status.running && status.core_restart?.state !== 'restarting'
  useEffect(() => {
    if (stopped) {
      requestId.current++
      pending.current = null
      setProxies({})
    }
  }, [stopped])

  return { proxies, setProxies, fetchProxies, selectProxy, selectorGroups, primaryGroupName, primaryGroup }
}

export function useTraffic(status) {
  const [traffic, setTraffic] = useState({})

  const trafficUrl = useMemo(() => {
    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    return `${scheme}//${window.location.host}/api/clash/traffic`
  }, [])

  const handleMessage = useCallback((data) => {
    if (data && typeof data.up === 'number' && typeof data.down === 'number') {
      setTraffic({ up: data.up, down: data.down })
    }
  }, [])

  const { close: closeSockets } = useWebSocket(trafficUrl, handleMessage, status.running)

  // 服务停止时清空流量数据
  useEffect(() => {
    if (!status.running) {
      setTraffic({})
    }
  }, [status.running])

  return { traffic, closeSockets }
}

export function useConnections(status, clashApiBase) {
  const { t } = useI18n()
  const [connectionsInfo, setConnectionsInfo] = useState({ uploadTotal: 0, downloadTotal: 0, connections: [] })
  const [connectionsLoading, setConnectionsLoading] = useState(false)
  const [connectionsError, setConnectionsError] = useState('')
  const lastConnectionsRef = useRef({ at: 0, connections: new Map() })
  const latest = useRef(0)

  const fetchConnections = useCallback(async () => {
    if (!status.running) {
      setConnectionsInfo({ uploadTotal: 0, downloadTotal: 0, connections: [] })
      setConnectionsError('')
      return null
    }

    const request = ++latest.current
    setConnectionsLoading(true)
    try {
      const response = await fetchController(`${clashApiBase}/connections`)
      if (!response.ok) {
        if (latest.current === request) setConnectionsError(t('connections.fetchFailedStatus', { status: response.status }))
        return null
      }
      const payload = await response.json()
      if (latest.current !== request) return null
      const connections = Array.isArray(payload.connections) ? payload.connections : []
      const now = Date.now()
      const previous = lastConnectionsRef.current
      const elapsedSecs = previous.at ? Math.max((now - previous.at) / 1000, 1) : 0
      const currentMap = new Map()
      const enrichedConnections = connections.map((connection) => {
        currentMap.set(connection.id, connection)
        const last = previous.connections.get(connection.id)
        const uploadSpeed = last && elapsedSecs
          ? Math.max(0, Number(connection.upload || 0) - Number(last.upload || 0)) / elapsedSecs
          : 0
        const downloadSpeed = last && elapsedSecs
          ? Math.max(0, Number(connection.download || 0) - Number(last.download || 0)) / elapsedSecs
          : 0
        return { ...connection, uploadSpeed, downloadSpeed }
      })
      lastConnectionsRef.current = { at: now, connections: currentMap }
      setConnectionsInfo({
        ...payload,
        uploadTotal: Number(payload.uploadTotal || 0),
        downloadTotal: Number(payload.downloadTotal || 0),
        connections: enrichedConnections,
      })
      setConnectionsError('')
      return payload
    } catch (error) {
      if (latest.current === request) setConnectionsError(t(error instanceof CoreUnresponsive ? 'status.unresponsiveTitle' : 'connections.fetchFailed'))
      return null
    } finally {
      if (latest.current === request) setConnectionsLoading(false)
    }
  }, [clashApiBase, status.running, t])

  useEffect(() => {
    if (!status.running) {
      latest.current++
      setConnectionsInfo({ uploadTotal: 0, downloadTotal: 0, connections: [] })
      setConnectionsError('')
      setConnectionsLoading(false)
      lastConnectionsRef.current = { at: 0, connections: new Map() }
    }
  }, [status.running])

  const close = useCallback(async (suffix, failure) => {
    const response = await fetchController(`${clashApiBase}/connections${suffix}`, { method: 'DELETE' }).catch((error) => {
      throw new Error(t(error instanceof CoreUnresponsive ? 'status.unresponsiveTitle' : failure))
    })
    if (!response.ok) throw new Error(t(`${failure}Status`, { status: response.status }))
    await fetchConnections()
  }, [clashApiBase, fetchConnections, t])

  return {
    connectionsInfo,
    connectionsLoading,
    connectionsError,
    fetchConnections,
    closeConnection: (id) => close(`/${encodeURIComponent(id)}`, 'connections.closeFailed'),
    closeAllConnections: () => close('', 'connections.closeAllFailed'),
  }
}

export function useVersion() {
  const [versionInfo, setVersionInfo] = useState({
    current: '',
    commit_short: null,
    commit_full: null,
    commit_url: null,
    latest: null,
    has_update: false,
  })

  const fetchVersion = useCallback(async () => {
    try {
      const response = await fetch('/api/version')
      const payload = await response.json()
      if (payload.success && payload.data) {
        setVersionInfo(payload.data)
        return payload.data
      }
    } catch {
      // ignore
    }
    return null
  }, [])

  return { versionInfo, setVersionInfo, fetchVersion }
}

export function useDelays(showToast) {
  const { t } = useI18n()
  const [delays, setDelays] = useState(() => (
    readStoredResults(DELAY_RESULTS_STORAGE_KEY, isValidDelay)
  ))
  const [testingNodes, setTestingNodes] = useState({})
  const [progress, setProgress] = useState(null)

  useEffect(() => {
    storeResults(DELAY_RESULTS_STORAGE_KEY, delays)
  }, [delays])

  const finishNode = useCallback((nodeName) => {
    setTestingNodes((prev) => {
      const next = { ...prev }
      delete next[nodeName]
      return next
    })
  }, [])

  const testDelay = useCallback(async (clashApiBase, nodeName) => {
    setTestingNodes((prev) => ({ ...prev, [nodeName]: true }))
    try {
      const response = await fetchController(`${clashApiBase}/proxies/${encodeURIComponent(nodeName)}/delay?timeout=3000&url=https://www.gstatic.com/generate_204`)
      if (!response.ok) {
        setDelays((prev) => ({ ...prev, [nodeName]: -1 }))
        return
      }
      const payload = await response.json()
      setDelays((prev) => ({ ...prev, [nodeName]: payload.delay > 0 ? payload.delay : -1 }))
    } catch (error) {
      if (error instanceof CoreUnresponsive) showToast?.(t('status.unresponsiveTitle'), 'error')
      else setDelays((prev) => ({ ...prev, [nodeName]: -1 }))
    } finally {
      finishNode(nodeName)
    }
  }, [finishNode, showToast, t])

  const testGroupDelays = useCallback(async (names, signal) => {
    const members = [...new Set(names)]
    setTestingNodes(Object.fromEntries(members.map((name) => [name, true])))
    setProgress({ count: 0, total: members.length })
    try {
      return await readDelays(members, signal, (count, total, name, delay) => {
        setProgress({ count, total })
        if (name !== undefined) {
          setDelays((previous) => ({ ...previous, [name]: delay ?? -1 }))
          finishNode(name)
        }
      })
    } finally {
      setTestingNodes({})
      setProgress(null)
    }
  }, [finishNode])

  return { delays, testingNodes, progress, testDelay, testGroupDelays }
}

export function useConnectivity() {
  const [connectivityResults, setConnectivityResults] = useState(() => (
    readStoredResults(CONNECTIVITY_RESULTS_STORAGE_KEY, isValidConnectivityResult)
  ))
  const [testingConnectivity, setTestingConnectivity] = useState(false)
  const [currentTestingSite, setCurrentTestingSite] = useState(null)
  const stopConnectivityRef = useRef(false)

  useEffect(() => {
    storeResults(CONNECTIVITY_RESULTS_STORAGE_KEY, connectivityResults)
  }, [connectivityResults])

  const testSingleSite = useCallback(async (site) => {
    setCurrentTestingSite(site.name)
    try {
      const response = await fetch('/api/connectivity', {
        method: 'POST',
        headers: API_HEADERS,
        body: JSON.stringify({ url: site.url }),
      })
      const payload = await response.json()
      setConnectivityResults((prev) => ({ ...prev, [site.name]: payload.success ? payload.data : { success: false } }))
    } catch {
      setConnectivityResults((prev) => ({ ...prev, [site.name]: { success: false } }))
    } finally {
      setCurrentTestingSite(null)
    }
  }, [])

  const testAllConnectivity = useCallback(async (sites) => {
    setTestingConnectivity(true)
    stopConnectivityRef.current = false
    for (const site of sites) {
      if (stopConnectivityRef.current) break
      await testSingleSite(site)
    }
    setTestingConnectivity(false)
    stopConnectivityRef.current = false
  }, [testSingleSite])

  const stopConnectivity = useCallback(() => {
    stopConnectivityRef.current = true
    setTestingConnectivity(false)
    setCurrentTestingSite(null)
  }, [])

  return { 
    connectivityResults, 
    testingConnectivity, 
    currentTestingSite, 
    testSingleSite, 
    testAllConnectivity, 
    stopConnectivity
  }
}
