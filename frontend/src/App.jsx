import { useAuthActions } from './authActions.js'
import { useProxySelection } from './hooks/useProxySelection.js'
import { useVps } from './hooks/useVps.js'
import { VpsModal, VpsStatus } from './components/VpsModal.jsx'
import { useUpgrade } from './hooks/useUpgrade.js'
import { UpgradeModal } from './components/UpgradeModal.jsx'
import { UpgradeConfirm } from './components/UpgradeConfirm.jsx'
import { useEffect, useMemo, useState, useCallback } from 'react'
import {
  TopBar,
  StatusCard,
  ProxyCard,
  NodesCard,
  SubsCard,
  ProcessProxyCard,
  PoolCard,
  ConnectivityCard,
  ConfirmModal,
  ConnectionsModal,
  NodeModal,
  PoolTestResultModal,
  ToastStack,
  OnboardingScreen
} from './components/index.js'
import {
  useToast,
  useApi,
  useStatus,
  useAutostart,
  useSubs,
  useNodes,
  useNodeInventory,
  useProcessProxy,
  usePool,
  useProxies,
  useTraffic,
  useConnections,
  useVersion,
  useDelays,
  useConnectivity,
  usePolling
} from './hooks/index.js'
import {
  EMPTY_NODE_FORM,
  manualNodeToForm,
  nodeTypeDefaults,
  validateSubscriptionUrl,
  validateNodeTag,
  validateServer,
  validatePort,
  validatePassword,
  validateOptionalCredential,
  validateHysteria2Obfs,
  validateTransport,
  buildTransportPayload,
  validateUuid,
  validateVlessFlow,
  CONNECTIVITY_SITES,
  translateError,
  backendActionMessage,
  refreshToast,
  subFailureText,
  hasNetworkConflictCode,
  hasOwnedRuleConflictCode,
  isLeftoverCoreError,
  serviceStarting,
} from './utils.js'
import { useI18n } from './i18n.jsx'

function hasProcessMatch(config) {
  const match = config?.match || {}
  return ['names', 'paths', 'path_regex'].some((key) => Array.isArray(match[key]) && match[key].length > 0)
}

export default function App() {
  const { openPassword, signOut, signingOut, authError, passwordRequired } = useAuthActions()
  const { t } = useI18n()
  const [firstLoadDone, setFirstLoadDone] = useState(false)
  const [loadingAction, setLoadingAction] = useState('')
  const upgrade = useUpgrade()
  const vps = useVps()
  const upgrading = Boolean(upgrade.status?.active)
  const [checkingVersion, setCheckingVersion] = useState(false)
  const [upgradeConfirm, setUpgradeConfirm] = useState(null)
  const [nodeForm, setNodeForm] = useState(EMPTY_NODE_FORM)
  const [nodeType, setNodeType] = useState('hysteria2')
  const [showNodeModal, setShowNodeModal] = useState(false)
  const [editingNodeTag, setEditingNodeTag] = useState(null)
  const [showConnectionsModal, setShowConnectionsModal] = useState(false)
  const [modeSetup, setModeSetup] = useState(null)
  const [confirmState, setConfirmState] = useState({ open: false, title: '', message: '', onConfirm: null })

  const clashApiBase = useMemo(() => '/api/clash', [])

  const { toasts, showToast } = useToast()
  const { apiCall } = useApi({ loadingAction, setLoadingAction })
  const { status, fetchStatus } = useStatus()
  const { autostart, fetchAutostart, toggleAutostart } = useAutostart(apiCall)
  const { subs, fetchSubs } = useSubs()
  const { nodes, fetchNodes } = useNodes()
  const { nodeInventory, setNodeInventory, fetchNodeInventory } = useNodeInventory()
  const { processProxy, setProcessProxy, fetchProcessProxy } = useProcessProxy()
  const {
    pool,
    setPool,
    poolEndpoints,
    fetchPool,
    fetchPoolEndpoints,
    testingPoolPort,
    poolTestResult,
    testPoolEndpoint,
    clearPoolTestResult,
  } = usePool(status.mode)
  const { primaryGroupName, primaryGroup, fetchProxies, selectProxy } = useProxies(status)
  const { traffic, closeSockets } = useTraffic(status)
  const {
    connectionsInfo,
    connectionsLoading,
    connectionsError,
    fetchConnections,
    closeConnection,
    closeAllConnections,
  } = useConnections(status, clashApiBase)
  const { versionInfo, fetchVersion } = useVersion()
  const { delays, testingNodes, progress, testDelay, testGroupDelays } = useDelays(showToast)
  const { switchProxy, cancelChoice, chooseAfterSetup, choosing, setupMessage, testAll, useFastest } = useProxySelection({
    status, primaryGroup, fetchStatus, testGroupDelays, selectProxy, setNodeInventory, showToast,
  })
  const { 
    connectivityResults, 
    testingConnectivity, 
    currentTestingSite,
    testSingleSite, 
    testAllConnectivity,
    stopConnectivity
  } = useConnectivity()

  useEffect(() => {
    const params = new URLSearchParams(window.location.search)
    const embedParam = params.get('embed')
    let embedded = false
    try {
      embedded = window.self !== window.top
    } catch {
      embedded = true
    }
    const embedMode = embedParam === '1' || embedParam === 'true' || embedded
    const root = document.documentElement
    if (embedMode) {
      root.setAttribute('data-embed-mode', 'true')
    } else {
      root.removeAttribute('data-embed-mode')
    }
    return () => {
      root.removeAttribute('data-embed-mode')
    }
  }, [])

  const nodeMetaMap = useMemo(() => {
    const map = new Map()
    nodeInventory.nodes.forEach((node) => map.set(node.tag, node))
    return map
  }, [nodeInventory.nodes])

  const restarting = status.core_restart?.state === 'restarting'
  const unresponsive = restarting || status.core_unresponsive_secs != null
  const cachedPrimaryGroup = useMemo(() => {
    const all = nodeInventory.nodes.map((node) => node.tag)
    return all.length > 0 ? { all, now: unresponsive ? null : nodeInventory.current } : null
  }, [nodeInventory, unresponsive])
  const displayedPrimaryGroup = (status.running || restarting) && primaryGroup ? primaryGroup : cachedPrimaryGroup
  const displayedPrimaryGroupName = (status.running || restarting) && primaryGroupName ? primaryGroupName : 'proxy'
  const currentNodeMeta = displayedPrimaryGroup?.now
    ? nodeMetaMap.get(displayedPrimaryGroup.now)
    : null
  const proxyInteractive = status.running && !unresponsive && Boolean(primaryGroup)

  const openConfirm = useCallback((title, message, onConfirm) => {
    setConfirmState({ open: true, title, message, onConfirm })
  }, [])

  const closeConfirm = useCallback(() => {
    setConfirmState({ open: false, title: '', message: '', onConfirm: null })
  }, [])

  const handleNodeTypeChange = useCallback((nextType) => {
    setNodeType(nextType)
  }, [])

  const handleOpenAddNode = useCallback(() => {
    setEditingNodeTag(null)
    setNodeForm({ ...EMPTY_NODE_FORM, ...nodeTypeDefaults(nodeType) })
    setShowNodeModal(true)
  }, [nodeType])

  const handleOpenEditNode = useCallback((node) => {
    const editor = manualNodeToForm(node)
    setEditingNodeTag(node.tag)
    setNodeType(editor.nodeType)
    setNodeForm(editor.form)
    setShowNodeModal(true)
  }, [])

  const handleCloseNodeModal = useCallback(() => {
    setShowNodeModal(false)
    setEditingNodeTag(null)
  }, [])

  // 首次加载：获取初始状态后再决定显示 onboarding 还是 dashboard
  useEffect(() => {
    const statusRequest = fetchStatus()
    statusRequest.then((initialStatus) => {
      if (initialStatus?.running) fetchProxies()
    })
    Promise.all([
      statusRequest,
      fetchAutostart(),
      fetchSubs(),
      fetchNodes(),
      fetchNodeInventory(),
      fetchProcessProxy(),
      fetchPool(),
    ])
      .then(([initialStatus]) => fetchPoolEndpoints(initialStatus?.mode))
      .finally(() => setFirstLoadDone(true))
  }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const hasLeftoverRules = Boolean(status.leftover_rules?.length)
  const needsOnboarding = firstLoadDone
    && !status.initializing
    && !status.running
    && !restarting
    && status.leftover_core_pid == null
    && !hasLeftoverRules
    && subs.length === 0
    && nodes.length === 0

  // 统一轮询管理：合并所有定时任务到单个定时器
  const pollingTasks = useMemo(() => {
    const tasks = [fetchStatus, fetchSubs, fetchNodes, fetchNodeInventory]
    // 服务运行时才轮询 proxies
    if (status.running) {
      tasks.push(fetchProxies)
    }
    return tasks
  }, [fetchStatus, fetchSubs, fetchNodes, fetchNodeInventory, fetchProxies, status.running])

  const connectionPollingTasks = useMemo(() => [fetchConnections], [fetchConnections])

  // 使用统一的轮询管理（始终启用，由 tasks 数组内部决定是否执行）
  usePolling(pollingTasks, true)
  usePolling(connectionPollingTasks, showConnectionsModal && status.running)

  // 始终获取版本信息；后端会在服务停止时仅返回当前版本而不检测更新
  useEffect(() => {
    fetchVersion()
  }, [status.running, fetchVersion])

  useEffect(() => {
    fetchPoolEndpoints(status.mode)
  }, [status.mode, status.running, status.pid, fetchPoolEndpoints])

  // 清理 WebSocket 连接
  useEffect(() => {
    return () => closeSockets()
  }, [closeSockets])

  // Show warning toast when config has warning
  useEffect(() => {
    if (hasLeftoverRules && hasOwnedRuleConflictCode(status.warning)) return
    if (status.warning && !isLeftoverCoreError(status.leftover_core_pid, status.warning)) {
      showToast(status.warning, 'error')
    }
  }, [status.warning, status.leftover_core_pid, hasLeftoverRules, showToast])

  const refreshProxyViews = useCallback(async (started = false) => {
    const tasks = [fetchNodeInventory(), fetchPoolEndpoints(status.mode)]
    if (started) tasks.push(fetchStatus())
    if (started || status.running) tasks.push(fetchProxies(true))
    await Promise.all(tasks)
  }, [fetchNodeInventory, fetchPoolEndpoints, fetchProxies, fetchStatus, status.mode, status.running])

  const performServiceAction = useCallback(async (action) => {
    cancelChoice()
    let nextStatus
    try {
      await apiCall(`service/${action}`, { method: 'POST' }, action)
      const messages = { start: 'toast.serviceStarted', stop: 'toast.serviceStopped', restart: 'toast.serviceRestarted' }
      showToast(t(messages[action]), 'success')
    } catch (error) {
      if (hasNetworkConflictCode(error.message) || hasLeftoverRules) {
        nextStatus = await fetchStatus()
        if (nextStatus?.leftover_rules?.length && hasOwnedRuleConflictCode(error.message)) return
      }
      if (error.message.includes('START_CANCELLED')) showToast(t('status.startCancelled'), 'info')
      else showToast(error.message, 'error')
      if (action !== 'restart') return
    }
    nextStatus ??= await fetchStatus()
    const tasks = [fetchNodeInventory(), fetchPoolEndpoints(nextStatus?.mode || status.mode)]
    if (nextStatus?.running) tasks.push(fetchProxies(true))
    await Promise.all(tasks)
  }, [
    cancelChoice,
    status.mode,
    hasLeftoverRules,
    apiCall,
    fetchStatus,
    fetchNodeInventory,
    fetchPoolEndpoints,
    fetchProxies,
    showToast,
    t,
  ])

  const handleStartService = useCallback(async () => {
    await performServiceAction('start')
  }, [performServiceAction])

  const handleToggleService = useCallback(async () => {
    const shouldStop = status.running || serviceStarting(status, loadingAction) || status.recovery?.state === 'waiting'
    await performServiceAction(shouldStop ? 'stop' : 'start')
  }, [
    status,
    loadingAction,
    performServiceAction,
  ])

  const handleClearLeftoverRules = useCallback(async (rules, restart) => {
    cancelChoice()
    try {
      await apiCall(
        'service/leftover-rules/clear',
        { method: 'POST', body: JSON.stringify({ rules }) },
        'leftoverRules'
      )
      showToast(t('toast.leftoverRulesCleared'), 'success')
    } catch (error) {
      if (error.status === 409) {
        await fetchStatus()
        showToast(t('toast.leftoverRulesChanged'), 'error')
      } else {
        showToast(error.message, 'error')
      }
      return
    }
    if (restart) {
      await performServiceAction('start')
    } else {
      await fetchStatus()
    }
  }, [
    cancelChoice,
    apiCall,
    fetchStatus,
    performServiceAction,
    showToast,
    t,
  ])

  const applyProxyMode = useCallback(async (nextMode) => {
    cancelChoice()
    try {
      const response = await apiCall(
        'mode',
        { method: 'POST', body: JSON.stringify({ mode: nextMode }) },
        'mode'
      )
      const nextStatus = await fetchStatus()
      const tasks = [fetchNodeInventory(), fetchPoolEndpoints(nextMode)]
      if (nextStatus?.running) tasks.push(fetchProxies(true))
      await Promise.all(tasks)
      setModeSetup(null)
      showToast(backendActionMessage(response.message, t('toast.modeSwitched', { mode: t(`mode.${nextMode}`) }), t, true), 'success')
      return response
    } catch (error) {
      showToast(error.message, 'error')
      return null
    }
  }, [
    cancelChoice,
    apiCall,
    fetchStatus,
    fetchNodeInventory,
    fetchPoolEndpoints,
    fetchProxies,
    showToast,
    t,
  ])

  const handleSetMode = useCallback(async (nextMode) => {
    if (nextMode === status.mode) {
      setModeSetup(null)
      return
    }
    if (nextMode === 'process' && !hasProcessMatch(processProxy)) {
      setModeSetup('process')
      showToast(t('toast.fillProcessFirst'), 'info')
      return
    }

    setModeSetup(null)
    await applyProxyMode(nextMode)
  }, [status.mode, processProxy, applyProxyMode, showToast, t])

  const handleSaveProcessProxy = useCallback(async (nextConfig) => {
    try {
      const response = await apiCall(
        'tun-process',
        { method: 'POST', body: JSON.stringify(nextConfig) },
        'processProxy'
      )
      setProcessProxy(nextConfig)
      await Promise.all([fetchProcessProxy(), fetchStatus(), refreshProxyViews()])
      if (modeSetup === 'process') {
        await applyProxyMode('process')
      } else {
        showToast(backendActionMessage(response.message, t('toast.processSaved'), t), 'success')
      }
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [
    apiCall,
    setProcessProxy,
    fetchProcessProxy,
    fetchStatus,
    refreshProxyViews,
    modeSetup,
    applyProxyMode,
    showToast,
    t,
  ])

  const handleSavePool = useCallback(async (nextConfig) => {
    try {
      const response = await apiCall(
        'share',
        { method: 'POST', body: JSON.stringify(nextConfig) },
        'pool'
      )
      setPool(nextConfig)
      await Promise.all([
        fetchPool(),
        fetchStatus(),
        refreshProxyViews(),
      ])
      showToast(backendActionMessage(response.message, t('toast.poolSaved'), t), 'success')
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [
    apiCall,
    setPool,
    fetchPool,
    fetchStatus,
    refreshProxyViews,
    showToast,
    t,
  ])

  const handleToggleAutoSwitch = useCallback(async (enabled) => {
    await apiCall(
      'auto-switch',
      { method: 'PUT', body: JSON.stringify({ enabled }) },
      'autoSwitch'
    )
    await fetchStatus()
  }, [apiCall, fetchStatus])

  const handleAddSubscription = useCallback(async (input) => {
    const isContent = input.mode === 'content'
    if (!isContent) {
      const error = validateSubscriptionUrl(input.url)
      if (error) {
        showToast(translateError(t, error), 'error')
        return false
      }
    }

    try {
      const response = await apiCall(
        isContent ? 'subs/content' : 'subs',
        {
          method: 'POST',
          body: JSON.stringify(
            isContent
              ? { content: input.content, name: input.name || null }
              : { url: input.url }
          ),
        },
        'addSub'
      )
      const firstSetup = response.data?.first_setup === true
      const refresh = Promise.all([fetchSubs(), refreshProxyViews(firstSetup)])
      if (firstSetup) await chooseAfterSetup(refresh)
      else await refresh
      if (response.data?.failure) {
        showToast(
          t('toast.subAddedNoNodes', { reason: subFailureText(response.data.failure, t) }),
          'info'
        )
      } else {
        showToast(backendActionMessage(response.message, t('toast.subAdded'), t, true), 'success')
      }
      return true
    } catch (error) {
      showToast(error.data?.failure ? subFailureText(error.data.failure, t) : error.message, 'error')
      return false
    }
  }, [apiCall, chooseAfterSetup, fetchSubs, refreshProxyViews, showToast, t])

  const handleDeleteSubscription = useCallback(async (url) => {
    try {
      const response = await apiCall('subs', { method: 'DELETE', body: JSON.stringify({ url }) }, 'deleteSub')
      await Promise.all([fetchSubs(), refreshProxyViews()])
      showToast(backendActionMessage(response.message, t('toast.subDeleted'), t, true), 'success')
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [apiCall, fetchSubs, refreshProxyViews, showToast, t])

  const handleReplaceSubscription = useCallback(async (oldUrl, replacementUrl) => {
    const newUrl = replacementUrl.trim()
    const error = validateSubscriptionUrl(newUrl)
    if (error) {
      showToast(translateError(t, error), 'error')
      return false
    }
    if (newUrl === oldUrl) {
      showToast(t('toast.sameSubUrl'), 'error')
      return false
    }

    try {
      const response = await apiCall(
        'subs',
        { method: 'PUT', body: JSON.stringify({ old_url: oldUrl, new_url: newUrl }) },
        'replaceSub'
      )
      await Promise.all([fetchSubs(), refreshProxyViews()])
      showToast(backendActionMessage(response.message, t('toast.subReplaced'), t, true), 'success')
      return true
    } catch (replaceError) {
      showToast(
        replaceError.data?.failure ? subFailureText(replaceError.data.failure, t) : replaceError.message,
        'error'
      )
      return false
    }
  }, [apiCall, fetchSubs, refreshProxyViews, showToast, t])

  const handleRefreshSubscriptions = useCallback(async () => {
    try {
      const response = await apiCall('subs/refresh', { method: 'POST' }, 'refreshSubs')
      const [freshSubs] = await Promise.all([fetchSubs(), refreshProxyViews()])
      const retainedNodes = Array.isArray(freshSubs)
        ? freshSubs.reduce((total, sub) => total + (sub.node_count || 0), 0)
        : 0
      const toast = refreshToast(response.data, t, retainedNodes)
      showToast(toast.message, toast.tone)
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [apiCall, fetchSubs, refreshProxyViews, showToast, t])

  const handleSubSchedule = useCallback(async (hours) => {
    try {
      await apiCall('subs/schedule', {
        method: 'PUT',
        body: JSON.stringify({ hours }),
      }, 'subSchedule')
      await fetchStatus()
    } catch {
      showToast(t('subs.scheduleSaveFailed'), 'error')
    }
  }, [apiCall, fetchStatus, showToast, t])

  const handleSubDirect = useCallback(async (enabled) => {
    try {
      const response = await apiCall('subs/direct', {
        method: 'PUT',
        body: JSON.stringify({ enabled }),
      }, 'subDirect')
      if (response.data?.next_start) showToast(t('subs.directNextStart'), 'info')
      await Promise.all([fetchStatus(), refreshProxyViews()])
    } catch (error) {
      showToast(t('subs.directSaveFailed', { reason: error.message }), 'error')
      await fetchStatus()
    }
  }, [apiCall, fetchStatus, refreshProxyViews, showToast, t])

  const handleSaveNode = useCallback(async () => {
    const isSimpleProxy = nodeType === 'socks' || nodeType === 'http'
    const requiresPassword = ['hysteria2', 'anytls', 'ss', 'trojan', 'tuic'].includes(nodeType)
    const requiresUuid = ['vmess', 'vless', 'tuic'].includes(nodeType)
    const supportsTransport = ['vmess', 'vless', 'trojan'].includes(nodeType)

    const tagError = validateNodeTag(nodeForm.tag)
    if (tagError) {
      showToast(translateError(t, tagError), 'error')
      return
    }
    const serverError = validateServer(nodeForm.server)
    if (serverError) {
      showToast(translateError(t, serverError), 'error')
      return
    }
    const portError = validatePort(nodeForm.server_port)
    if (portError) {
      showToast(translateError(t, portError), 'error')
      return
    }
    if (isSimpleProxy) {
      const passwordError = validateOptionalCredential(nodeForm.password, 'fields.password')
      if (passwordError) {
        showToast(translateError(t, passwordError), 'error')
        return
      }
      const usernameError = validateOptionalCredential(nodeForm.username, 'fields.username')
      if (usernameError) {
        showToast(translateError(t, usernameError), 'error')
        return
      }
    } else if (requiresPassword) {
      const passwordError = validatePassword(nodeForm.password)
      if (passwordError) {
        showToast(translateError(t, passwordError), 'error')
        return
      }
    }
    if (requiresUuid) {
      const uuidError = validateUuid(nodeForm.uuid)
      if (uuidError) {
        showToast(translateError(t, uuidError), 'error')
        return
      }
    }
    if (supportsTransport) {
      const transportError = validateTransport(
        nodeForm.transport_type,
        nodeForm.transport_path,
        nodeForm.transport_host,
        nodeForm.grpc_service_name,
      )
      if (transportError) {
        showToast(translateError(t, transportError), 'error')
        return
      }
    }
    if (nodeType === 'vless') {
      const flowError = validateVlessFlow(nodeForm.flow)
      if (flowError) {
        showToast(translateError(t, flowError), 'error')
        return
      }
      const hasRealityConfig = nodeForm.reality_public_key?.trim() || nodeForm.reality_short_id?.trim()
      if (hasRealityConfig && !nodeForm.client_fingerprint?.trim()) {
        showToast(t('node.realityNeedFingerprint'), 'error')
        return
      }
    }
    const obfsError = nodeType === 'hysteria2'
      ? validateHysteria2Obfs(nodeForm.obfs_type, nodeForm.obfs_password)
      : null
    if (obfsError) {
      showToast(translateError(t, obfsError), 'error')
      return
    }

    const payload = {
      node_type: nodeType,
      tag: nodeForm.tag.trim(),
      server: nodeForm.server.trim(),
      server_port: nodeForm.server_port,
    }

    if (isSimpleProxy) {
      if (nodeForm.username?.trim()) payload.username = nodeForm.username.trim()
      if (nodeForm.password?.trim()) payload.password = nodeForm.password.trim()
    } else if (requiresPassword) {
      payload.password = nodeForm.password.trim()
    }
    if (requiresUuid) payload.uuid = nodeForm.uuid.trim()

    if (nodeType === 'ss') {
      payload.cipher = nodeForm.cipher
    } else if (!isSimpleProxy) {
      if (nodeForm.sni?.trim()) payload.sni = nodeForm.sni.trim()
      payload.skip_cert_verify = nodeForm.skip_cert_verify
      const alpn = nodeForm.alpn.split(',').map((value) => value.trim()).filter(Boolean)
      if (alpn.length > 0) payload.alpn = alpn
      if (nodeForm.client_fingerprint?.trim()) payload.client_fingerprint = nodeForm.client_fingerprint.trim()
      if (nodeType === 'hysteria2' && nodeForm.obfs_type) {
        payload.obfs_type = nodeForm.obfs_type
        payload.obfs_password = nodeForm.obfs_password.trim()
      }
    }
    if (nodeType === 'vmess') {
      payload.cipher = nodeForm.vmess_cipher
      payload.alter_id = Number(nodeForm.alter_id || 0)
      payload.tls_enabled = Boolean(nodeForm.tls_enabled)
      if (nodeForm.packet_encoding) payload.packet_encoding = nodeForm.packet_encoding
    }
    if (nodeType === 'vless') {
      payload.tls_enabled = Boolean(nodeForm.tls_enabled)
      if (nodeForm.flow) payload.flow = nodeForm.flow
      if (nodeForm.packet_encoding) payload.packet_encoding = nodeForm.packet_encoding
      if (nodeForm.reality_public_key?.trim()) payload.reality_public_key = nodeForm.reality_public_key.trim()
      if (nodeForm.reality_short_id?.trim()) payload.reality_short_id = nodeForm.reality_short_id.trim()
    }
    if (supportsTransport) {
      Object.assign(payload, buildTransportPayload(nodeForm))
    }
    if (nodeType === 'tuic') {
      payload.tuic_congestion_control = nodeForm.tuic_congestion_control
      payload.tuic_udp_relay_mode = nodeForm.tuic_udp_relay_mode
      payload.tuic_zero_rtt = Boolean(nodeForm.tuic_zero_rtt)
    }

    try {
      const editing = editingNodeTag !== null
      const requestPayload = editing ? { original_tag: editingNodeTag, ...payload } : payload
      const response = await apiCall(
        'nodes',
        { method: editing ? 'PUT' : 'POST', body: JSON.stringify(requestPayload) },
        editing ? 'updateNode' : 'addNode'
      )
      setShowNodeModal(false)
      setEditingNodeTag(null)
      setNodeForm({ ...EMPTY_NODE_FORM, ...nodeTypeDefaults(nodeType) })
      await Promise.all([fetchNodes(), refreshProxyViews()])
      showToast(backendActionMessage(response.message, editing ? t('toast.nodeUpdated') : t('toast.nodeAdded'), t, true), 'success')
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [nodeForm, nodeType, editingNodeTag, apiCall, fetchNodes, refreshProxyViews, showToast, t])

  const handleDeleteNode = useCallback(async (tag) => {
    try {
      const response = await apiCall('nodes', { method: 'DELETE', body: JSON.stringify({ tag }) }, 'deleteNode')
      await Promise.all([fetchNodes(), refreshProxyViews()])
      showToast(backendActionMessage(response.message, t('toast.nodeDeleted'), t, true), 'success')
    } catch (error) {
      showToast(error.message, 'error')
    }
  }, [apiCall, fetchNodes, refreshProxyViews, showToast, t])

  const handleTestDelay = useCallback((nodeName) => {
    if (!status.running) return
    testDelay(clashApiBase, nodeName)
  }, [status.running, clashApiBase, testDelay])

  const handleTestSingleSite = useCallback((site) => {
    testSingleSite(site)
  }, [testSingleSite])

  const handleTestAllConnectivity = useCallback(() => {
    testAllConnectivity(CONNECTIVITY_SITES)
  }, [testAllConnectivity])

  const handleUpgradeClick = useCallback(async () => {
    if (upgrading) { upgrade.show(); return }
    if (!status.running) {
      showToast(t('toast.upgradeNeedRunning'), 'info')
      return
    }

    if (!versionInfo.has_update) {
      setCheckingVersion(true)
      try {
        const fresh = await fetchVersion()
        if (fresh?.has_update) {
          showToast(t('toast.updateFound', { version: fresh.latest }), 'success')
        } else {
          showToast(t('toast.upToDate'), 'info')
        }
      } finally {
        setCheckingVersion(false)
      }
      return
    }

    setUpgradeConfirm({ current: versionInfo.current, target: versionInfo.latest })
  }, [status.running, versionInfo, fetchVersion, showToast, t, upgrade, upgrading])

  const handleOpenDeleteNodeConfirm = useCallback((tag) => {
    openConfirm(t('confirm.deleteNodeTitle'), t('confirm.deleteNodeMessage', { tag }), () => handleDeleteNode(tag))
  }, [openConfirm, handleDeleteNode, t])

  const handleOpenDeleteSubConfirm = useCallback((url, label) => {
    openConfirm(t('confirm.deleteSubTitle'), t('confirm.deleteSubMessage', { label }), () => handleDeleteSubscription(url))
  }, [openConfirm, handleDeleteSubscription, t])

  const confirmUpgrade = async (proxy) => {
    setUpgradeConfirm(null)
    try { await upgrade.start(proxy) } catch (error) { showToast(error.message, 'error') }
  }
  const upgradeDialogs = (
    <>
      <UpgradeModal upgrade={upgrade} />
      <UpgradeConfirm
        open={Boolean(upgradeConfirm)}
        current={upgradeConfirm?.current}
        target={upgradeConfirm?.target}
        onCancel={() => setUpgradeConfirm(null)}
        onConfirm={confirmUpgrade}
      />
    </>
  )

  const authBar = (
    <TopBar
      status={status}
      loadingAction={loadingAction}
      versionInfo={versionInfo}
      upgrading={upgrading}
      checkingVersion={checkingVersion}
      onUpgradeClick={handleUpgradeClick}
      onChangePassword={openPassword}
      onSignOut={signOut}
      signingOut={signingOut}
      passwordRequired={passwordRequired}
    />
  )

  if (!firstLoadDone) {
    return <div className="shell">{authBar}{upgradeDialogs}<VpsModal vps={vps} /><VpsStatus vps={vps} /><div className="onboarding-loading">{t('app.loading')}</div>{authError && <p className="auth-inline-error" role="alert">{authError}</p>}</div>
  }

  if (needsOnboarding) {
    return (
      <div className="shell">{authBar}{upgradeDialogs}<VpsModal vps={vps} /><VpsStatus vps={vps} />
        <OnboardingScreen
          onAddSub={handleAddSubscription}
          loadingAction={loadingAction}
          onOpenAddNode={handleOpenAddNode}
        />
        {authError && <p className="auth-inline-error" role="alert">{authError}</p>}
        <ToastStack toasts={toasts} />
        <NodeModal
          open={showNodeModal}
          editing={editingNodeTag !== null}
          nodeType={nodeType}
          setNodeType={handleNodeTypeChange}
          form={nodeForm}
          setForm={setNodeForm}
          loading={loadingAction === 'addNode' || loadingAction === 'updateNode'}
          onClose={handleCloseNodeModal}
          onSubmit={handleSaveNode}
          onDeployVps={() => { setShowNodeModal(false); vps.setOpen(true) }}
        />
      </div>
    )
  }

  const displayedProxyMode = modeSetup || status.mode

  return (
    <div className="shell">{authBar}{upgradeDialogs}<VpsModal vps={vps} /><VpsStatus vps={vps} />
      <main className="workspace">
        <StatusCard 
          status={status} 
          traffic={traffic} 
          loadingAction={loadingAction} 
          onToggleService={handleToggleService} 
          onRetryNow={handleStartService}
          onRestart={() => performServiceAction('restart')}
          onSetMode={handleSetMode}
          onOpenConnections={() => setShowConnectionsModal(true)}
          onClearLeftoverRules={handleClearLeftoverRules}
          autostart={autostart}
          onToggleAutostart={toggleAutostart}
          showToast={showToast}
        />

        <div className="content-grid">
          <div className="left-column">
            <ProxyCard
              status={status}
              primaryGroup={displayedPrimaryGroup}
              primaryGroupName={displayedPrimaryGroupName}
              interactive={proxyInteractive}
              currentNodeMeta={currentNodeMeta}
              delays={delays}
              testingNodes={testingNodes}
              progress={progress}
              choosing={choosing}
              setupMessage={setupMessage}
              autoSwitchBusy={loadingAction === 'autoSwitch'}
              showToast={showToast}
              onTestDelay={handleTestDelay}
              onTestGroupDelays={testAll}
              onUseFastest={useFastest}
              onSwitchProxy={switchProxy}
              onToggleAutoSwitch={handleToggleAutoSwitch}
              onOpenAddNode={handleOpenAddNode}
            />
          </div>

          <div className="right-column">
            <ProcessProxyCard
              proxyMode={displayedProxyMode}
              modeSetup={modeSetup === 'process'}
              corePid={status.running ? status.pid : null}
              config={processProxy}
              loading={loadingAction === 'processProxy'}
              disabled={status.initializing || loadingAction === 'mode'}
              onSave={handleSaveProcessProxy}
              showToast={showToast}
            />

            <NodesCard 
              nodes={nodes} 
              onDeleteNode={handleOpenDeleteNodeConfirm} 
              onEditNode={handleOpenEditNode}
              onOpenAddNode={handleOpenAddNode}
            />

            <SubsCard
              subs={subs}
              loadingAction={loadingAction}
              onAddSub={handleAddSubscription}
              onDeleteSub={handleOpenDeleteSubConfirm}
              onReplaceSub={handleReplaceSubscription}
              onRefreshSubs={handleRefreshSubscriptions}
              isInitializing={status.initializing}
              running={status.running}
              subUpdate={status.sub_update}
              scheduleBusy={upgrading || vps.jobs.some((job) => job.active)}
              onScheduleChange={handleSubSchedule}
              subDirect={status.sub_direct}
              onDirectChange={handleSubDirect}
            />

            <PoolCard
              proxyMode={displayedProxyMode}
              config={pool}
              endpoints={poolEndpoints}
              loading={loadingAction === 'pool'}
              disabled={status.initializing || loadingAction === 'mode'}
              testingPort={testingPoolPort}
              onSave={handleSavePool}
              onTestEndpoint={testPoolEndpoint}
              showToast={showToast}
            />

            {displayedProxyMode !== 'pool' && (
              <ConnectivityCard
                connectivityResults={connectivityResults}
                testingConnectivity={testingConnectivity}
                currentTestingSite={currentTestingSite}
                status={status}
                onTestAll={handleTestAllConnectivity}
                onStopTest={stopConnectivity}
                onTestSingleSite={handleTestSingleSite}
              />
            )}
          </div>
        </div>
      </main>

      <ToastStack toasts={toasts} />

      <NodeModal 
        open={showNodeModal} 
        editing={editingNodeTag !== null}
        nodeType={nodeType} 
        setNodeType={handleNodeTypeChange}
        form={nodeForm} 
        setForm={setNodeForm} 
        loading={loadingAction === 'addNode' || loadingAction === 'updateNode'}
        onClose={handleCloseNodeModal}
        onSubmit={handleSaveNode}
          onDeployVps={() => { setShowNodeModal(false); vps.setOpen(true) }}
      />

      <ConnectionsModal
        open={showConnectionsModal}
        status={status}
        data={connectionsInfo}
        loading={connectionsLoading}
        error={connectionsError}
        onClose={() => setShowConnectionsModal(false)}
        onRefresh={fetchConnections}
        onCloseConnection={closeConnection}
        onCloseAllConnections={closeAllConnections}
        showToast={showToast}
      />

      <PoolTestResultModal
        result={poolTestResult}
        onClose={clearPoolTestResult}
      />

      <ConfirmModal
        open={confirmState.open}
        title={confirmState.title}
        message={confirmState.message}
        onCancel={closeConfirm}
        onConfirm={() => {
          const action = confirmState.onConfirm
          closeConfirm()
          action?.()
        }}
      />
    </div>
  )
}
