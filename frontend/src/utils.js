// Utility functions and constants

export const API_HEADERS = { 'Content-Type': 'application/json' }
export const POLL_INTERVAL = 3000

export class CoreUnresponsive extends Error {}

export async function fetchController(...args) {
  const response = await fetch(...args)
  if (response.status === 503) {
    const error = await response.clone().json().catch(() => null)
    if (error?.message === 'sing-box is not responding') throw new CoreUnresponsive(error.message)
  }
  return response
}

export function isLeftoverCoreError(leftoverCorePid, message) {
  return leftoverCorePid != null
    && typeof message === 'string'
    && ['NETWORK_RESOURCES_IN_USE', 'DNS_PORT_CONFLICT'].some((code) => message.includes(code))
}

export function hasNetworkConflictCode(message) {
  return typeof message === 'string'
    && ['ROUTING_IN_USE', 'NFT_TABLE_IN_USE', 'TUN_IN_USE', 'NETWORK_RESOURCES_IN_USE']
      .some((code) => message.includes(code))
}

export function hasOwnedRuleConflictCode(message) {
  return typeof message === 'string'
    && ['ROUTING_IN_USE', 'NFT_TABLE_IN_USE'].some((code) => message.includes(code))
}

export function serviceStarting(status, loadingAction) {
  return loadingAction === 'start' || loadingAction === 'restart'
    || status.core_restart?.state === 'restarting'
    || ['preparing', 'starting'].includes(status.runtime?.phase)
    || status.recovery?.state === 'starting'
}

export function serviceState(status, loadingAction) {
  if (status.core_restart?.state === 'restarting') return 'unresponsive'
  if (status.initializing || serviceStarting(status, loadingAction)) return 'initializing'
  if (status.core_unresponsive_secs != null) return 'unresponsive'
  if (status.running) {
    return ['down', 'all_down'].includes(status.node_health?.state) ? 'nodeDown' : 'running'
  }
  if (['waiting', 'gave_up'].includes(status.recovery?.state)) return 'interrupted'
  return 'stopped'
}

export const CONNECTIVITY_SITES = [
  { name: 'Google', url: 'https://www.google.com' },
  { name: 'GitHub', url: 'https://github.com' },
  { name: 'YouTube', url: 'https://www.youtube.com' },
  { name: 'Bilibili', url: 'https://www.bilibili.com' },
]

export const RESTORING_SUFFIX = '; the proxy is being restored automatically'

export function backendActionMessage(message, fallback, t, useFallback = false) {
  if (message?.endsWith(RESTORING_SUFFIX)) {
    return t('toast.proxyRestoringMessage', { message: fallback })
  }
  return useFallback ? fallback : message || fallback
}


export function shortenForeignText(value, maxLength = 48) {
  const text = String(value ?? '')
  const chars = Array.from(text)
  return chars.length > maxLength ? `${chars.slice(0, maxLength - 1).join('')}…` : text
}

export function subFailureText(failure, t) {
  const text = failureReason(failure, t)
  return failure?.direct
    ? text + t('subs.failureDirect', { reason: failureReason(failure.direct, t) }) : text
}

function failureReason(failure, t) {
  const kind = failure?.kind || 'unknown'
  const status = failure?.http_status ?? ''
  const node = failure?.node ? shortenForeignText(failure.node) : ''
  switch (kind) {
    case 'link_gone':
      return t(status ? 'subs.failureLinkGone' : 'subs.failureLinkGoneNoStatus', { status })
    case 'access_denied':
      return t(status ? 'subs.failureAccessDenied' : 'subs.failureAccessDeniedNoStatus', { status })
    case 'rate_limited':
      return t(status ? 'subs.failureRateLimited' : 'subs.failureRateLimitedNoStatus', { status })
    case 'provider_error':
      return t(status ? 'subs.failureProviderError' : 'subs.failureProviderErrorNoStatus', { status })
    case 'no_nodes':
      return t('subs.failureNoNodes')
    case 'dns':
      return node ? t('subs.failureDnsNode', { node }) : t('subs.failureDns')
    case 'certificate':
      return t('subs.failureCertificate')
    case 'connect':
      return node ? t('subs.failureConnectNode', { node }) : t('subs.failureConnect')
    case 'timeout':
      return node ? t('subs.failureTimeoutNode', { node }) : t('subs.failureTimeout')
    case 'node_dead':
      return t('subs.failureNodeDead', { node: node || t('subs.currentNodeFallback') })
    case 'no_network':
      return t('subs.failureNoNetwork')
    case 'local':
      return t('subs.failureLocal')
    default:
      return t('subs.failureUnknown')
  }
}

function sameFailure(failures) {
  if (!failures.length) return null
  const first = JSON.stringify(failures[0].failure || null)
  return failures.every((entry) => JSON.stringify(entry.failure || null) === first)
    ? failures[0].failure
    : null
}

export function selectionLostText(selection, t) {
  return selection ? t('subs.selectionLost', {
    previous: shortenForeignText(selection.previous),
    current: shortenForeignText(selection.current),
  }) : ''
}

export function refreshToast(data, t, retainedNodes = 0) {
  const failures = Array.isArray(data?.failed) ? data.failed : []
  let message
  if (failures.length === 0) {
    message = t('subs.refreshed')
    if (data?.nodes_changed === false) message += t('subs.refreshNoChangeSuffix')
  } else if (failures.length === 1) {
    message = subFailureText(failures[0].failure, t)
  } else {
    message = t('subs.refreshSeveralFailed', { total: data?.total ?? failures.length, count: failures.length })
    const shared = sameFailure(failures)
    if (shared) message += `${t('subs.sharedFailureSeparator')}${subFailureText(shared, t)}`
  }
  if (failures.length > 0 && retainedNodes > 0) message += t('subs.refreshRetainedSuffix')
  message += selectionLostText(data?.selection_lost, t)
  return {
    message,
    tone: failures.length === 0 ? 'success' : retainedNodes > 0 ? 'info' : 'error',
  }
}

export const EMPTY_NODE_FORM = {
  tag: '',
  server: '',
  server_port: 443,
  password: '',
  username: '',
  uuid: '',
  alter_id: 0,
  sni: '',
  cipher: '2022-blake3-aes-128-gcm',
  vmess_cipher: 'auto',
  skip_cert_verify: false,
  tls_enabled: true,
  transport_type: 'tcp',
  transport_path: '',
  transport_host: '',
  grpc_service_name: '',
  alpn: '',
  client_fingerprint: '',
  reality_public_key: '',
  reality_short_id: '',
  flow: '',
  packet_encoding: '',
  tuic_congestion_control: 'cubic',
  tuic_udp_relay_mode: 'native',
  tuic_zero_rtt: false,
  obfs_type: '',
  obfs_password: '',
}

export const NODE_TYPE_OPTIONS = [
  { value: 'hysteria2', label: 'Hysteria2' },
  { value: 'anytls', label: 'AnyTLS' },
  { value: 'ss', label: 'Shadowsocks' },
  { value: 'socks', label: 'SOCKS' },
  { value: 'http', label: 'HTTP' },
  { value: 'vmess', label: 'VMess' },
  { value: 'vless', label: 'VLESS' },
  { value: 'trojan', label: 'Trojan' },
  { value: 'tuic', label: 'TUIC' },
]

export const HYSTERIA2_OBFS_OPTIONS = [
  { value: '', label: '禁用混淆' },
  { value: 'salamander', label: 'Salamander' },
  { value: 'gecko', label: 'Gecko' },
]

export const CIPHER_OPTIONS = [
  '2022-blake3-aes-128-gcm',
  '2022-blake3-aes-256-gcm',
  '2022-blake3-chacha20-poly1305',
  'aes-128-gcm',
  'aes-256-gcm',
  'chacha20-ietf-poly1305',
]

export const VMESS_CIPHER_OPTIONS = ['auto', 'none', 'zero', 'aes-128-gcm', 'chacha20-poly1305']

export const TRANSPORT_OPTIONS = [
  { value: 'tcp', label: 'TCP' },
  { value: 'ws', label: 'WebSocket' },
  { value: 'http', label: 'HTTP' },
  { value: 'h2', label: 'HTTP/2' },
  { value: 'grpc', label: 'gRPC' },
]

export const CLIENT_FINGERPRINT_OPTIONS = [
  { value: '', label: '默认' },
  { value: 'chrome', label: 'Chrome' },
  { value: 'firefox', label: 'Firefox' },
  { value: 'edge', label: 'Edge' },
  { value: 'safari', label: 'Safari' },
  { value: 'ios', label: 'iOS' },
  { value: 'android', label: 'Android' },
  { value: 'random', label: 'Random' },
  { value: 'randomized', label: 'Randomized' },
]

export const PACKET_ENCODING_OPTIONS = [
  { value: '', label: '默认' },
  { value: 'xudp', label: 'xudp' },
  { value: 'packetaddr', label: 'packetaddr' },
]

export const TUIC_CONGESTION_OPTIONS = [
  { value: 'cubic', label: 'cubic' },
  { value: 'new_reno', label: 'new_reno' },
  { value: 'bbr', label: 'bbr' },
]

export const TUIC_UDP_RELAY_OPTIONS = [
  { value: 'native', label: 'native' },
  { value: 'quic', label: 'quic' },
]

export function nodeTypeDefaults(type) {
  return {
    server_port: type === 'socks' ? 1080 : type === 'http' ? 8080 : 443,
    tls_enabled: !['ss', 'vmess'].includes(type),
    cipher: '2022-blake3-aes-128-gcm',
    vmess_cipher: 'auto',
    sni: '',
    skip_cert_verify: false,
    transport_type: 'tcp',
    transport_path: '',
    transport_host: '',
    grpc_service_name: '',
    alpn: '',
    client_fingerprint: '',
    reality_public_key: '',
    reality_short_id: '',
    flow: '',
    packet_encoding: '',
    tuic_congestion_control: 'cubic',
    tuic_udp_relay_mode: 'native',
    tuic_zero_rtt: false,
    obfs_type: '',
    obfs_password: '',
  }
}

function asRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : {}
}

function stringValue(value, fallback = '') {
  return typeof value === 'string' ? value : fallback
}

export function manualNodeToForm(node) {
  const outbound = asRecord(node?.outbound)
  const storedType = stringValue(outbound.type, stringValue(node?.node_type, 'hysteria2')).toLowerCase()
  const normalizedType = storedType === 'shadowsocks' ? 'ss' : storedType
  const nodeType = NODE_TYPE_OPTIONS.some((option) => option.value === normalizedType)
    ? normalizedType
    : 'hysteria2'
  const defaults = { ...EMPTY_NODE_FORM, ...nodeTypeDefaults(nodeType) }
  const tls = asRecord(outbound.tls)
  const utls = asRecord(tls.utls)
  const reality = asRecord(tls.reality)
  const transport = asRecord(outbound.transport)
  const transportHeaders = asRecord(transport.headers)
  const obfs = asRecord(outbound.obfs)
  const storedTransportType = stringValue(transport.type).toLowerCase()
  const transportType = ['ws', 'grpc', 'http'].includes(storedTransportType)
    ? storedTransportType
    : 'tcp'
  const httpHost = Array.isArray(transport.host) ? transport.host[0] : transport.host
  const storedPort = Number(outbound.server_port ?? node?.server_port)
  const storedAlterId = Number(outbound.alter_id)
  const alpn = Array.isArray(tls.alpn)
    ? tls.alpn.filter((value) => typeof value === 'string').join(', ')
    : stringValue(tls.alpn)

  return {
    nodeType,
    form: {
      ...defaults,
      tag: stringValue(outbound.tag, stringValue(node?.tag)),
      server: stringValue(outbound.server, stringValue(node?.server)),
      server_port: Number.isInteger(storedPort) && storedPort > 0 ? storedPort : defaults.server_port,
      username: stringValue(outbound.username),
      password: stringValue(outbound.password),
      uuid: stringValue(outbound.uuid),
      alter_id: Number.isInteger(storedAlterId) && storedAlterId >= 0 ? storedAlterId : 0,
      sni: stringValue(tls.server_name),
      cipher: nodeType === 'ss' ? stringValue(outbound.method, defaults.cipher) : defaults.cipher,
      vmess_cipher: nodeType === 'vmess' ? stringValue(outbound.security, 'auto') : defaults.vmess_cipher,
      skip_cert_verify: tls.insecure === true,
      tls_enabled: ['vmess', 'vless'].includes(nodeType) ? tls.enabled === true : defaults.tls_enabled,
      transport_type: transportType,
      transport_path: stringValue(transport.path),
      transport_host: transportType === 'ws'
        ? stringValue(transportHeaders.Host, stringValue(transportHeaders.host))
        : stringValue(httpHost),
      grpc_service_name: stringValue(transport.service_name),
      alpn,
      client_fingerprint: stringValue(utls.fingerprint),
      reality_public_key: stringValue(reality.public_key),
      reality_short_id: stringValue(reality.short_id),
      flow: stringValue(outbound.flow),
      packet_encoding: stringValue(outbound.packet_encoding),
      tuic_congestion_control: stringValue(outbound.congestion_control, defaults.tuic_congestion_control),
      tuic_udp_relay_mode: stringValue(outbound.udp_relay_mode, defaults.tuic_udp_relay_mode),
      tuic_zero_rtt: outbound.zero_rtt_handshake === true,
      obfs_type: stringValue(obfs.type),
      obfs_password: stringValue(obfs.password),
    },
  }
}

export function classNames(...items) {
  return items.filter(Boolean).join(' ')
}

export function formatUptime(seconds) {
  if (!seconds) return '--'
  const hrs = Math.floor(seconds / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  const secs = Math.floor(seconds % 60)
  if (hrs > 0) return `${hrs}h ${mins}m`
  if (mins > 0) return `${mins}m ${secs}s`
  return `${secs}s`
}

export function formatSpeed(bytes) {
  if (!bytes) return '0 B/s'
  const units = ['B/s', 'KB/s', 'MB/s', 'GB/s']
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = bytes / 1024 ** index
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[index]}`
}

export function formatBytes(bytes) {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const index = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const value = bytes / 1024 ** index
  return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[index]}`
}

export function getDelayTone(delay) {
  if (delay === undefined || delay === null) return 'neutral'
  if (delay < 0) return 'timeout'
  if (delay < 80) return 'fast'
  if (delay < 180) return 'medium'
  return 'slow'
}

export function formatDelay(delay, timeoutLabel = '超时') {
  if (delay === undefined || delay === null) return '--'
  if (delay < 0) return timeoutLabel
  return `${delay} ms`
}

export function protocolLabel(type) {
  const map = {
    hysteria2: 'hysteria2',
    anytls: 'anytls',
    vmess: 'vmess',
    vless: 'vless',
    trojan: 'trojan',
    tuic: 'tuic',
    shadowsocks: 'shadowsocks',
    ss: 'shadowsocks',
    socks: 'SOCKS',
    http: 'HTTP',
  }
  return map[type] || type || 'unknown'
}

export function maskSubscription(url) {
  try {
    const parsed = new URL(url)
    const compactPath = parsed.pathname.length > 12 ? `...${parsed.pathname.slice(-8)}` : parsed.pathname
    return shortenForeignText(`${parsed.hostname}${compactPath || ''}`)
  } catch {
    return shortenForeignText(url, 28)
  }
}

// Validation functions
export function translateError(t, error) {
  if (!error) return null
  if (typeof error === 'string') return t(error)
  const vars = error.vars
    ? Object.fromEntries(
      Object.entries(error.vars).map(([name, value]) => [
        name,
        typeof value === 'string' && value.includes('.') ? t(value) : value,
      ])
    )
    : undefined
  return t(error.key, vars)
}

export function validateSubscriptionUrl(url) {
  if (!url || !url.trim()) return 'validation.subEmpty'
  if (url.length > 4096) return 'validation.subTooLong'
  try {
    const parsed = new URL(url)
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return 'validation.subProtocol'
    }
    if (!parsed.hostname) return 'validation.subHost'
  } catch {
    return 'validation.subInvalid'
  }
  return null
}

export function validateNodeTag(tag) {
  if (!tag || !tag.trim()) return 'validation.tagEmpty'
  if (Array.from(tag).length > 64) return 'validation.tagTooLong'
  if (!/^[\p{L}\p{N}\-_\s]+$/u.test(tag)) return 'validation.tagCharset'
  return null
}

export function validateServer(server) {
  if (!server || !server.trim()) return 'validation.serverEmpty'
  if (server.length > 253) return 'validation.serverTooLong'

  // 检查是否为有效的 IP 地址
  const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/
  const ipv6Regex = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/
  if (ipv4Regex.test(server) || ipv6Regex.test(server)) {
    return null
  }

  // 处理 FQDN 末尾的点号
  const trimmed = server.replace(/\.$/, '')

  // 域名验证
  if (!trimmed.includes('.')) {
    return 'validation.domainDot'
  }

  const parts = trimmed.split('.')
  for (const part of parts) {
    if (!part) return 'validation.domainPartEmpty'
    if (part.length > 63) return 'validation.domainPartTooLong'
    if (part.startsWith('-') || part.endsWith('-')) return 'validation.domainHyphen'
    if (!/^[a-zA-Z0-9-]+$/.test(part)) return 'validation.domainCharset'
  }

  return null
}

export function validatePort(port) {
  const num = Number(port)
  if (!Number.isInteger(num) || num <= 0) return 'validation.portInteger'
  if (num > 65535) return 'validation.portRange'
  return null
}

export function validatePassword(password) {
  if (!password || !password.trim()) return 'validation.passwordEmpty'
  if (password.length < 8) return 'validation.passwordShort'
  if (password.length > 256) return 'validation.passwordLong'
  return null
}

export function validateOptionalCredential(value, labelKey) {
  if (!value) return null
  if (value.length > 256) return { key: 'validation.credentialLong', vars: { label: labelKey } }
  return null
}

export function validateUuid(uuid) {
  if (!uuid || !uuid.trim()) return 'validation.uuidEmpty'
  if (!/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(uuid.trim())) {
    return 'validation.uuidInvalid'
  }
  return null
}

export function validateTransport(type, path, host, serviceName) {
  if (!['tcp', 'ws', 'http', 'h2', 'grpc'].includes(type)) return 'validation.transportType'
  if (['ws', 'http', 'h2'].includes(type)) {
    if (path?.trim() && !path.trim().startsWith('/')) return 'validation.transportPath'
    if (host?.trim() && /\s/.test(host.trim())) return 'validation.transportHost'
  }
  if (type === 'grpc' && serviceName?.length > 256) return 'validation.grpcNameLong'
  return null
}

export function buildTransportPayload(form) {
  const payload = { transport_type: form.transport_type }

  if (['ws', 'http', 'h2'].includes(form.transport_type)) {
    if (form.transport_path?.trim()) payload.transport_path = form.transport_path.trim()
    if (form.transport_host?.trim()) payload.transport_host = form.transport_host.trim()
  }

  if (form.transport_type === 'grpc' && form.grpc_service_name?.trim()) {
    payload.grpc_service_name = form.grpc_service_name.trim()
  }

  return payload
}

export function validateVlessFlow(flow) {
  if (!flow) return null
  if (flow !== 'xtls-rprx-vision') return 'validation.vlessFlow'
  return null
}

export function validateHysteria2Obfs(type, password) {
  if (!type) {
    if (password?.trim()) return 'validation.obfsNeedType'
    return null
  }
  if (!['salamander', 'gecko'].includes(type)) return 'validation.obfsType'
  if (!password || !password.trim()) return 'validation.obfsPasswordEmpty'
  if (password.length > 256) return 'validation.obfsPasswordLong'
  return null
}
