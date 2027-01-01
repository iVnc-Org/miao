import { describe, expect, it } from 'vitest'
import {
  formatBytes,
  formatDelay,
  formatSpeed,
  formatUptime,
  maskSubscription,
  manualNodeToForm,
  nodeTypeDefaults,
  protocolLabel,
  translateError,
  validateHysteria2Obfs,
  validateNodeTag,
  validatePassword,
  validatePort,
  validateServer,
  validateSubscriptionUrl,
  validateTransport,
  validateUuid,
  validateVlessFlow,
  buildTransportPayload,
  backendActionMessage,
  serviceState,
} from './utils.js'
import { translate } from './i18n.jsx'

it.each([
  ['initializing', { initializing: true, running: true }],
  ['initializing', { runtime: { phase: 'preparing' } }],
  ['initializing', { runtime: { phase: 'starting' } }],
  ['initializing', { recovery: { state: 'starting' } }],
  ['initializing', {}, 'start'],
  ['initializing', { running: true }, 'restart'],
  ['unresponsive', { running: true, core_unresponsive_secs: 0, node_health: { state: 'down' } }],
  ['nodeDown', { running: true, node_health: { state: 'down' } }],
  ['nodeDown', { running: true, node_health: { state: 'all_down' } }],
  ['running', { running: true, node_health: { state: 'switched' } }],
  ['running', { running: true, recovery: { state: 'waiting' } }],
  ['interrupted', { recovery: { state: 'waiting' } }],
  ['interrupted', { recovery: { state: 'gave_up' } }],
  ['stopped', { running: false, node_health: { state: 'down' } }],
])('reports %s for %j', (state, status, action) => {
  expect(serviceState(status, action)).toBe(state)
})

describe('formatters', () => {
  it('formats uptime and throughput values', () => {
    expect(formatUptime(0)).toBe('--')
    expect(formatUptime(65)).toBe('1m 5s')
    expect(formatSpeed(1536)).toBe('1.5 KB/s')
    expect(formatBytes(1048576)).toBe('1.0 MB')
    expect(formatDelay(-1)).toBe('超时')
  })

  it('normalizes protocol labels and subscription display text', () => {
    expect(protocolLabel('ss')).toBe('shadowsocks')
    expect(protocolLabel('vmess')).toBe('vmess')
    expect(protocolLabel('vless')).toBe('vless')
    expect(protocolLabel('trojan')).toBe('trojan')
    expect(protocolLabel('tuic')).toBe('tuic')
    expect(protocolLabel('hysteria2')).toBe('hysteria2')
    expect(maskSubscription('https://example.com/path/to/token123456')).toBe('example.com...en123456')
  })
})

describe('validation', () => {
  it('accepts valid subscription URLs and node fields', () => {
    expect(validateSubscriptionUrl('https://example.com/sub?token=abc')).toBeNull()
    expect(validateNodeTag('香港节点 01')).toBeNull()
    expect(validateServer('node.example.com')).toBeNull()
    expect(validatePort(443)).toBeNull()
    expect(validatePassword('password123')).toBeNull()
    expect(validateUuid('123e4567-e89b-12d3-a456-426614174000')).toBeNull()
    expect(validateTransport('ws', '/path', 'example.com', '')).toBeNull()
    expect(validateVlessFlow('xtls-rprx-vision')).toBeNull()
    expect(validateHysteria2Obfs('salamander', 'obfs-secret')).toBeNull()
  })

  it('rejects invalid subscription URLs and node fields', () => {
    expect(validateSubscriptionUrl('ftp://example.com/sub')).toBe('validation.subProtocol')
    expect(validateNodeTag('bad/tag')).toBe('validation.tagCharset')
    expect(validateServer('localhost')).toBe('validation.domainDot')
    expect(validatePort(70000)).toBe('validation.portRange')
    expect(validatePassword('short')).toBe('validation.passwordShort')
    expect(validateUuid('not-a-uuid')).toBe('validation.uuidInvalid')
    expect(validateTransport('xhttp', '', '', '')).toBe('validation.transportType')
    expect(validateTransport('ws', 'path', '', '')).toBe('validation.transportPath')
    expect(validateTransport('grpc', 'path', 'bad host', 'service')).toBeNull()
    expect(validateVlessFlow('bad-flow')).toBe('validation.vlessFlow')
    expect(validateHysteria2Obfs('', 'secret')).toBe('validation.obfsNeedType')
  })

  it('translates validation keys for the active locale', () => {
    const t = (key, vars) => translate('en', key, vars)
    expect(translateError(t, 'validation.subProtocol')).toBe('Subscription URL must use HTTP or HTTPS')
    expect(translateError(t, { key: 'validation.credentialLong', vars: { label: 'fields.username' } }))
      .toBe('Username is too long (256 characters max)')
  })
})


describe('backend action messages', () => {
  const zh = (key, vars) => translate('zh', key, vars)
  const en = (key, vars) => translate('en', key, vars)
  const suffix = '; the proxy is being restored automatically'

  it('joins a restoring suffix through the translation in both languages', () => {
    expect(backendActionMessage(`Node added${suffix}`, '节点已添加', zh, true))
      .toBe('节点已添加，代理正在自动恢复')
    expect(backendActionMessage(`Node added${suffix}`, 'Node added', en, true))
      .toBe('Node added; the proxy is being restored automatically')
  })

  it('passes messages through or uses the fallback according to useFallback', () => {
    expect(backendActionMessage('Node added and sing-box restarted', '节点已添加', zh, false))
      .toBe('Node added and sing-box restarted')
    expect(backendActionMessage('Node added and sing-box restarted', '节点已添加', zh, true))
      .toBe('节点已添加')
    expect(backendActionMessage(null, '节点已添加', zh, false)).toBe('节点已添加')
    expect(backendActionMessage(undefined, 'Node added', en, true)).toBe('Node added')
  })

  it('passes the Chinese refresh answer through unchanged', () => {
    expect(backendActionMessage('订阅已刷新，代理正在自动恢复', '订阅已刷新', zh, false))
      .toBe('订阅已刷新，代理正在自动恢复')
  })
})

describe('payload helpers', () => {
  it('uses protocol-specific ports for fresh manual node forms', () => {
    expect(nodeTypeDefaults('socks').server_port).toBe(1080)
    expect(nodeTypeDefaults('http').server_port).toBe(8080)
    expect(nodeTypeDefaults('vless').server_port).toBe(443)
  })

  it('restores a VLESS manual node with TLS, Reality, and WebSocket fields', () => {
    const { nodeType, form } = manualNodeToForm({
      tag: 'edge',
      node_type: 'vless',
      outbound: {
        type: 'vless',
        tag: 'edge',
        server: 'edge.example.com',
        server_port: 8443,
        uuid: '123e4567-e89b-12d3-a456-426614174000',
        flow: 'xtls-rprx-vision',
        packet_encoding: 'xudp',
        tls: {
          enabled: true,
          server_name: 'origin.example.com',
          insecure: true,
          alpn: ['h2', 'http/1.1'],
          utls: { enabled: true, fingerprint: 'chrome' },
          reality: { enabled: true, public_key: 'public-key', short_id: 'abcd' },
        },
        transport: {
          type: 'ws',
          path: '/socket',
          headers: { Host: 'cdn.example.com' },
        },
      },
    })

    expect(nodeType).toBe('vless')
    expect(form).toMatchObject({
      tag: 'edge',
      server: 'edge.example.com',
      server_port: 8443,
      uuid: '123e4567-e89b-12d3-a456-426614174000',
      flow: 'xtls-rprx-vision',
      packet_encoding: 'xudp',
      tls_enabled: true,
      sni: 'origin.example.com',
      skip_cert_verify: true,
      alpn: 'h2, http/1.1',
      client_fingerprint: 'chrome',
      reality_public_key: 'public-key',
      reality_short_id: 'abcd',
      transport_type: 'ws',
      transport_path: '/socket',
      transport_host: 'cdn.example.com',
    })
  })

  it('restores protocol-specific Shadowsocks and VMess fields', () => {
    const shadowsocks = manualNodeToForm({
      outbound: {
        type: 'shadowsocks',
        tag: 'ss-node',
        server: 'ss.example.com',
        server_port: 8388,
        method: 'aes-256-gcm',
        password: 'password123',
      },
    })
    const vmess = manualNodeToForm({
      outbound: {
        type: 'vmess',
        tag: 'vmess-node',
        server: 'vmess.example.com',
        server_port: 443,
        uuid: '123e4567-e89b-12d3-a456-426614174000',
        security: 'none',
        alter_id: 4,
        transport: { type: 'grpc', service_name: 'proxy-service' },
      },
    })

    expect(shadowsocks.nodeType).toBe('ss')
    expect(shadowsocks.form).toMatchObject({ cipher: 'aes-256-gcm', password: 'password123' })
    expect(vmess.nodeType).toBe('vmess')
    expect(vmess.form).toMatchObject({
      vmess_cipher: 'none',
      alter_id: 4,
      tls_enabled: false,
      transport_type: 'grpc',
      grpc_service_name: 'proxy-service',
    })
  })

  it('drops stale transport fields for the selected transport type', () => {
    expect(buildTransportPayload({
      transport_type: 'grpc',
      transport_path: 'path',
      transport_host: 'bad host',
      grpc_service_name: ' service ',
    })).toEqual({
      transport_type: 'grpc',
      grpc_service_name: 'service',
    })

    expect(buildTransportPayload({
      transport_type: 'tcp',
      transport_path: '/ws',
      transport_host: 'example.com',
      grpc_service_name: 'service',
    })).toEqual({
      transport_type: 'tcp',
    })
  })

  it('keeps path transport fields and drops gRPC service name', () => {
    expect(buildTransportPayload({
      transport_type: 'ws',
      transport_path: ' /ws ',
      transport_host: ' cdn.example.com ',
      grpc_service_name: 'service',
    })).toEqual({
      transport_type: 'ws',
      transport_path: '/ws',
      transport_host: 'cdn.example.com',
    })
  })
})
