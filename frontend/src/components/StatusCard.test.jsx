import { useEffect } from 'react'
import { useApi, useAutostart } from '../hooks/useApi.js'
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { StatusCard } from './StatusCard.jsx'
import { LOCALE_STORAGE_KEY, PrefsProvider } from '../i18n.jsx'

const props = {
  status: { running: false, initializing: false, mode: 'global', tun: { routing: 'auto' } },
  traffic: { up: 0, down: 0 }, loadingAction: '',
  onToggleService: vi.fn(), onSetMode: vi.fn(), onOpenConnections: vi.fn(),
}

it('automatically configures routing without a selector and retains read-only diagnostics', () => {
  render(<StatusCard {...props} status={{ ...props.status, running: true, runtime: { phase: 'ready', routing: { effective: 'policy_route', reason: '内核不支持 nftables，已自动适配' }, dns: { phase: 'active', message: 'dnsmasq 公网查询已自动接入代理 DNS' } } }} />)
  expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
  expect(screen.getByRole('status')).toHaveTextContent('流量接管：已自动配置')
  const details = screen.getByText('网络诊断').closest('details')
  expect(details).not.toHaveAttribute('open')
  fireEvent.click(screen.getByText('网络诊断'))
  expect(screen.getByText('当前：策略路由接管')).toBeInTheDocument()
  expect(screen.getByText('内核不支持 nftables，已自动适配')).toBeInTheDocument()
  expect(screen.getByText('DNS：dnsmasq 公网查询已自动接入代理 DNS')).toBeInTheDocument()
})

it('keeps cancellation available while preparation is pending', () => {
  render(<StatusCard {...props} loadingAction="start" status={{ ...props.status, initializing: true, runtime: { phase: 'preparing' } }} />)
  expect(screen.getByRole('status')).toHaveTextContent('正在检测并配置系统网络')
  const cancel = screen.getByRole('button', { name: '取消启动' })
  expect(cancel).toBeEnabled()
  fireEvent.click(cancel)
  expect(props.onToggleService).toHaveBeenCalled()
})

it('does not show TUN controls for a proxy pool', () => {
  render(<StatusCard {...props} status={{ ...props.status, mode: 'pool' }} />)
  expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
  expect(screen.queryByRole('status')).not.toBeInTheDocument()
})

it('does not show stale runtime routing as active after stopping', () => {
  render(<StatusCard {...props} status={{ ...props.status, runtime: { phase: 'stopped', routing: { effective: 'nftables' } } }} />)
  expect(screen.getByRole('status')).toHaveTextContent('启动时自动适配系统网络')
  expect(screen.queryByText('网络诊断')).not.toBeInTheDocument()
})

it('shows recovery waiting as an interruption with countdown, reason, memory note and retry', () => {
  const onRetryNow = vi.fn()
  render(<StatusCard {...props} onRetryNow={onRetryNow} status={{
    ...props.status,
    runtime: { phase: 'failed', error: 'CORE_EXITED: signal 9 (SIGKILL): out of memory' },
    recovery: {
      state: 'waiting', attempt: 3, max_attempts: 10, next_attempt_secs: 27,
      signal: 9, exits: 2, last_exit_secs: 12,
      last_error: 'CORE_EXITED: signal 9 (SIGKILL): out of memory', unrecorded: false,
    },
  }} />)
  expect(screen.getByText('Sing-box 已中断')).toBeInTheDocument()
  expect(screen.getByText('27 秒后自动重启（第 3/10 次）')).toBeInTheDocument()
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent('核心意外停止，代理暂时中断。')
  expect(alert).toHaveTextContent('当前流量不经过代理，直接连接网络。')
  expect(alert).toHaveTextContent('核心被系统强制结束，常见原因是内存不足。')
  const reason = alert.querySelector('.recovery-reason')
  expect(reason).toHaveTextContent('原因：CORE_EXITED: signal 9 (SIGKILL): out of memory')
  expect(screen.getByRole('button', { name: '停止服务' })).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: '立即重试' }))
  expect(onRetryNow).toHaveBeenCalled()
})

it('rounds waits of one minute or more up to whole minutes', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    recovery: {
      state: 'waiting', attempt: 2, max_attempts: 10, next_attempt_secs: 1799,
      signal: null, exits: 1, last_exit_secs: 3, last_error: null, unrecorded: false,
    },
  }} />)
  expect(screen.getByText('30 分钟后自动重启（第 2/10 次）')).toBeInTheDocument()
})

it('uses start-failure copy when no ready core has exited', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'failed', error: 'READY_TIMEOUT: core data plane did not become ready' },
    recovery: {
      state: 'waiting', attempt: 1, max_attempts: 10, next_attempt_secs: 2,
      signal: null, exits: 0, last_exit_secs: null,
      last_error: 'READY_TIMEOUT: core data plane did not become ready', unrecorded: false,
    },
  }} />)
  expect(screen.getByRole('alert')).toHaveTextContent('核心启动失败，代理没有运行。')
  expect(screen.getByRole('alert')).not.toHaveTextContent('核心意外停止')
})

it('shows the memory sentence only when the current reason is signal 9', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'failed' },
    recovery: {
      state: 'waiting', attempt: 2, max_attempts: 10, next_attempt_secs: 5,
      signal: 9, exits: 1, last_exit_secs: 3,
      last_error: 'CORE_EXITED: code 1: bad config', unrecorded: false,
    },
  }} />)
  expect(screen.getByRole('alert')).not.toHaveTextContent('内存不足')
})

it('uses the pool sentence and does not duplicate the recovery reason', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    mode: 'pool',
    runtime: { phase: 'failed', error: 'CORE_EXITED: code 1: bad config' },
    recovery: {
      state: 'waiting', attempt: 1, max_attempts: 10, next_attempt_secs: 2,
      signal: null, exits: 1, last_exit_secs: 3,
      last_error: 'CORE_EXITED: code 1: bad config', unrecorded: false,
    },
  }} />)
  expect(screen.getAllByRole('alert')).toHaveLength(1)
  expect(screen.getByRole('alert')).toHaveTextContent('代理端口暂时不可用。')
})

it('shows the supervisor attempt number while starting', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'starting' },
    recovery: {
      state: 'starting', attempt: 4, max_attempts: 10, next_attempt_secs: null,
      signal: null, exits: 1, last_exit_secs: 30, last_error: null, unrecorded: false,
    },
  }} />)
  expect(screen.getByText('正在准备配置并启动服务…（第 4/10 次）')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '取消启动' })).toBeInTheDocument()
})

it('shows gave-up guidance and makes the main button start the service', () => {
  render(<StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'failed' },
    recovery: {
      state: 'gave_up', attempt: 10, max_attempts: 10, next_attempt_secs: null,
      signal: null, exits: 1, last_exit_secs: 300, last_error: 'CORE_EXITED: code 1: bad config', unrecorded: false,
    },
  }} />)
  expect(screen.getByText('Sing-box 已中断')).toBeInTheDocument()
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent('已自动重启 10 次仍未恢复，不再重试。')
  expect(alert).toHaveTextContent('处理后请点“启动服务”。')
  const reason = alert.querySelector('.recovery-reason')
  const action = screen.getByText('处理后请点“启动服务”。')
  expect(reason.compareDocumentPosition(action) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  expect(screen.getByRole('button', { name: '启动服务' })).toBeInTheDocument()
})

it('shows quiet recovery and unrecorded notes without breaking when recovery is absent', () => {
  const { unmount } = render(<StatusCard {...props} status={{
    ...props.status,
    running: true,
    runtime: { phase: 'ready' },
    recovery: {
      state: 'idle', attempt: 0, max_attempts: 10, next_attempt_secs: null,
      signal: 9, exits: 2, last_exit_secs: 340, last_error: null, unrecorded: true,
    },
  }} />)
  expect(screen.getByText('核心曾意外停止 2 次，最近一次在 5m 40s 前，已自动恢复。')).toBeInTheDocument()
  expect(screen.getByText('旧版本没有正确记录代理是否应当开启，升级后保持关闭；需要时请点“启动服务”。')).toBeInTheDocument()
  unmount()
  expect(() => render(<StatusCard {...props} />)).not.toThrow()
})

it('renders recovery copy in English', () => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
  render(<PrefsProvider><StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'failed' },
    recovery: {
      state: 'waiting', attempt: 2, max_attempts: 10, next_attempt_secs: 5,
      signal: null, exits: 1, last_exit_secs: 3, last_error: 'CORE_EXITED: code 1: bad config', unrecorded: false,
    },
  }} /></PrefsProvider>)
  expect(screen.getByText('Sing-box interrupted')).toBeInTheDocument()
  expect(screen.getByText('Automatic restart in 5 s (attempt 2/10)')).toBeInTheDocument()
  expect(screen.getByText('Reason: CORE_EXITED: code 1: bad config')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Retry now' })).toBeInTheDocument()
  window.localStorage.removeItem(LOCALE_STORAGE_KEY)
})

const autostart = {
  supported: true,
  init: 'systemd',
  state: 'off',
  running_as_service: false,
  writable_by_others: false,
  file: '/etc/systemd/system/miao.service',
  reason: null,
}

it('puts the boot switch below the controls and keeps it busy until the change finishes', async () => {
  let finish
  const onToggleAutostart = vi.fn(() => new Promise((resolve) => { finish = resolve }))
  const card = (state) => <StatusCard {...props} autostart={{ ...autostart, state }} onToggleAutostart={onToggleAutostart} />
  const { container, rerender } = render(card('off'))
  const toggle = screen.getByRole('switch', { name: '开机自动启动' })
  const row = container.querySelector('.status-card-body + .auto-switch-row')
  expect(row).toContainElement(toggle)
  expect(toggle).toHaveAccessibleDescription('机器重启后自动打开 Miao 面板，并恢复代理上次的运行或停止状态。')
  expect(toggle).not.toBeChecked()
  expect(toggle).toBeEnabled()
  fireEvent.click(toggle)
  expect(onToggleAutostart).toHaveBeenCalledWith(true)
  expect(toggle).toBeDisabled()
  expect(toggle).toHaveAttribute('aria-busy', 'true')
  expect(row.querySelector('.spin')).toBeInTheDocument()
  await act(async () => finish())
  rerender(card('on'))
  expect(toggle).toBeEnabled()
  expect(toggle).toBeChecked()
  expect(toggle).toHaveAccessibleDescription('下次开机生效，本次运行不受影响。')
  expect(row.querySelector('.spin')).not.toBeInTheDocument()
  fireEvent.click(toggle)
  expect(onToggleAutostart).toHaveBeenLastCalledWith(false)
  await act(async () => finish())
  rerender(card('off'))
  expect(toggle).toHaveAccessibleDescription('正在运行的 Miao 会继续运行。')
})

it.each(['on', 'other_program'])('can turn off %s even with an external startup entry', async (state) => {
  const onToggleAutostart = vi.fn().mockResolvedValue()
  render(<StatusCard {...props} autostart={{
    ...autostart, state, running_as_service: true, writable_by_others: true,
    reason: { code: 'AUTOSTART_EXTERNAL_START', message: '/etc/rc.local' },
  }} onToggleAutostart={onToggleAutostart} />)
  const toggle = screen.getByRole('switch')
  expect(toggle).toBeChecked()
  expect(toggle).toBeEnabled()
  if (state === 'on') {
    expect(screen.getByText(/\/usr\/local\/bin/)).toBeInTheDocument()
  } else {
    expect(toggle).toHaveAccessibleDescription(/另一个 Miao/)
  }
  await act(async () => fireEvent.click(toggle))
  expect(onToggleAutostart).toHaveBeenCalledWith(false)
})

it.each([
  ['AUTOSTART_UNSUPPORTED_INIT', false, /OpenRC/],
  ['AUTOSTART_VOLATILE_BINARY', true, /二进制文件位于/],
  ['AUTOSTART_BINARY_REPLACED', true, /请先重启 Miao/],
  ['AUTOSTART_INIT_CHECK_FAILED', true, /无法检查系统服务状态/],
  ['NEW_CODE', true, /backend/],
])('disables off with reason %s', (code, supported, help) => {
  render(<StatusCard {...props} autostart={{ ...autostart, supported, reason: { code, message: 'backend' } }} />)
  expect(screen.getByRole('switch')).toBeDisabled()
  expect(screen.getByRole('switch')).toHaveAccessibleDescription(help)
})

it.each(['zh', 'en'])('explains a volatile config path in %s', (locale) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const reason = { code: 'AUTOSTART_VOLATILE_CONFIG', message: 'backend' }
  render(<PrefsProvider><StatusCard {...props} autostart={{ ...autostart, reason }} /></PrefsProvider>)
  const toggle = screen.getByRole('switch')
  expect(toggle).toBeDisabled()
  expect(toggle).toHaveAccessibleDescription(locale === 'zh' ? /配置文件.*持久位置/ : /configuration file.*persistent storage/)
})

it('hides the switch for an embedded panel', () => {
  render(<StatusCard {...props} autostart={{ ...autostart, supported: false, reason: { code: 'AUTOSTART_EMBEDDED' } }} />)
  expect(screen.queryByRole('switch')).not.toBeInTheDocument()
})

it.each(['zh', 'en'])('names conflicting files in %s and offers a remedy', (locale) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const file = '/etc/systemd/system/custom.service'
  const card = (state, code) => (
    <PrefsProvider>
      <StatusCard {...props} autostart={{ ...autostart, state, file, reason: { code } }} />
    </PrefsProvider>
  )
  const { rerender } = render(card('external', 'AUTOSTART_EXTERNAL_START'))
  const toggle = screen.getByRole('switch', { name: locale === 'zh' ? '开机自动启动' : 'Start at boot' })
  expect(toggle).toBeDisabled()
  expect(toggle).toHaveAccessibleDescription(locale === 'zh' ? /开机时启动/ : /at boot/)
  expect(toggle).toHaveAccessibleDescription(/custom\.service/)
  for (const [state, code] of [
    ['foreign', 'AUTOSTART_FOREIGN_FILE'],
    ['foreign', 'AUTOSTART_LOADED_ELSEWHERE'],
    ['modified', 'AUTOSTART_MODIFIED_FILE'],
  ]) {
    rerender(card(state, code))
    expect(toggle).toBeDisabled()
    expect(toggle).not.toBeChecked()
    expect(toggle).toHaveAccessibleDescription(/custom\.service/)
    expect(toggle).toHaveAccessibleDescription(locale === 'zh' ? /移除或重命名/ : /Remove or rename/)
  }
})

it('reloads the actual state after a 409 and translates the refusal using the new file', async () => {
  const showToast = vi.fn()
  const reason = { code: 'AUTOSTART_LOADED_ELSEWHERE', message: 'backend' }
  const file = '/run/systemd/system/miao.service'
  const fetch = vi.fn()
    .mockResolvedValueOnce({ ok: true, json: async () => ({ success: true, data: autostart }) })
    .mockResolvedValueOnce({ ok: false, status: 409, json: async () => ({ success: false, data: reason }) })
    .mockResolvedValueOnce({ ok: true, json: async () => ({
      success: true, data: { ...autostart, state: 'foreign', file, reason },
    }) })
  vi.stubGlobal('fetch', fetch)
  function ConnectedCard() {
    const { apiCall } = useApi({ setLoadingAction: vi.fn() })
    const { autostart, fetchAutostart, toggleAutostart } = useAutostart(apiCall)
    useEffect(() => { fetchAutostart() }, [fetchAutostart])
    return <StatusCard {...props} autostart={autostart} onToggleAutostart={toggleAutostart} showToast={showToast} />
  }
  try {
    render(<ConnectedCard />)
    const toggle = await screen.findByRole('switch')
    fireEvent.click(toggle)
    await waitFor(() => expect(showToast).toHaveBeenCalledWith(expect.stringContaining(file), 'error'))
    expect(toggle).toBeDisabled()
    expect(toggle).toHaveAccessibleDescription(/systemd 已加载 \/run\/systemd/)
    expect(fetch.mock.calls.map(([url, options]) => [url, options?.method || 'GET'])).toEqual([
      ['/api/autostart', 'GET'], ['/api/autostart', 'PUT'], ['/api/autostart', 'GET'],
    ])
    expect(JSON.parse(fetch.mock.calls[1][1].body)).toEqual({ enabled: true })
  } finally {
    vi.unstubAllGlobals()
  }
})

it.each(['zh', 'en'])('keeps the backend detail in translated step errors in %s', async (locale) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const showToast = vi.fn()
  const error = new Error('backend')
  error.data = { code: 'AUTOSTART_STEP_ENABLE', message: 'enable failed' }
  render(<PrefsProvider><StatusCard {...props} autostart={autostart}
    onToggleAutostart={vi.fn().mockRejectedValue(error)} showToast={showToast} /></PrefsProvider>)
  await act(async () => fireEvent.click(screen.getByRole('switch')))
  expect(showToast).toHaveBeenCalledWith(expect.stringMatching(
    locale === 'zh' ? /更改开机自动启动失败。enable failed/ : /Could not change.*enable failed/
  ), 'error')
  expect(screen.getByRole('switch')).toBeEnabled()
})

it.each(['global', 'process', 'pool'])('explains a hung core in %s mode without announcing the clock', (mode) => {
  const card = (seconds) => <StatusCard {...props} status={{
    ...props.status, running: true, mode, core_unresponsive_secs: seconds,
    recovery: { state: 'idle', exits: 1, last_exit_secs: 42 },
  }} />
  const { rerender } = render(card(34))
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent('sing-box 还在运行，但已经 34 秒没有响应')
  expect(alert).toHaveTextContent(mode === 'pool'
    ? '代理池暂时不能用，本机网络不受影响。自动或手动重启后通常会恢复。'
    : '整台机器可能都无法上网。自动或手动重启后通常会恢复，连接会短暂中断。')
  expect(screen.getByText('34 秒')).toHaveAttribute('aria-hidden', 'true')
  expect(screen.getByRole('button', { name: '重启 sing-box' })).toBeEnabled()
  expect(screen.queryByText(/已自动配置|已自动恢复/)).not.toBeInTheDocument()
  rerender(card(127))
  expect(screen.getByRole('alert')).toBe(alert)
  expect(screen.getByText('2 分钟')).toHaveAttribute('aria-hidden', 'true')
})

it.each(['zh', 'en'])('explains automatic restart, wait, limit and recovery in %s without announcing clock ticks', (locale) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const zh = locale === 'zh'
  const button = { name: zh ? '重启 sing-box' : 'Restart sing-box' }
  const card = (restart, status) => (
    <PrefsProvider><StatusCard {...props} status={{
      ...props.status, running: true, core_restart: restart, ...status,
    }} /></PrefsProvider>
  )
  const hung = { core_unresponsive_secs: 34 }
  const { container, rerender } = render(card({ state: 'restarting' }, hung))
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent(zh ? 'sing-box 没有响应，正在自动重启。'
    : 'sing-box is not responding. Miao is restarting it automatically.')
  expect(screen.queryByRole('button', button)).toBeNull()
  rerender(card({ state: 'restarting' }, { running: false, runtime: { phase: 'starting' } }))
  expect(screen.getByRole('alert')).toBe(alert)
  expect(container.querySelector('.status-pill-icon')).toHaveClass('unresponsive')
  expect(container.querySelector('.status-title')).toHaveTextContent(zh ? 'sing-box 没有响应' : 'sing-box is not responding')
  expect(screen.queryByRole('status')).toBeNull()

  rerender(card({ state: 'waiting', next_attempt_secs: 201 }, hung))
  expect(alert).toHaveTextContent(zh ? '约 4 分钟后自动重启' : 'automatically in about 4 min')
  expect(screen.getByText(zh ? '在约 4 分钟后' : 'in about 4 min')).toHaveAttribute('aria-hidden', 'true')
  expect(screen.getByRole('button', button)).toBeEnabled()
  rerender(card({ state: 'waiting', next_attempt_secs: 27 }, hung))
  expect(screen.getByText(zh ? '在约 27 秒后' : 'in about 27 s')).toHaveAttribute('aria-hidden', 'true')
  rerender(card({ state: 'limited' }, hung))
  expect(alert).toHaveTextContent(zh ? '1 小时内已自动重启 3 次，仍会失去响应，暂不再自动重启。'
    : '3 automatic restarts in the past hour. Automatic restarts are paused.')
  expect(alert).toHaveTextContent(zh ? '整台机器可能都无法上网' : 'This device may have lost internet access')
  expect(screen.getByRole('button', button)).toBeEnabled()

  const recovered = (count, seconds) => card({ state: 'recovered', count, last_restart_secs: seconds }, { mode: 'pool' })
  rerender(recovered(1, 120))
  expect(screen.queryByRole('alert')).toBeNull()
  const note = screen.getByRole('status')
  expect(note).toHaveTextContent(zh ? 'sing-box 曾没有响应，已在 2m 0s 前自动重启。'
    : 'sing-box stopped responding and was restarted automatically 2m 0s ago.')
  rerender(recovered(1, 123))
  expect(screen.getByRole('status')).toBe(note)
  expect(screen.getByText(/2m 3s/)).toHaveAttribute('aria-hidden', 'true')
  rerender(recovered(2, 5))
  expect(note).toHaveTextContent(zh ? '已自动重启 2 次，最近一次在 5s 前' : '2 times after it stopped responding, most recently 5s ago')
  rerender(recovered(2, 86400))
  expect(screen.queryByRole('status')).toBeNull()
})

it.each([
  ['waiting', 'NETWORK_RESOURCES_IN_USE: active'],
  ['gave_up', 'NETWORK_RESOURCES_IN_USE: active'],
  ['waiting', 'DNS_PORT_CONFLICT: Address in use'],
  ['gave_up', 'DNS_PORT_CONFLICT: Address in use'],
])('replaces %s advice and raw errors for a leftover core with %s', (state, error) => {
  render(<StatusCard {...props} status={{
    ...props.status, leftover_core_pid: 12, runtime: { phase: 'failed', error },
    recovery: { state, last_error: error, next_attempt_secs: 30 },
  }} />)
  expect(screen.getByRole('alert')).toHaveTextContent('上次的 sing-box 没有正常退出，仍占用网络，整台机器可能都无法上网。结束它并重新启动后通常会恢复。')
  expect(screen.getByRole('button', { name: '结束并重新启动' })).toBeEnabled()
  expect(screen.queryByText(/NETWORK_RESOURCES_IN_USE|DNS_PORT_CONFLICT|立即重试|处理后请点|自动重启|直接连接网络/)).not.toBeInTheDocument()
})

it('keeps another runtime error visible with a leftover core', () => {
  const error = 'CORE_EXITED: code 1: bad config'
  render(<StatusCard {...props} status={{
    ...props.status, leftover_core_pid: 12, runtime: { phase: 'failed', error },
  }} />)
  expect(screen.getByText(error)).toBeInTheDocument()
})

it('keeps DNS_PORT_CONFLICT visible without a leftover core', () => {
  const error = 'DNS_PORT_CONFLICT: Address in use'
  render(<StatusCard {...props} status={{
    ...props.status, runtime: { phase: 'failed', error },
  }} />)
  expect(screen.getByText(error)).toBeInTheDocument()
})

it('provides both restart actions in English', () => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
  const card = (status) => <PrefsProvider><StatusCard {...props} status={{ ...props.status, ...status }} /></PrefsProvider>
  const { rerender } = render(card({ running: true, mode: 'pool', core_unresponsive_secs: 45 }))
  expect(screen.getByRole('alert')).toHaveTextContent('has not responded for 45 seconds. The proxy pool is unavailable.')
  expect(screen.getByRole('button', { name: 'Restart sing-box' })).toBeEnabled()
  rerender(card({ leftover_core_pid: 42 }))
  expect(screen.getByRole('alert')).toHaveTextContent('The previous sing-box did not close properly')
  expect(screen.getByRole('button', { name: 'End and restart' })).toBeEnabled()
})

const leftoverLines = [
  '9000: from all to 172.18.0.0/30 lookup 2022',
  'IPv6 9000: from all unreachable',
  'nftables: inet sing-box',
]

it.each(['waiting', 'gave_up'])('hides %s recovery advice only while cleanup is offered', (state) => {
  const error = 'ROUTING_IN_USE: busy'
  const card = (rules) => <StatusCard {...props} onClearLeftoverRules={vi.fn()} status={{
    ...props.status,
    leftover_rules: rules,
    runtime: { phase: 'failed', error },
    recovery: { state, attempt: 2, max_attempts: 10, next_attempt_secs: 3, last_error: error },
  }} />
  const { rerender } = render(card(leftoverLines))
  expect(screen.getByRole('alert')).toHaveTextContent('清理并重新启动')
  expect(screen.queryByText(/自动重启|核心启动失败|直接连接网络|立即重试|处理后请点/)).not.toBeInTheDocument()

  rerender(card())
  expect(screen.getByRole('alert')).toHaveTextContent('当前流量不经过代理，直接连接网络。')
  if (state === 'waiting') {
    expect(screen.getByText('3 秒后自动重启（第 2/10 次）')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '立即重试' })).toBeEnabled()
  } else {
    expect(screen.getByText('处理后请点“启动服务”。')).toBeInTheDocument()
  }
})

it('offers clear-and-restart after a failed start, hides the raw ownership error and keeps the list collapsed', () => {
  const onClearLeftoverRules = vi.fn()
  render(<StatusCard {...props} onClearLeftoverRules={onClearLeftoverRules} status={{
    ...props.status,
    leftover_rules: leftoverLines,
    runtime: { phase: 'failed', error: 'Failed to start: ROUTING_IN_USE: policy priorities/table already exist' },
  }} />)
  expect(screen.getByText('上次的 sing-box 被强制结束，留下的网络规则还在，整台机器可能无法上网。清理后通常会恢复。')).toBeInTheDocument()
  const details = screen.getByText('将删除的规则').closest('details')
  expect(details).not.toHaveAttribute('open')
  for (const line of leftoverLines) expect(screen.getByText(line)).toBeInTheDocument()
  expect(screen.queryByText(/ROUTING_IN_USE/)).not.toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: '清理并重新启动' }))
  expect(onClearLeftoverRules).toHaveBeenCalledWith(leftoverLines, true)
})

it.each([
  ['stopped', { running: false, runtime: { phase: 'stopped' } }],
  ['pool mode', { running: true, mode: 'pool', runtime: { phase: 'ready' } }],
])('offers clear-only when %s with leftover rules', (_, status) => {
  const onClearLeftoverRules = vi.fn()
  render(<StatusCard {...props} onClearLeftoverRules={onClearLeftoverRules} status={{
    ...props.status,
    ...status,
    leftover_rules: leftoverLines,
  }} />)
  fireEvent.click(screen.getByRole('button', { name: '清理残留规则' }))
  expect(onClearLeftoverRules).toHaveBeenCalledWith(leftoverLines, false)
})

it('does not show a leftover-rule offer while starting', () => {
  render(<StatusCard {...props} onClearLeftoverRules={vi.fn()} status={{
    ...props.status,
    leftover_rules: leftoverLines,
    runtime: { phase: 'starting' },
  }} />)
  expect(screen.queryByText('将删除的规则')).not.toBeInTheDocument()
  expect(screen.queryByRole('button', { name: /清理/ })).not.toBeInTheDocument()
})

it.each(['ROUTING_IN_USE', 'NFT_TABLE_IN_USE', 'TUN_IN_USE', 'NETWORK_RESOURCES_IN_USE'])('explains %s plainly and keeps the original text', (code) => {
  const error = `Failed to start: ${code}: kernel detail`
  render(<StatusCard {...props} status={{
    ...props.status,
    runtime: { phase: 'failed', error },
  }} />)
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent('另一个代理程序正在使用相同的网络规则或接口。先停止它，再重新启动。')
  expect(alert).toHaveTextContent(error)
})

it('renders the leftover-rule offer in English', () => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
  render(<PrefsProvider><StatusCard {...props} onClearLeftoverRules={vi.fn()} status={{
    ...props.status,
    leftover_rules: leftoverLines,
    runtime: { phase: 'failed', error: 'ROUTING_IN_USE: busy' },
  }} /></PrefsProvider>)
  expect(screen.getByText(/sing-box was forced to stop/)).toBeInTheDocument()
  expect(screen.getByText('Rules to remove')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Clear and restart' })).toBeEnabled()
  expect(screen.queryByText(/ROUTING_IN_USE/)).not.toBeInTheDocument()
  window.localStorage.removeItem(LOCALE_STORAGE_KEY)
})

it('explains a network conflict reported by automatic recovery and keeps the original text', () => {
  const error = 'Failed to start: ROUTING_IN_USE: kernel detail'
  render(<StatusCard {...props} status={{
    ...props.status,
    running: false,
    runtime: { phase: 'failed', error },
    recovery: { state: 'waiting', next_attempt_secs: 60, attempt: 1, max_attempts: 3, last_error: error },
  }} />)
  const alert = screen.getByRole('alert')
  expect(alert).toHaveTextContent('另一个代理程序正在使用相同的网络规则或接口。先停止它，再重新启动。')
  expect(alert).toHaveTextContent(error)
})
