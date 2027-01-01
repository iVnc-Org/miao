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
