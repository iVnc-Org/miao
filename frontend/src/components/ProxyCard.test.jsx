import { readFileSync } from 'node:fs'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { expect, it, vi } from 'vitest'
import { ProxyCard } from './ProxyCard.jsx'

const baseStatus = {
  running: true,
  initializing: false,
  mode: 'global',
  node_health: {
    auto_switch: false,
    state: 'ok',
    node: 'node-a',
    active: 'node-a',
    elapsed_secs: null,
  },
}

const props = {
  status: baseStatus,
  primaryGroup: { now: 'node-a', all: ['node-a', 'node-b'] },
  primaryGroupName: 'proxy',
  interactive: true,
  currentNodeMeta: null,
  delays: {},
  testingNodes: {},
  progress: null,
  autoSwitchBusy: false,
  showToast: vi.fn(),
  onTestDelay: vi.fn(),
  onTestGroupDelays: vi.fn(),
  onSwitchProxy: vi.fn(),
  onToggleAutoSwitch: vi.fn(),
  onOpenAddNode: vi.fn(),
}

function renderWithHealth(health, overrides = {}) {
  return render(
    <ProxyCard
      {...props}
      {...overrides}
      status={{ ...baseStatus, ...overrides.status, node_health: health }}
    />
  )
}

it.each([
  { running: false },
  { running: true, core_unresponsive_secs: 42 },
])('greys out the current node for %j', (status) => {
  render(<ProxyCard {...props} status={{ ...baseStatus, ...status }} />)
  expect(document.querySelector('.banner-dot')).toHaveClass('inactive')
})

it('explains a dead node while automatic switching is off', () => {
  renderWithHealth({ auto_switch: false, state: 'down', node: 'node-a', active: 'node-a', elapsed_secs: 45 })
  expect(screen.getByRole('status')).toHaveTextContent('「node-a」没有响应（不到 1 分钟），经代理的网络不可用。请选择其他节点，或开启自动切换。')
  expect(document.querySelector('.banner-dot')).toHaveClass('danger')
})

it('uses the single-node advice and whole elapsed minutes', () => {
  renderWithHealth(
    { auto_switch: false, state: 'down', node: 'node-a', active: 'node-a', elapsed_secs: 125 },
    { primaryGroup: { now: 'node-a', all: ['node-a'] } }
  )
  expect(screen.getByRole('status')).toHaveTextContent('「node-a」没有响应（2 分钟），经代理的网络不可用。请检查节点或添加其他节点。')
})

it('explains search, temporary switching, and all nodes being down', () => {
  const { unmount } = renderWithHealth({ auto_switch: true, state: 'down', node: 'node-a', active: 'node-a', elapsed_secs: 10 })
  expect(screen.getByRole('status')).toHaveTextContent('「node-a」没有响应，正在寻找可用节点…')
  unmount()

  const switched = renderWithHealth({ auto_switch: true, state: 'switched', node: 'node-a', active: 'node-b', elapsed_secs: 80 })
  expect(screen.getByRole('status')).toHaveTextContent('「node-a」没有响应，已临时切换到「node-b」；恢复后自动切回，点选任一节点可固定使用。')
  switched.unmount()

  renderWithHealth({ auto_switch: true, state: 'all_down', node: 'node-a', active: 'node-a', elapsed_secs: 200 })
  expect(screen.getByRole('status')).toHaveTextContent('所有节点都没有响应。可能是本机网络中断，或节点已失效，请检查网络或刷新订阅。')
})

it('calls the auto-switch handler and exposes a busy state', () => {
  const onToggleAutoSwitch = vi.fn()
  const { unmount } = renderWithHealth(
    { auto_switch: false, state: 'ok', node: 'node-a', active: 'node-a', elapsed_secs: null },
    { onToggleAutoSwitch }
  )
  fireEvent.click(screen.getByRole('switch', { name: '节点失效时自动切换' }))
  expect(onToggleAutoSwitch).toHaveBeenCalledWith(true)
  unmount()

  renderWithHealth(
    { auto_switch: true, state: 'ok', node: 'node-a', active: 'node-a', elapsed_secs: null },
    { autoSwitchBusy: true }
  )
  expect(screen.getByRole('switch')).toBeDisabled()
  expect(screen.getByRole('switch')).toHaveAttribute('aria-busy', 'true')
})

it('disables enabling automatic switching with only one node', () => {
  renderWithHealth(
    { auto_switch: false, state: 'ok', node: 'node-a', active: 'node-a', elapsed_secs: null },
    { primaryGroup: { now: 'node-a', all: ['node-a'] } }
  )
  expect(screen.getByRole('switch')).toBeDisabled()
})

it('stays usable while the core is stopped even when the node count is zero or unknown', () => {
  const unknown = renderWithHealth(
    { auto_switch: false, state: 'unknown', node: null, active: null, elapsed_secs: null },
    {
      primaryGroup: null,
      status: { running: false },
    }
  )
  expect(screen.getByRole('switch')).toBeEnabled()
  unknown.unmount()

  renderWithHealth(
    { auto_switch: false, state: 'unknown', node: null, active: null, elapsed_secs: null },
    {
      primaryGroup: { now: '', all: [] },
      status: { running: false },
    }
  )
  expect(screen.getByRole('switch')).toBeEnabled()
})

it('keeps the selected node dot at full size with a long node name', () => {
  const dotRule = readFileSync('src/styles.css', 'utf8').match(/\.proxy-tag-dot\s*\{[^}]+\}/)?.[0]
  expect(dotRule).toMatch(/flex-shrink:\s*0/)
})

it('reports a failed save as a toast', async () => {
  const showToast = vi.fn()
  renderWithHealth(
    { auto_switch: false, state: 'ok', node: 'node-a', active: 'node-a', elapsed_secs: null },
    { showToast, onToggleAutoSwitch: vi.fn().mockRejectedValue(new Error('save failed')) }
  )
  fireEvent.click(screen.getByRole('switch'))
  await waitFor(() => expect(showToast).toHaveBeenCalledWith('save failed', 'error'))
})

it('offers the same fastest action in the relevant health notices only', () => {
  const onUseFastest = vi.fn()
  for (const health of [{ state: 'down', auto_switch: false }, { state: 'all_down', auto_switch: true }]) {
    const view = renderWithHealth(health, { onUseFastest })
    fireEvent.click(within(screen.getByRole('status')).getByRole('button', { name: '使用最快节点' }))
    view.unmount()
  }
  expect(onUseFastest).toHaveBeenCalledTimes(2)
  const view = renderWithHealth({ state: 'down', auto_switch: true })
  expect(within(screen.getByRole('status')).queryByRole('button')).toBeNull()
  view.unmount()
  renderWithHealth({ state: 'all_down' }, { primaryGroup: { now: 'a', all: ['a'] } })
  expect(screen.queryByRole('button', { name: '使用最快节点' })).toBeNull()
})

const group = { now: 'HK Blue', all: ['HK Blue', 'blue US', 'HK Red', 'blue hk 2', 'A', 'B', 'C'] }
const tileNames = () => [...document.querySelectorAll('.proxy-tile-top')].map((el) => el.title)

it('searches all words ignoring case without changing the set being tested', () => {
  const onTestGroupDelays = vi.fn()
  const view = render(<ProxyCard {...props} primaryGroup={group} onTestGroupDelays={onTestGroupDelays} />)
  const input = screen.getByRole('searchbox')
  fireEvent.change(input, { target: { value: '  hK   BLUE  ' } })
  expect(tileNames()).toEqual(['HK Blue', 'blue hk 2'])
  expect(screen.getByText('2 / 7')).toBeInTheDocument()
  fireEvent.click(screen.getByRole('button', { name: '测试延迟' }))
  expect(onTestGroupDelays).toHaveBeenCalledWith('proxy', group.all)
  fireEvent.change(input, { target: { value: 'missing' } })
  expect(screen.getByText('没有匹配的节点。')).toBeInTheDocument()
  view.unmount()
  render(<ProxyCard {...props} primaryGroup={group} />)
  expect(screen.getByRole('searchbox')).toHaveValue('')
})

it('remembers a stable delay order and only reorders after a batch finishes', () => {
  const delays = { 'HK Blue': -1, 'blue US': 85, 'HK Red': 33, 'blue hk 2': 33, C: -1 }
  const renderCard = (extra) => <ProxyCard {...props} primaryGroup={group} delays={delays} {...extra} />
  const view = render(renderCard())
  expect(screen.getByRole('combobox')).toHaveDisplayValue('订阅顺序')
  expect(tileNames()).toEqual(group.all)
  fireEvent.change(screen.getByRole('combobox'), { target: { value: 'delay' } })
  const sorted = ['HK Red', 'blue hk 2', 'blue US', 'A', 'B', 'HK Blue', 'C']
  expect(tileNames()).toEqual(sorted)
  const next = { ...delays, C: 12 }
  view.rerender(renderCard({ delays: next, progress: { count: 1, total: 7 } }))
  expect(tileNames()).toEqual(sorted)
  view.rerender(renderCard({ delays: next }))
  expect(tileNames()).toEqual(['C', ...sorted.slice(0, -1)])
  view.unmount()
  render(renderCard())
  expect(screen.getByRole('combobox')).toHaveDisplayValue('延迟')
  expect(tileNames()).toEqual(sorted)
  fireEvent.change(screen.getByRole('combobox'), { target: { value: 'provider' } })
  expect(tileNames()).toEqual(group.all)
})
