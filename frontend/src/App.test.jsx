import { act, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'
import App from './App.jsx'
import { AuthActionsContext } from './authActions.js'
import { AuthGate } from './components/AuthGate.jsx'
import { LOCALE_STORAGE_KEY, PrefsProvider } from './i18n.jsx'
import { POLL_INTERVAL } from './utils.js'

const special = '方向/😀 node'
const nodes = ['a', special, 'c']
const header = { total: 3, now: 'a', saved: null }
const encode = (lines) => new TextEncoder().encode(lines.map((line) => JSON.stringify(line) + '\n').join(''))
// Promise.withResolvers needs Node 22; the release build uses Node 20.
const deferred = () => {
  let resolve
  const promise = new Promise((done) => { resolve = done })
  return { promise, resolve }
}
const poll = () => act(async () => { await vi.advanceTimersByTimeAsync(POLL_INTERVAL) })
const click = (name) => fireEvent.click(screen.getByRole('button', { name }))
const tile = (name) => screen.getByTitle(name).closest('.proxy-tile')

afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
  window.localStorage.removeItem('miao.delay-results.v1')
  window.history.replaceState(null, '', '/')
})

async function panel({ setup, running = true, members = nodes, pending, phone = false, hung, saved, auth = false } = {}) {
  vi.useFakeTimers()
  vi.stubGlobal('matchMedia', (query) => ({ matches: phone && query.includes('max-width'), addEventListener() {}, removeEventListener() {} }))
  vi.stubGlobal('WebSocket', class { close() {} })
  const api = {
    status: { running, mode: 'global', pid: running ? 11 : null, core_unresponsive_secs: hung ? 34 : undefined },
    members,
    writes: [],
    current: 'a',
    async send(...lines) {
      await act(async () => api.stream.enqueue(encode(lines)))
    },
    async finish(delays = [160, 34, null]) {
      await api.send(header, ...nodes.map((name, i) => ({ name, delay: delays[i] })), { done: true })
    },
  }

  vi.stubGlobal('fetch', vi.fn(async (url, opts = {}) => {
    if (pending?.[url]) await pending[url]
    const body = opts.body && JSON.parse(opts.body)
    if (opts.method && opts.method !== 'GET') api.writes.push([opts.method, url, body])
    if (api.status.core_unresponsive_secs != null && (url.startsWith('/api/clash/') || url === '/api/delays')) {
      return Response.json({ success: false, message: 'sing-box is not responding' }, { status: 503 })
    }
    if (url === '/api/delays') {
      if (api.delayError) return new Response(null, { status: 502 })
      return new Response(new ReadableStream({ start(controller) { api.stream = controller } }))
    }
    if (url === '/api/clash/proxies/proxy') {
      if (body.if_unchanged && api.switchResponse) return api.switchResponse
      api.current = body.name
      return new Response(null, { status: 204 })
    }
    if (url === '/api/clash/proxies') {
      if (api.proxyError) throw new Error('Controller unavailable')
      return Response.json({ proxies: { proxy: { type: 'Selector', all: api.members, now: api.current } } })
    }
    if (url.startsWith('/api/clash/connections')) {
      if (api.connectionsError) return new Response('Internal controller error', { status: 502 })
      if (opts.method === 'DELETE') {
        api.connections = api.connections.filter(({ id }) => url !== '/api/clash/connections' && !url.endsWith(encodeURIComponent(id)))
        return new Response(null, { status: 204 })
      }
      return Response.json({ uploadTotal: 123, downloadTotal: 456, connections: api.connections })
    }
    if (opts.method === 'POST' && ['/api/subs', '/api/subs/content'].includes(url)) {
      if (!api.starting) api.status = { ...api.status, running: true, pid: 11 }
      return Response.json({ success: true, message: 'Subscription added and sing-box started', data: setup })
    }
    if (url === '/api/subs/direct') {
      if (api.directError) return Response.json({ success: false, message: api.directError }, { status: 500 })
      await api.directPending
      api.status = { ...api.status, sub_direct: body.enabled }
      return Response.json({ success: true, message: 'saved', data: api.directData })
    }
    if (url === '/api/subs' && api.subsRefresh) await api.subsRefresh
    const data = {
      '/api/auth/status': { configured: true, authenticated: true, csrf: 'session' },
      '/api/status': api.status,
      '/api/subs': api.status.running || api.configured ? [{ url: 'https://example.org/sub', node_count: 3 }] : [],
      '/api/proxies': { nodes: api.status.running ? nodes.map((tag) => ({ tag })) : [], current: saved },
      '/api/nodes': [],
      '/api/vps/deployments': [],
      '/api/upgrade': {},
      '/api/version': {},
    }
    return Response.json({ success: true, data: data[url] })
  }))

  await act(async () => {
    render(<PrefsProvider>{auth ? <AuthGate><App /></AuthGate>
      : <AuthActionsContext.Provider value={{}}><App /></AuthActionsContext.Provider>}</PrefsProvider>)
  })
  expect(api.writes).toEqual([])
  return api
}

const delayRequest = (names) => ['POST', '/api/delays', { names }]
const testRequest = delayRequest(nodes)
const fastestPut = ['PUT', '/api/clash/proxies/proxy', { name: special, if_unchanged: { now: 'a', saved: null } }]

it('reads live proxies as soon as status is running without blocking the initial dashboard', async () => {
  const status = deferred()
  const subs = deferred()
  const proxies = deferred()
  await panel({ pending: {
    '/api/status': status.promise,
    '/api/subs': subs.promise,
    '/api/clash/proxies': proxies.promise,
  } })
  const proxyReads = () => fetch.mock.calls.filter(([url]) => url === '/api/clash/proxies').length
  expect(fetch).toHaveBeenCalledWith('/api/subs')
  expect(proxyReads()).toBe(0)
  await act(async () => status.resolve())
  expect(proxyReads()).toBe(1)
  await act(async () => subs.resolve())
  expect(tile('a')).toHaveAttribute('aria-disabled', 'true')
  await act(async () => proxies.resolve())
  expect(tile('a')).toHaveClass('active')
  expect(tile('a')).toHaveAttribute('aria-disabled', 'false')
  await poll()
  expect(proxyReads()).toBe(2)
})

it('keeps status and login checks going through a long hang with just one pending proxy read', async () => {
  const proxies = deferred()
  const api = await panel({ auth: true, pending: { '/api/clash/proxies': proxies.promise } })
  const reads = (path) => fetch.mock.calls.filter(([url]) => url === path).length
  const initial = reads('/api/status')
  await act(async () => { await vi.advanceTimersByTimeAsync(33000) })
  api.status.core_unresponsive_secs = 34
  api.status.core_restart = { state: 'limited' }
  await act(async () => { await vi.advanceTimersByTimeAsync(42000) })
  expect(reads('/api/status')).toBe(initial + 75000 / POLL_INTERVAL)
  expect(reads('/api/auth/status')).toBe(6)
  expect(reads('/api/clash/proxies')).toBe(1)
  expect(screen.getByRole('button', { name: '重启 sing-box' })).toBeEnabled()
  await act(async () => proxies.resolve())
  await poll()
  expect(reads('/api/clash/proxies')).toBe(2)
})

it('keeps the last live node and sends stop during the automatic restart gap', async () => {
  const api = await panel({ members: ['a', 'live only'] })
  api.status = { running: false, core_restart: { state: 'restarting' } }
  await poll()
  expect(tile('live only')).toBeVisible()
  expect(tile('a')).toHaveClass('active')
  expect(tile('a')).toHaveAttribute('aria-disabled', 'true')
  expect(document.querySelector('.run-badge')).toHaveClass('unresponsive')
  await act(async () => click('取消启动'))
  expect(api.writes).toEqual([['POST', '/api/service/stop', undefined]])
})

it('keeps the live list and selection through timeouts and a hang, then clears them on stop', async () => {
  const api = await panel({ members: ['a', 'live only'], saved: 'c' })
  api.configured = true
  api.proxyError = true
  await poll()
  expect(tile('a')).toHaveClass('active')
  api.status.core_unresponsive_secs = 35
  await poll()
  expect(tile('live only')).toBeVisible()
  expect(tile('a')).toHaveClass('active')
  expect(document.querySelector('.current-node-banner strong')).toHaveTextContent('a')
  expect(screen.queryByTitle('c')).toBeNull()

  api.status = { running: false }
  await poll()
  expect(screen.queryByTitle('live only')).toBeNull()
  expect(document.querySelector('.current-node-banner strong')).toHaveTextContent('未选择')
})

it('shows an unknown current node when opened during a hang, even with a saved selection', async () => {
  const api = await panel({ hung: true, saved: 'c' })
  expect(document.querySelector('.current-node-banner strong')).toHaveTextContent('未知')
  expect(tile('c')).not.toHaveClass('active')
  delete api.status.core_unresponsive_secs
  await poll()
  expect(tile('a')).toHaveClass('active')
})

it('translates a hang reported by a switch before the next status poll', async () => {
  const api = await panel()
  api.status.core_unresponsive_secs = 34
  await act(async () => fireEvent.click(tile('c')))
  expect(document.querySelector('.toast.error')).toHaveTextContent('sing-box 没有响应')
  expect(tile('a')).toHaveClass('active')
})

it('shows results and progress from a single stream split inside a UTF-8 character', async () => {
  const api = await panel()
  click('测试延迟')
  const bytes = encode([header, { name: special, delay: 34 }])
  const split = bytes.indexOf(0xf0) + 2
  await act(async () => api.stream.enqueue(bytes.slice(0, split)))
  expect(screen.getByText('测试中 0/3')).toBeInTheDocument()
  await act(async () => api.stream.enqueue(bytes.slice(split)))
  expect(tile(special)).toHaveTextContent('34 ms')
  expect(screen.getByText('测试中 1/3')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '使用最快节点' })).toBeDisabled()
  await api.send({ name: 'c', delay: null }, { name: 'a', delay: 180 }, { done: true })
  expect(tile('c')).toHaveTextContent('超时')
  expect(screen.getByRole('button', { name: '测试延迟' })).toBeEnabled()
  expect(api.writes).toEqual([testRequest])
})

it('uses only this run and saves the fastest once, conditional on the stream header', async () => {
  window.localStorage.setItem('miao.delay-results.v1', JSON.stringify({ c: 1 }))
  const api = await panel()
  click('使用最快节点')
  await api.finish()
  expect(api.writes).toEqual([testRequest, fastestPut])
  expect(tile(special)).toHaveClass('active')
  expect(screen.getByText(`已选用最快的节点「${special}」(34 ms)`)).toBeInTheDocument()
})

const many = [...nodes, ...Array.from({ length: 198 }, (_, i) => `member-${i}`)]
const batches = [many.slice(0, 100), many.slice(100, 200), many.slice(200)]
const batchLines = (names, selection = {}) => [
  { ...header, total: names.length, ...selection },
  ...names.map((name) => ({ name, delay: name === special ? 34 : 100 })),
  { done: true },
]

async function startBatches() {
  const api = await panel({ members: [...many, special] })
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: '方向' } })
  click('使用最快节点')
  return api
}

it('tests distinct names in consecutive batches and keeps progress and the fastest across all of them', async () => {
  const api = await startBatches()
  const selection = { saved: 'c' }
  expect(api.writes).toEqual([delayRequest(batches[0])])
  await api.send(...batchLines(batches[0], selection))
  expect(api.writes).toEqual(batches.slice(0, 2).map(delayRequest))
  expect(screen.getByText('测试中 100/201')).toBeInTheDocument()
  const second = batchLines(batches[1], selection)
  await api.send(...second.slice(0, 2))
  expect(screen.getByText('测试中 101/201')).toBeInTheDocument()
  await api.send(...second.slice(2))
  expect(api.writes).toEqual(batches.map(delayRequest))
  expect(screen.getByText('测试中 200/201')).toBeInTheDocument()
  await api.send(...batchLines(batches[2], selection))
  expect(api.writes.slice(3)).toEqual([
    ['PUT', '/api/clash/proxies/proxy', { name: special, if_unchanged: { now: 'a', saved: 'c' } }],
  ])
})

it.each([{ now: 'c' }, { saved: 'a' }])('drops the switch when an intermediate header changes to %o', async (change) => {
  const api = await startBatches()
  await api.send(...batchLines(batches[0]))
  await api.send(...batchLines(batches[1], change))
  await api.send(...batchLines(batches[2]))
  expect(api.writes).toEqual(batches.map(delayRequest))
  expect(tile(special)).toHaveTextContent('34 ms')
  expect(document.querySelector('.toast')).toBeNull()
})

it('stops after a failed batch, retaining earlier results and restoring untested nodes', async () => {
  const last = many.at(-1)
  window.localStorage.setItem('miao.delay-results.v1', JSON.stringify({ [last]: 92 }))
  const api = await startBatches()
  api.delayError = true
  await api.send(...batchLines(batches[0]))
  expect(api.writes).toEqual(batches.slice(0, 2).map(delayRequest))
  expect(tile(special)).toHaveTextContent('34 ms')
  fireEvent.change(screen.getByRole('searchbox'), { target: { value: last } })
  expect(tile(last)).toHaveTextContent('92 ms')
  expect(document.querySelector('.toast.error')).toHaveTextContent('节点延迟测试未完成')
})

it('reports an already fastest node and avoids switching on a tie', async () => {
  const api = await panel()
  click('使用最快节点')
  await api.send(header, { name: special, delay: 14 }, { name: 'a', delay: 14 }, { name: 'c', delay: 30 }, { done: true })
  expect(screen.getByText('当前已是最快的节点「a」(14 ms)')).toBeInTheDocument()
  expect(api.writes).toEqual([testRequest])
})

it('drops the decision even when the user clicks the current node while it is being tested', async () => {
  const api = await panel()
  click('使用最快节点')
  fireEvent.click(tile('a'))
  await api.finish()
  expect(api.writes).toEqual([testRequest, ['PUT', '/api/clash/proxies/proxy', { name: 'a' }]])
  expect(screen.getByText('已切换到 a')).toBeInTheDocument()
  expect(screen.queryByText(/已选用最快/)).toBeNull()
})

it('waits for the automatic PUT before sending a click and never publishes the superseded result', async () => {
  const api = await panel()
  const pending = deferred()
  api.switchResponse = pending.promise
  click('使用最快节点')
  await api.finish()
  fireEvent.click(tile('c'))
  expect(api.writes).toEqual([testRequest, fastestPut])
  await act(async () => pending.resolve(new Response(null, { status: 204 })))
  expect(api.writes).toEqual([testRequest, fastestPut, ['PUT', '/api/clash/proxies/proxy', { name: 'c' }]])
  expect(tile('c')).toHaveClass('active')
  expect(screen.getByText('已切换到 c')).toBeInTheDocument()
  expect(screen.queryByText(/已选用最快/)).toBeNull()
})

it('quietly drops a 409 from a competing selection', async () => {
  const api = await panel()
  api.switchResponse = new Response(null, { status: 409 })
  click('使用最快节点')
  await api.finish()
  expect(api.writes).toEqual([testRequest, fastestPut])
  expect(document.querySelector('.toast')).toBeNull()
  expect(tile('a')).toHaveClass('active')
})

it.each(['selection', 'mode', 'restart', 'stop'])('does not switch across a change of %s', async (change) => {
  const api = await panel()
  click('使用最快节点')
  if (change === 'selection') api.current = 'c'
  if (change === 'mode') api.status.mode = 'pool'
  if (change === 'restart') api.status.pid++
  if (change === 'stop') api.status.running = false
  if (change !== 'restart') await poll()
  await api.finish()
  expect(api.writes).toEqual([testRequest])
})

it('keeps received results and restores untested values on a truncated stream', async () => {
  window.localStorage.setItem('miao.delay-results.v1', JSON.stringify({ a: 91 }))
  const api = await panel()
  click('使用最快节点')
  await api.send(header, { name: special, delay: 2 })
  await act(async () => api.stream.close())
  expect(api.writes).toEqual([testRequest])
  expect(tile('a')).toHaveTextContent('91 ms')
  expect(tile(special)).toHaveTextContent('2 ms')
  expect(tile('c')).toHaveTextContent('--')
  expect(document.querySelector('.toast.error')).toHaveTextContent('节点延迟测试未完成')
})

async function addSubscription(content = false) {
  click('添加订阅')
  if (content) {
    click('粘贴内容')
    fireEvent.change(screen.getByLabelText('订阅内容'), { target: { value: 'c3M6Ly9leGFtcGxl' } })
  } else {
    fireEvent.change(screen.getByPlaceholderText('https://example.com/subscription'), { target: { value: 'https://example.org/sub' } })
  }
  await act(async () => click('添加'))
}

it('runs once after initial setup in the embedded panel and keeps the note until the node changes', async () => {
  window.history.replaceState(null, '', '/panel/?embed=1')
  const api = await panel({ running: false, setup: { first_setup: true } })
  await addSubscription()
  expect(document.documentElement).toHaveAttribute('data-embed-mode', 'true')
  expect(document.querySelector('.proxy-setup-note')).toHaveTextContent(/正在测试所有节点.*点击节点/)
  await api.finish()
  await poll()
  await poll()
  expect(api.writes.slice(1)).toEqual([testRequest, fastestPut])
  expect(document.querySelector('.proxy-setup-note')).toHaveTextContent(`已选用最快的节点「${special}」(34 ms)`)
  await act(async () => fireEvent.click(tile('c')))
  expect(document.querySelector('.proxy-setup-note')).toBeNull()
})

it('waits for a live node list after a failed first read and starts setup only once', async () => {
  const api = await panel({ running: false, setup: { first_setup: true } })
  api.proxyError = true
  await addSubscription()
  expect(api.writes.slice(1)).toEqual([])
  api.proxyError = false
  api.members = []
  await poll()
  expect(api.writes.slice(1)).toEqual([])
  api.members = nodes
  await poll()
  expect(api.writes.slice(1)).toEqual([testRequest])
  await api.finish()
  await poll()
  expect(api.writes.slice(1)).toEqual([testRequest, fastestPut])
})

it('keeps the setup request until the service reports running', async () => {
  const api = await panel({ running: false, setup: { first_setup: true } })
  api.starting = true
  await addSubscription()
  await poll()
  expect(api.writes.slice(1)).toEqual([])
  api.status.running = true
  api.status.pid = 11
  await poll()
  await poll()
  expect(api.writes.slice(1)).toEqual([testRequest])
  await api.finish()
  expect(api.writes.slice(1)).toEqual([testRequest, fastestPut])
})

it.each(['mode', 'stop'])('clears waiting setup on a %s change before the list arrives', async (change) => {
  const api = await panel({ running: false, setup: { first_setup: true } })
  api.proxyError = true
  await addSubscription()
  if (change === 'mode') api.status.mode = 'pool'
  else api.status.running = false
  await poll()
  api.status.running = true
  api.status.mode = 'global'
  api.proxyError = false
  await poll()
  await poll()
  expect(tile('a')).toHaveClass('active')
  expect(api.writes.slice(1)).toEqual([])
})

it('lets a click cancel setup while the subscription views are refreshing', async () => {
  const api = await panel({ running: false, setup: { first_setup: true } })
  const refresh = deferred()
  api.subsRefresh = refresh.promise
  await addSubscription()
  await act(async () => fireEvent.click(tile('c')))
  await act(async () => refresh.resolve())
  await poll()
  expect(api.writes.slice(1)).toEqual([['PUT', '/api/clash/proxies/proxy', { name: 'c' }]])
})

it('keeps the selection and explains when none answered during content setup', async () => {
  const api = await panel({ running: false, setup: { first_setup: true } })
  await addSubscription(true)
  await api.finish([null, null, null])
  expect(api.writes.slice(1)).toEqual([testRequest])
  expect(tile('a')).toHaveClass('active')
  expect(document.querySelector('.proxy-setup-note')).toHaveTextContent('3 个节点均未响应')
  expect(screen.getAllByText(/3 个节点均未响应/)).toHaveLength(2)
})

it('never starts a test for an ordinary subscription response', async () => {
  const api = await panel({ running: false })
  await addSubscription()
  await poll()
  await poll()
  expect(api.writes).toEqual([['POST', '/api/subs', { url: 'https://example.org/sub' }]])
})

it.each([false, true])('places the process setup card first in the right column (phone=%s)', async (phone) => {
  const api = await panel({ phone })
  await act(async () => click('进程代理'))
  const card = screen.getByLabelText('进程/命令名').closest('section')
  expect(document.querySelector('.right-column').firstElementChild).toBe(card)
  expect(screen.getByText('请先填写进程名单并保存')).toBeVisible()
  expect(api.writes).toEqual([])
})

it('opens live connections on a phone, filters and sorts them, and closes one or all', async () => {
  const api = await panel({ phone: true })
  api.connections = [
    {
      id: 'a/b ?#', upload: 30, download: 50, chains: ['node1', 'proxy'],
      metadata: { network: 'tcp', host: 'example.com', destinationPort: '443', sourceIP: '192.0.2.1', processPath: '/usr/bin/curl (root)' },
    },
    {
      id: 'two', upload: 40, download: 60, chains: ['direct'],
      metadata: { network: 'udp', destinationIP: '203.0.113.5', destinationPort: '80', sourceIP: '192.0.2.2', processPath: '/opt/chrome (deleted) (user)' },
    },
  ]
  await act(async () => fireEvent.click(screen.getByTitle('查看连接统计')))
  expect(screen.getByText('连接统计')).toBeVisible()
  expect(screen.getByText(/^curl ·/)).toBeVisible()
  expect(screen.getByText(/^chrome ·/)).toBeVisible()
  expect(screen.getByText('proxy → node1')).toBeVisible()
  const sort = screen.getByLabelText('排序依据')
  fireEvent.change(sort, { target: { value: 'download' } })
  expect(screen.getAllByText(/^(curl|chrome) ·/)[0]).toHaveTextContent('chrome')
  const filter = screen.getByLabelText('来源')
  fireEvent.change(filter, { target: { value: '192.0.2.1' } })
  expect(screen.queryByText(/^chrome ·/)).toBeNull()
  fireEvent.change(filter, { target: { value: '' } })
  const search = screen.getByPlaceholderText('搜索目标、来源、规则、出口、进程')
  fireEvent.change(search, { target: { value: 'CURL' } })
  expect(screen.queryByText('203.0.113.5:80')).toBeNull()
  fireEvent.click(screen.getByText('example.com:443'))
  expect(screen.getByText('/usr/bin/curl (root)')).toBeVisible()
  expect(screen.getByText('curl')).toBeVisible()
  await act(async () => fireEvent.click(screen.getByTitle('关闭连接')))
  expect(screen.queryByText('example.com:443')).toBeNull()
  fireEvent.change(search, { target: { value: '' } })
  expect(screen.getByText('203.0.113.5:80')).toBeVisible()
  await act(async () => fireEvent.click(screen.getByTitle('关闭全部连接')))
  expect(screen.queryByText('203.0.113.5:80')).toBeNull()
  expect(api.writes).toEqual([
    ['DELETE', '/api/clash/connections/a%2Fb%20%3F%23', undefined],
    ['DELETE', '/api/clash/connections', undefined],
  ])
})

it('shows each listed program once in connection rules', async () => {
  const api = await panel()
  const rules = [
    [
      'process_name=[curl curl (deleted) ssh ssh (deleted)] process_path=[/opt/My App/app /opt/My App/app (deleted)] => route(proxy)',
      'process_name=[curl ssh] process_path=[/opt/My App/app] => route(proxy)',
    ],
    ['process_path=[/opt/ab b (deleted) /usr/bin/a /usr/bin/a (deleted)]', 'process_path=[/opt/ab b (deleted) /usr/bin/a]'],
    ['domain_suffix=example.com => route(proxy)', 'domain_suffix=example.com => route(proxy)'],
  ]
  api.connections = rules.map(([rule], id) => ({ id: String(id), rule, chains: ['proxy'], metadata: {} }))
  await act(async () => fireEvent.click(screen.getByTitle('查看连接统计')))
  for (const [, shown] of rules) expect(screen.getByText(shown)).toBeVisible()
})

it('uses translated connection errors for controller failures', async () => {
  const api = await panel()
  api.connectionsError = true
  await act(async () => fireEvent.click(screen.getByTitle('查看连接统计')))
  expect(screen.getByText('连接统计获取失败 (502)')).toBeVisible()
  api.connectionsError = false
  api.connections = [{ id: 'one', metadata: { processPath: '/usr/bin/curl (root)' } }]
  await poll()
  api.connectionsError = true
  await act(async () => fireEvent.click(screen.getByTitle('关闭连接')))
  await act(async () => fireEvent.click(screen.getByTitle('关闭全部连接')))
  expect(screen.getByText('关闭连接失败 (502)')).toBeVisible()
  expect(screen.getByText('关闭全部连接失败 (502)')).toBeVisible()
  expect(screen.queryByText(/Internal controller error/)).toBeNull()
})

it('keeps the badge, large dot and title in sync as status changes', async () => {
  const api = await panel()
  api.configured = true
  for (const [status, state, badge, title] of [
    [{ running: false, initializing: true }, 'initializing', '初始化中', 'Sing-box 初始化中'],
    [{ running: true, core_unresponsive_secs: 30 }, 'unresponsive', '没有响应', 'sing-box 没有响应'],
    [{ running: true, node_health: { state: 'all_down' } }, 'nodeDown', '节点不可用', '节点不可用'],
    [{ running: true }, 'running', '运行中', 'Sing-box 运行中'],
    [{ running: false, recovery: { state: 'waiting' } }, 'interrupted', '已中断', 'Sing-box 已中断'],
    [{ running: false }, 'stopped', '已停止', 'Sing-box 已停止'],
  ]) {
    api.status = status
    await poll()
    expect(document.querySelector('.run-badge')).toHaveTextContent(badge)
    expect(document.querySelector('.run-badge')).toHaveClass(state)
    expect(document.querySelector('.status-pill-icon')).toHaveClass(state)
    expect(document.querySelector('.status-title')).toHaveTextContent(title)
  }
})

it('sends one restart, keeps the button busy across polls and refreshes the proxy views', async () => {
  const restart = deferred()
  const api = await panel({ pending: { '/api/service/restart': restart.promise } })
  expect(screen.queryByRole('button', { name: '重启 sing-box' })).not.toBeInTheDocument()
  api.status.core_unresponsive_secs = 34
  await poll()
  const button = screen.getByRole('button', { name: '重启 sing-box' })
  act(() => {
    fireEvent.click(button)
    fireEvent.click(button)
  })
  expect(button).toBeDisabled()
  expect(button).toHaveAttribute('aria-busy', 'true')
  expect(button.querySelector('.spin')).toBeInTheDocument()
  expect(fetch.mock.calls.filter(([url]) => url === '/api/service/restart')).toHaveLength(1)
  api.status = { running: true, mode: 'global', pid: 12 }
  await poll()
  expect(button).toBeDisabled()
  fetch.mockClear()
  await act(async () => restart.resolve())
  expect(api.writes).toEqual([['POST', '/api/service/restart', undefined]])
  expect(screen.getByText('sing-box 已重启')).toBeInTheDocument()
  expect(fetch.mock.calls.map(([url]) => url)).toEqual(expect.arrayContaining(['/api/status', '/api/proxies', '/api/clash/proxies']))
  expect(button).not.toBeInTheDocument()
})

it('offers the same restart for a leftover core and shows a failed request', async () => {
  const api = await panel()
  api.status = { running: false, leftover_core_pid: 14, recovery: { state: 'gave_up' } }
  await poll()
  fetch.mockClear()
  fetch.mockResolvedValueOnce(Response.json({ success: false, message: 'Cannot restart' }, { status: 409 }))
  await act(async () => click('结束并重新启动'))
  expect(fetch.mock.calls[0]).toEqual(['/api/service/restart', expect.objectContaining({ method: 'POST' })])
  expect(screen.getByText('Cannot restart')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: '结束并重新启动' })).toBeEnabled()
  expect(fetch).toHaveBeenCalledWith('/api/status')
})

const leftoverRules = [
  '9000: from all fwmark 0x2024 goto 9002',
  'nftables: inet sing-box',
]

it('allows clearing when stopped even if the node list is empty', async () => {
  const api = await panel({ running: false })
  api.status = { running: false, mode: 'global', runtime: { phase: 'stopped' }, leftover_rules: leftoverRules }
  await poll()
  await act(async () => click('清理残留规则'))
  expect(api.writes).toEqual([
    ['POST', '/api/service/leftover-rules/clear', { rules: leftoverRules }],
  ])
})

it('immediately shows the offer after a refused start without exposing the raw conflict', async () => {
  const api = await panel()
  api.configured = true
  api.status = { running: false, mode: 'global', runtime: { phase: 'stopped' } }
  await poll()
  const error = 'Failed to start: ROUTING_IN_USE: busy'
  api.status = {
    ...api.status,
    leftover_rules: leftoverRules,
    runtime: { phase: 'failed', error },
    warning: error,
    recovery: { state: 'waiting', last_error: error },
  }
  fetch.mockResolvedValueOnce(Response.json({ success: false, message: error }, { status: 500 }))
  await act(async () => click('启动服务'))
  expect(screen.getByRole('button', { name: '清理并重新启动' })).toBeEnabled()
  expect(screen.queryByText(/ROUTING_IN_USE/)).not.toBeInTheDocument()
})

it('clears leftover rules and then uses the normal start after a failed start', async () => {
  const api = await panel()
  api.configured = true
  api.status = {
    running: false,
    mode: 'global',
    leftover_rules: leftoverRules,
    runtime: { phase: 'failed', error: 'Failed to start: ROUTING_IN_USE: busy' },
    recovery: { state: 'gave_up' },
  }
  await poll()
  await act(async () => click('清理并重新启动'))
  expect(api.writes).toEqual([
    ['POST', '/api/service/leftover-rules/clear', { rules: leftoverRules }],
    ['POST', '/api/service/start', undefined],
  ])
  expect(screen.getByText('残留网络规则已清理')).toBeInTheDocument()
})

it('clears leftover rules without starting while pool mode is running', async () => {
  const api = await panel()
  api.status = {
    running: true,
    mode: 'pool',
    pid: 11,
    leftover_rules: leftoverRules,
    runtime: { phase: 'ready' },
  }
  await poll()
  await act(async () => click('清理残留规则'))
  expect(api.writes).toEqual([
    ['POST', '/api/service/leftover-rules/clear', { rules: leftoverRules }],
  ])
})

it.each([
  ['zh', '清理并重新启动', '残留规则有变化，列表已更新。请核对后再点一次。'],
  ['en', 'Clear and restart', 'The leftover rules changed. Review the updated list and try again.'],
])('reloads the status and explains a leftover-rule list conflict in %s', async (locale, button, message) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const api = await panel()
  api.configured = true
  api.status = {
    running: false,
    mode: 'global',
    leftover_rules: leftoverRules,
    runtime: { phase: 'failed', error: 'Failed to start: NFT_TABLE_IN_USE: busy' },
  }
  await poll()
  fetch.mockResolvedValueOnce(Response.json({
    success: false,
    message: 'LEFTOVER_RULES_CHANGED: the leftover network rules changed',
  }, { status: 409 }))
  api.status = { ...api.status, leftover_rules: ['IPv6 9000: from all unreachable'] }
  const statusReads = fetch.mock.calls.filter(([url]) => url === '/api/status').length
  await act(async () => click(button))
  const clearCalls = fetch.mock.calls.filter(([url, options]) => url === '/api/service/leftover-rules/clear' && options?.method === 'POST')
  expect(clearCalls).toHaveLength(1)
  expect(JSON.parse(clearCalls[0][1].body)).toEqual({ rules: leftoverRules })
  expect(fetch.mock.calls.some(([url, options]) => url === '/api/service/start' && options?.method === 'POST')).toBe(false)
  expect(fetch.mock.calls.filter(([url]) => url === '/api/status').length).toBeGreaterThan(statusReads)
  expect(screen.getByText(message)).toBeInTheDocument()
  expect(screen.queryByText(/LEFTOVER_RULES_CHANGED/)).not.toBeInTheDocument()
  expect(screen.getByText('IPv6 9000: from all unreachable')).toBeInTheDocument()
  expect(screen.queryByText(leftoverRules[0])).not.toBeInTheDocument()
})

it('saves direct downloads, stays busy meanwhile and keeps the old state after an error', async () => {
  const api = await panel()
  const toggle = screen.getByRole('switch', { name: '允许直连服务商下载订阅' })
  expect(toggle).not.toBeChecked()
  const saving = deferred()
  api.directPending = saving.promise
  await act(async () => { fireEvent.click(toggle) })
  expect(api.writes.at(-1)).toEqual(['PUT', '/api/subs/direct', { enabled: true }])
  expect(toggle).toBeDisabled()
  expect(toggle).toHaveAttribute('aria-busy', 'true')
  await act(async () => { saving.resolve() })
  expect(toggle).toBeEnabled()
  expect(toggle).toBeChecked()
  expect(screen.queryByText(/下次启动代理后生效/)).not.toBeInTheDocument()

  api.directError = 'restart failed'
  await act(async () => { fireEvent.click(toggle) })
  expect(screen.getByText('无法更改直连下载设置：restart failed')).toBeInTheDocument()
  expect(toggle).toBeEnabled()
  expect(toggle).toBeChecked()
})

it.each([
  ['zh', '允许直连服务商下载订阅', '已保存。当前节点没有响应，下次启动代理后生效'],
  ['en', 'Allow direct subscription downloads', 'Saved. The current node does not answer, so this takes effect the next time the proxy starts'],
])('tells in %s that direct downloads wait for the next start', async (locale, name, note) => {
  window.localStorage.setItem(LOCALE_STORAGE_KEY, locale)
  const api = await panel()
  api.directData = { next_start: true }
  const toggle = screen.getByRole('switch', { name })
  await act(async () => { fireEvent.click(toggle) })
  expect(screen.getByText(note)).toBeInTheDocument()
  expect(toggle).toBeChecked()
  window.localStorage.removeItem(LOCALE_STORAGE_KEY)
})
