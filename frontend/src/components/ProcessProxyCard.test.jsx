import { act, fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ProcessProxyCard } from './ProcessProxyCard.jsx'
import { LOCALE_STORAGE_KEY, PrefsProvider } from '../i18n.jsx'

const field = () => screen.getByLabelText('进程/命令名')
const click = (name) => fireEvent.click(screen.getByRole('button', { name }))
const change = (value) => fireEvent.change(field(), { target: { value } })
const result = (names = [], programs = [], observing = true) => Response.json({
  success: true, data: { observing, names, programs },
})
const program = (name, proxy = 0, direct = 0, last_at = 0) => ({
  name, path: `/usr/bin/${name}`, running: true, seen: true, replaced: false, proxy, direct, last_at,
})
const advance = (ms) => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')))
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

function renderProcessProxyCard(props = {}) {
  return render(
    <ProcessProxyCard
      proxyMode="process"
      config={{
        mode: 'blacklist',
        match: { names: [], paths: [], path_regex: [] },
        dns_follow_process: true,
        bypass_action: 'bypass',
      }}
      loading={false}
      disabled={false}
      onSave={vi.fn()}
      showToast={vi.fn()}
      {...props}
    />
  )
}

describe('ProcessProxyCard', () => {
  it.each([false, true])('scrolls into view only when starting setup off screen (reduced motion=%s)', (reduced) => {
    vi.stubGlobal('matchMedia', (query) => ({ matches: reduced && query === '(prefers-reduced-motion: reduce)' }))
    const { rerender } = renderProcessProxyCard()
    const card = field().closest('section')
    card.scrollIntoView = vi.fn()
    const rect = vi.spyOn(card, 'getBoundingClientRect').mockReturnValue({ top: 10, bottom: 310 })
    const setup = (active) => rerender(<ProcessProxyCard proxyMode="process" modeSetup={active} />)
    setup(true)
    expect(card.scrollIntoView).not.toHaveBeenCalled()
    setup(false)
    rect.mockReturnValue({ top: window.innerHeight + 50, bottom: window.innerHeight + 350 })
    setup(true)
    expect(card.scrollIntoView).toHaveBeenCalledWith({ block: 'start', behavior: reduced ? 'auto' : 'smooth' })
    setup(true)
    change('abc')
    expect(card.scrollIntoView).toHaveBeenCalledTimes(1)
  })

  it('submits process names as a normalized list', async () => {
    const user = userEvent.setup()
    const onSave = vi.fn()

    renderProcessProxyCard({ onSave })

    await user.type(screen.getByLabelText('进程/命令名'), 'curl, git-remote-https')
    await user.click(screen.getByRole('button', { name: /保存/ }))

    expect(onSave).toHaveBeenCalledWith(expect.objectContaining({
      mode: 'blacklist',
      match: expect.objectContaining({
        names: ['curl', 'git-remote-https'],
      }),
      dns_follow_process: true,
      bypass_action: 'bypass',
    }))
    expect(onSave.mock.calls[0][0]).not.toHaveProperty('enabled')
  })

  it('rejects command lines in the process name field', async () => {
    const user = userEvent.setup()
    const onSave = vi.fn()
    const showToast = vi.fn()

    renderProcessProxyCard({ onSave, showToast })

    await user.type(screen.getByLabelText('进程/命令名'), 'git clone https://example.com/repo.git')
    await user.click(screen.getByRole('button', { name: /保存/ }))

    expect(onSave).not.toHaveBeenCalled()
    expect(showToast).toHaveBeenCalledWith(
      '进程名不支持命令参数或空格：git clone https://example.com/repo.git',
      'error',
    )
  })
})

describe('program names', () => {
  it.each([
    ['link', 'python3', 'python3.12', 'python3 只是链接，实际程序名是 python3.12'],
    ['case', 'code', 'Code', 'code 的大小写不同，实际程序名是 Code'],
    ['script', 'app.py', 'python3.12', 'app.py 是脚本，实际运行的是 python3.12'],
    ['truncated', 'longprogramname', 'longprogramname-extra', 'longprogramname 可能被截短了，完整程序名是 longprogramname-extra'],
  ])('explains %s and only replaces the selected name in order', async (state, name, target, text) => {
    const onSave = vi.fn()
    fetch.mockResolvedValueOnce(result([{ state, name, target }]))
    renderProcessProxyCard({ config: { match: { names: ['curl', name, 'ssh'] } }, onSave })
    expect((await screen.findByText(text)).closest('li')).toHaveClass('warning')
    change(`curl, ${name}, ssh, ${name}, curl`)
    click(`改用 ${target}`)
    expect(field()).toHaveValue(`curl, ${target}, ssh`)
    expect(screen.getByText('未保存')).toBeVisible()
    expect(onSave).not.toHaveBeenCalled()
    click('保存')
    expect(onSave.mock.calls[0][0].match.names).toEqual(['curl', target, 'ssh'])
  })

  it('adds the HTTPS helper alongside git and leaves a quiet explanation for included targets', async () => {
    const diagnoses = [
      { name: 'git', state: 'helper', target: 'git-remote-http' },
      { name: 'Curl', state: 'case', target: 'curl' },
    ]
    fetch.mockResolvedValueOnce(result(diagnoses))
    renderProcessProxyCard({ config: { match: { names: ['git', 'Curl', 'curl'] } } })
    const git = await screen.findByText('git 通过 HTTPS 联网时，实际程序是 git-remote-http')
    const curl = screen.getByText(/Curl 的大小写不同/).closest('li')
    expect(curl).not.toHaveClass('warning')
    expect(within(curl).queryByRole('button')).toBeNull()
    click('加入 git-remote-http')
    expect(field()).toHaveValue('git, Curl, curl, git-remote-http')
    expect(git.closest('li')).not.toHaveClass('warning')
    expect(within(git.closest('li')).queryByRole('button')).toBeNull()
  })

  it('explains launchers, idle and unknown names without offering changes', async () => {
    const diagnoses = [
      { name: 'google-chrome', state: 'script' },
      { name: 'ssh', state: 'idle' },
      { name: 'absent', state: 'unknown' },
    ]
    fetch.mockResolvedValueOnce(result(diagnoses))
    renderProcessProxyCard({ config: { match: { names: diagnoses.map((item) => item.name) } } })
    expect(await screen.findByText(/google-chrome 是启动脚本/)).toBeVisible()
    expect(screen.getByText(/ssh：还没有看到它联网/)).toBeVisible()
    expect(screen.getByText(/absent：没有找到这个程序/)).toBeVisible()
    expect(within(screen.getAllByRole('list')[0]).queryByRole('button')).toBeNull()
    expect(screen.getByText('程序联网后会出现在这里。')).toBeVisible()
  })

  it.each([
    ['zh', '程序文件已更新，仍按名单处理；重新打开 chrome 后使用新版本'],
    ['en', 'The program file was updated. The rule still applies; restart chrome to use the new version.'],
  ])('says in %s that a replaced file keeps its rule, as information and only for listed names', async (locale, text) => {
    localStorage.setItem(LOCALE_STORAGE_KEY, locale)
    try {
      const replaced = (name) => ({ ...program(name), path: `/opt/${name} (deleted)`, replaced: true })
      fetch.mockResolvedValueOnce(result([{ name: 'chrome', state: 'replaced' }], [replaced('chrome'), replaced('by-regex')]))
      render(
        <PrefsProvider>
          <ProcessProxyCard proxyMode="process" config={{ match: { names: ['chrome'], path_regex: ['by-regex$'] } }} />
        </PrefsProvider>
      )
      const check = (await screen.findByText(text)).closest('li')
      expect(check).not.toHaveClass('warning')
      expect(check.querySelector('.lucide-info')).toBeVisible()
      expect(check.closest('ul').children).toHaveLength(1)
      expect(screen.getByText('chrome', { selector: 'li strong' })).toBeVisible()
      expect(screen.getByText('by-regex', { selector: 'li strong' })).toBeVisible()
    } finally {
      localStorage.removeItem(LOCALE_STORAGE_KEY)
    }
  })

  it('marks only contradictory exits and keeps both counts and the seen-only state', async () => {
    const names = ['curl', 'ssh', 'firefox', 'busybox']
    fetch.mockResolvedValueOnce(result(names.map((name) => ({ name, state: 'matched' })), [
      program('curl', 3), program('ssh', 0, 2), program('firefox', 4, 1), program('busybox'),
    ]))
    renderProcessProxyCard({ config: { mode: 'whitelist', match: { names } } })
    const proxy = (await screen.findByText('curl：走代理 3 次')).closest('li')
    const direct = screen.getByText('ssh：直连 2 次').closest('li')
    expect(proxy).not.toHaveClass('warning')
    expect(direct).toHaveClass('warning')
    expect(screen.getByText('firefox：走代理 4 次 · 直连 1 次').closest('li')).not.toHaveClass('warning')
    expect(screen.getByText('busybox：已看到联网，出口还没有记录')).toBeVisible()
    expect(screen.getByText(/局域网地址始终直连/)).toBeVisible()
    click('黑名单')
    expect(proxy).toHaveClass('warning')
    expect(direct).not.toHaveClass('warning')
    expect(screen.getAllByLabelText('请注意')).toHaveLength(1)
  })

  it('shows uncounted system bypass only for seen programs in the saved blacklist', async () => {
    vi.useFakeTimers()
    const names = ['chrome', 'idle', 'curl']
    const programs = [
      { ...program('chrome'), running: false },
      { ...program('idle'), seen: false },
      program('curl', 0, 2),
      program('added'),
    ]
    const report = (draft) => result(draft.map((name) => ({ name, state: 'matched' })), programs)
    fetch.mockResolvedValueOnce(report(names)).mockResolvedValueOnce(report([...names, 'added']))
    await act(async () => renderProcessProxyCard({ config: { mode: 'blacklist', match: { names } } }))
    const bypass = '直连（系统直接放行，不计次数）'
    const listRow = (name) => screen.getByTitle(`/usr/bin/${name}`).closest('li')
    expect(listRow('chrome')).toHaveTextContent(bypass)
    expect(listRow('chrome').querySelector('.lucide-circle-check')).toBeVisible()
    expect(screen.getByText(`chrome：${bypass}`).closest('li')).toHaveClass('matched')
    expect(listRow('idle')).toHaveTextContent('改动后还没有联网')
    expect(screen.getByText('idle：改动后还没有联网')).toBeVisible()
    expect(listRow('curl')).toHaveTextContent('直连 2 次')
    expect(screen.getByText('curl：直连 2 次')).toBeVisible()
    click('加入名单')
    await advance(300)
    expect(screen.getByText('added：已看到联网，出口还没有记录')).toBeVisible()
    expect(listRow('added')).toHaveTextContent('已看到联网，出口还没有记录')
    click('白名单')
    expect(screen.getByText(`chrome：${bypass}`).closest('li')).toHaveClass('matched')
    fireEvent.click(within(listRow('chrome')).getByRole('button'))
    expect(listRow('chrome')).toHaveTextContent(bypass)
  })

  it.each([['blacklist', 'direct'], ['whitelist', 'bypass']])(
    'does not infer bypass for saved %s with %s', async (mode, bypass_action) => {
      fetch.mockResolvedValueOnce(result([{ name: 'chrome', state: 'matched' }], [program('chrome')]))
      renderProcessProxyCard({ config: { mode, bypass_action, match: { names: ['chrome'] } } })
      await screen.findByTitle('/usr/bin/chrome')
      click('黑名单')
      expect(screen.getByText('chrome：已看到联网，出口还没有记录')).toBeVisible()
      expect(screen.getByText('已看到联网，出口还没有记录')).toBeVisible()
    }
  )

  it.each([[false, false], [true, true]])('hides exits when observing=%s and modeSetup=%s', async (observing, modeSetup) => {
    fetch.mockResolvedValueOnce(result([{ name: 'curl', state: 'matched' }], [program('curl', 4, 1)], observing))
    renderProcessProxyCard({ config: { match: { names: ['curl'] } }, modeSetup })
    expect(await screen.findByText('curl：正在运行')).toBeVisible()
    expect(screen.getByTitle('/usr/bin/curl')).toBeVisible()
    expect(screen.queryByText(/走代理|直连 1 次|记录到出口/)).toBeNull()
  })

  it('sorts listed programs first, searches, and adds or removes only in the draft', async () => {
    const onSave = vi.fn()
    const programs = Array.from({ length: 10 }, (_, i) => program(`app${i}`, 0, 0, i))
    fetch.mockResolvedValueOnce(result([], programs))
    renderProcessProxyCard({ config: { match: { names: ['app2'], paths: ['/saved'] } }, onSave })
    const search = await screen.findByRole('searchbox')
    const paths = () => screen.getAllByTitle(/^\/usr\/bin\//).map((p) => p.textContent)
    expect(paths().slice(0, 3)).toEqual(['/usr/bin/app2', '/usr/bin/app9', '/usr/bin/app8'])
    fireEvent.change(search, { target: { value: 'BIN/APP4' } })
    expect(paths()).toEqual(['/usr/bin/app4'])
    click('加入名单')
    expect(field()).toHaveValue('app2, app4')
    fireEvent.change(search, { target: { value: 'app2' } })
    click('移出名单')
    expect(field()).toHaveValue('app4')
    expect(onSave).not.toHaveBeenCalled()
    click('保存')
    expect(onSave.mock.calls[0][0].match).toMatchObject({ names: ['app4'], paths: ['/saved'] })
  })

  it('uses the helper reported by this host for the short git chip', async () => {
    fetch.mockResolvedValueOnce(result([{ name: 'git', state: 'helper', target: 'git-remote-https' }]))
    renderProcessProxyCard()
    await screen.findByText('最近联网的程序')
    expect(fetch.mock.calls[0][0]).toBe('/api/programs?names=git')
    click('curl')
    click('git (https)')
    click('ssh')
    expect(field()).toHaveValue('curl, git-remote-https, ssh')
    expect(screen.queryByRole('button', { name: 'git' })).toBeNull()
  })

  it('debounces edits and discards late replies without replacing text, selection or list scroll', async () => {
    vi.useFakeTimers()
    let finishOld
    fetch.mockReturnValueOnce(new Promise((resolve) => { finishOld = resolve }))
    const programs = Array.from({ length: 14 }, (_, i) => program(`p${i}`))
    const current = () => result([{ name: 'curl', state: 'matched' }], [program('curl', 2), ...programs])
    fetch.mockImplementation(async () => current())
    renderProcessProxyCard()
    field().focus()
    change('cu')
    change('curl, ')
    field().setSelectionRange(2, 3)
    expect(fetch).toHaveBeenCalledTimes(1)
    await advance(300)
    expect(fetch).toHaveBeenCalledTimes(2)
    expect(new URL(fetch.mock.calls[1][0], location.href).searchParams.get('names')).toBe('curl,git')
    const list = screen.getByTitle('/usr/bin/curl').closest('ul')
    list.scrollTop = 105
    await act(async () => finishOld(result([], [program('stale')])))
    expect(screen.queryByText('stale')).toBeNull()
    await advance(5000)
    expect(fetch).toHaveBeenCalledTimes(3)
    expect(screen.getByText('curl：走代理 2 次')).toBeVisible()
    expect(field()).toHaveFocus()
    expect(field()).toHaveValue('curl, ')
    expect([field().selectionStart, field().selectionEnd]).toEqual([2, 3])
    expect(screen.getByTitle('/usr/bin/curl').closest('ul').scrollTop).toBe(105)
  })

  it('polls only while visible and shown, and keeps edits and suggestions usable on failure', async () => {
    vi.useFakeTimers()
    let hidden = true
    vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hidden)
    const onSave = vi.fn()
    fetch.mockResolvedValueOnce(result([], [program('app')]))
    const { rerender } = renderProcessProxyCard({ onSave })
    await advance(10000)
    expect(fetch).not.toHaveBeenCalled()
    hidden = false
    await act(async () => document.dispatchEvent(new Event('visibilitychange')))
    expect(screen.getByTitle('/usr/bin/app')).toBeVisible()
    field().focus()
    change('custom')
    await advance(300)
    expect(screen.getByTitle('/usr/bin/app')).toBeVisible()
    await advance(5000)
    expect(screen.queryByText('最近联网的程序')).toBeNull()
    expect(field()).toHaveFocus()
    click('git (https)')
    expect(field()).toHaveValue('custom, git-remote-http, git-remote-https')
    click('保存')
    expect(onSave).toHaveBeenCalledOnce()
    rerender(<ProcessProxyCard proxyMode="global" />)
    await advance(10000)
    expect(fetch).toHaveBeenCalledTimes(3)
  })

  it('preserves a focused search and list position through a failed poll and recovery', async () => {
    vi.useFakeTimers()
    const programs = Array.from({ length: 14 }, (_, i) => program(`item${i}`))
    fetch.mockResolvedValueOnce(result([], programs))
      .mockResolvedValueOnce(new Response(null, { status: 502 }))
      .mockResolvedValueOnce(result([], programs))
      .mockRejectedValueOnce(new Error('offline'))
      .mockResolvedValueOnce(Response.json({ success: false }))
      .mockResolvedValueOnce(result([], programs))
    await act(async () => renderProcessProxyCard())
    const search = screen.getByRole('searchbox')
    await act(async () => search.focus())
    fireEvent.change(search, { target: { value: 'item' } })
    const list = screen.getByTitle('/usr/bin/item1').closest('ul')
    fireEvent.scroll(list, { target: { scrollTop: 140 } })
    await advance(5000)
    expect(screen.getByTitle('/usr/bin/item1').closest('ul')).toBe(list)
    expect(list.scrollTop).toBe(140)
    expect(search).toHaveFocus()
    await advance(10000)
    expect(screen.getByTitle('/usr/bin/item1').closest('ul')).toBe(list)
    await advance(5000)
    expect(screen.queryByText('item1')).toBeNull()
    await advance(5000)
    expect(search).toHaveValue('item')
    expect(search).toHaveFocus()
    expect(screen.getByTitle('/usr/bin/item1').closest('ul').scrollTop).toBe(140)
  })

  it('hides exits and bypass from the previous core even if the first poll fails', async () => {
    const config = { mode: 'blacklist', match: { names: ['curl', 'chrome'] } }
    const names = config.match.names.map((name) => ({ name, state: 'matched' }))
    fetch.mockResolvedValueOnce(result(names, [program('curl', 0, 4), program('chrome')]))
    const { rerender } = renderProcessProxyCard({ config, corePid: 11 })
    expect(await screen.findByText('curl：直连 4 次')).toBeVisible()
    expect(screen.getByText(/^chrome：直连（系统直接放行/)).toBeVisible()
    await act(async () => rerender(<ProcessProxyCard proxyMode="process" config={config} corePid={12} />))
    expect(screen.getByTitle('/usr/bin/curl')).toBeVisible()
    expect(screen.queryByText(/直连 4 次|系统直接放行/)).toBeNull()
    expect(screen.getByText('curl：正在运行')).toBeVisible()
  })
})
