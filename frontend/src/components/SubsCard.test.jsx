import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { SubsCard } from './SubsCard.jsx'
import { LOCALE_STORAGE_KEY, PrefsProvider, translate } from '../i18n.jsx'
import { refreshToast, subFailureText } from '../utils.js'

describe('SubsCard', () => {
  it('renders local subscriptions by display name without exposing the internal id', () => {
    render(
      <SubsCard
        subs={[{
          url: 'content://private-digest',
          name: '本地备用',
          local: true,
          state: 'cached',
          node_count: 12,
        }]}
        loadingAction=""
        onAddSub={vi.fn()}
        onDeleteSub={vi.fn()}
        onReplaceSub={vi.fn()}
        onRefreshSubs={vi.fn()}
        isInitializing={false}
      />
    )

    expect(screen.getByText('本地备用')).toBeInTheDocument()
    expect(screen.getByText('12 个节点 · 使用本地内容')).toBeInTheDocument()
    expect(screen.queryByText('content://private-digest')).not.toBeInTheDocument()
    expect(screen.queryByLabelText('替换订阅链接')).not.toBeInTheDocument()
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()

    const refresh = screen.getByRole('button', { name: '刷新' })
    const add = screen.getByRole('button', { name: '添加订阅' })
    expect(refresh.compareDocumentPosition(add) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('shows node age while off and sends hours or null from labelled controls', () => {
    const subs = [{ url: 'https://example.org/sub', state: 'cached', node_count: 12, updated_secs: 3 * 86400 }]
    const onScheduleChange = vi.fn()
    const props = { subs, onScheduleChange, running: true }
    const { rerender } = render(<SubsCard {...props} subUpdate={{ hours: null }} />)
    expect(screen.getByText('12 个节点 · 3 天前更新')).toBeInTheDocument()
    expect(screen.queryByRole('combobox')).not.toBeInTheDocument()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
    const toggle = screen.getByRole('switch', { name: '自动更新订阅' })
    expect(toggle).not.toBeChecked()
    expect(toggle).toHaveAccessibleDescription(/服务器有变化时代理会重启/)
    fireEvent.click(toggle)
    expect(onScheduleChange).toHaveBeenCalledWith(24)

    const subUpdate = { hours: 37, last: null, next_secs: 3600 }
    rerender(<SubsCard {...props} subUpdate={subUpdate} />)
    expect(toggle).toBeChecked()
    const interval = screen.getByRole('combobox', { name: '自动更新间隔' })
    expect(interval).toHaveDisplayValue('每 37 小时')
    expect(screen.getAllByRole('option').map((option) => option.textContent)).toEqual([
      '每 6 小时', '每 12 小时', '每 24 小时', '每 3 天', '每 7 天', '每 37 小时',
    ])
    expect(screen.getByRole('status')).toHaveTextContent('1 小时后再次更新')
    fireEvent.change(interval, { target: { value: '72' } })
    expect(onScheduleChange).toHaveBeenLastCalledWith(72)
    fireEvent.click(toggle)
    expect(onScheduleChange).toHaveBeenLastCalledWith(null)
    rerender(<SubsCard {...props} subUpdate={subUpdate} loadingAction="refreshSubs" />)
    expect(toggle).toBeDisabled()
    expect(interval).toBeDisabled()
  })

  it('shows the latest scheduled outcome, selection loss and paused state on subsequent polls', () => {
    const subs = [{ url: 'https://example.org/sub', state: 'ok', node_count: 9, updated_secs: 1 }]
    const last = { result: 'updated', ago_secs: 30, selection_lost: { previous: 'old', current: 'new' } }
    const { rerender } = render(<SubsCard subs={subs} running subUpdate={{ hours: 24, last, next_secs: 86400 }} />)
    expect(screen.getByText('9 个节点 · 刚刚更新')).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('已更新节点（刚刚）')
    expect(screen.getByRole('status')).toHaveTextContent('之前选择的节点「old」已不在订阅中，现在使用「new」')
    expect(screen.getByRole('status')).toHaveTextContent('1 天后再次更新')
    rerender(<SubsCard subs={subs} running={false} subUpdate={{
      hours: 24, last: { result: 'unchanged', ago_secs: 7200 }, next_secs: null,
    }} />)
    expect(screen.getByRole('status')).toHaveTextContent('节点无变化（2 小时前） · 代理停止时不更新')
  })

  it('shows the failure, age of retained nodes and retry in English', () => {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
    const subs = [{
      url: 'https://example.com/sub', state: 'expired', node_count: 5, updated_secs: 86400,
      failure: { kind: 'node_dead', node: 'A' },
    }]
    render(<PrefsProvider><SubsCard subs={subs} running subUpdate={{
      hours: 6, last: { result: 'failed', ago_secs: 60 }, next_secs: 540,
    }} /></PrefsProvider>)
    expect(screen.getByText('Auto-update')).toBeVisible()
    expect(screen.getByRole('switch', { name: 'Auto-update subscriptions' })).toBeChecked()
    expect(screen.getByRole('combobox')).toHaveDisplayValue('Every 6 hours')
    expect(screen.getByText(/stop the proxy before refreshing/)).toHaveTextContent('still using 5 nodes · updated 1 day ago')
    expect(screen.getByRole('status')).toHaveTextContent('Update failed 1 minute ago · Next update in 9 minutes')
  })
  it('shows genuine parsing failures as warnings while retaining successful nodes', () => {
    render(<SubsCard
      subs={[{ url: 'content://test', local: true, state: 'ok', node_count: 13, error: '1 invalid entry' }]}
      loadingAction="" onAddSub={vi.fn()} onDeleteSub={vi.fn()} onReplaceSub={vi.fn()}
      onRefreshSubs={vi.fn()} isInitializing={false}
    />)
    expect(screen.getByText('1 invalid entry')).toHaveClass('warning')
  })

  it('keeps compatibility details separate from the successful subscription status', () => {
    render(<SubsCard
      subs={[{ url: 'content://test', local: true, state: 'ok', node_count: 37, details: [
        'URI line #13: fastopen is not applicable to QUIC and was ignored',
        '2 ordinary or ambiguous HTTP(S) web links skipped',
      ] }]}
      loadingAction="" onAddSub={vi.fn()} onDeleteSub={vi.fn()} onReplaceSub={vi.fn()}
      onRefreshSubs={vi.fn()} isInitializing={false}
    />)
    expect(screen.getByText('成功解析 37 个节点 · 本地内容')).toHaveClass('success')
    expect(screen.getByText('解析详情')).toBeInTheDocument()
    expect(screen.getByText(/第 13 行/)).toBeInTheDocument()
    expect(screen.getByText(/已跳过 2 条/)).toBeInTheDocument()
    expect(screen.getByText('解析详情').closest('details')).not.toHaveAttribute('open')
  })

  it('renders a structured failure reason, retained count, and replace action', () => {
    render(<SubsCard
      subs={[{
        url: 'https://user:secret@example.com:8443/private/path?token=secret',
        local: false,
        state: 'expired',
        node_count: 4,
        failure: { kind: 'link_gone', http_status: 404 },
      }]}
      loadingAction="" onAddSub={vi.fn()} onDeleteSub={vi.fn()} onReplaceSub={vi.fn()}
      onRefreshSubs={vi.fn()} isInitializing={false}
    />)

    expect(screen.getByText(/服务商答复链接不存在（HTTP 404）/)).toBeInTheDocument()
    expect(screen.getByText(/仍在使用 4 个节点/)).toBeInTheDocument()
    expect(screen.getByLabelText('替换订阅链接')).toBeInTheDocument()
    expect(screen.queryByText(/secret|private\/path/)).not.toBeInTheDocument()
  })

  it('renders zero retained nodes as no nodes yet', () => {
    render(<SubsCard
      subs={[{
        url: 'https://example.com/sub',
        local: false,
        state: 'expired',
        node_count: 0,
        failure: { kind: 'no_network' },
      }]}
      loadingAction="" onAddSub={vi.fn()} onDeleteSub={vi.fn()} onReplaceSub={vi.fn()}
      onRefreshSubs={vi.fn()} isInitializing={false}
    />)

    expect(screen.getByText(/当前网络不通/)).toBeInTheDocument()
    expect(screen.getByText(/还没有节点/)).toBeInTheDocument()
    expect(screen.getByLabelText('替换订阅链接')).toBeInTheDocument()
  })

  it('formats every failure kind as text in Chinese and English', () => {
    const kinds = [
      'link_gone', 'access_denied', 'rate_limited', 'provider_error', 'no_nodes',
      'dns', 'certificate', 'connect', 'timeout', 'node_dead', 'no_network', 'local', 'unknown',
    ]
    for (const kind of kinds) {
      for (const failure of [
        { kind, http_status: 503, node: 'node-a' },
        { kind, node: 'node-a' },
      ]) {
        const zh = subFailureText(failure, (key, vars) => translate('zh', key, vars))
        const en = subFailureText(failure, (key, vars) => translate('en', key, vars))
        expect(zh).not.toBe(`subs.failure${kind}`)
        expect(en).not.toBe(zh)
        expect(en.length).toBeGreaterThan(10)
        expect(en).not.toMatch(/[\u3000-\u303f\uff00-\uffef]/)
        expect(en).not.toContain('(HTTP )')
      }
    }
  })

  it('shortens foreign node names in failure text', () => {
    const longName = 'very-long-node-name-'.repeat(5)
    const zh = subFailureText(
      { kind: 'node_dead', node: longName },
      (key, vars) => translate('zh', key, vars)
    )
    expect(zh).not.toContain(longName)
    expect(zh).toContain('…')
  })

  it('offers direct downloads below the schedule and shows the busy state', () => {
    const remote = [{ url: 'https://example.org/sub', state: 'ok', node_count: 1 }]
    const onDirectChange = vi.fn()
    const { rerender } = render(<SubsCard subs={remote} running subDirect={false} onDirectChange={onDirectChange} />)
    const toggle = screen.getByRole('switch', { name: '允许直连服务商下载订阅' })
    expect(screen.getAllByRole('switch')[1]).toBe(toggle)
    expect(toggle).not.toBeChecked()
    expect(toggle).toHaveAccessibleDescription('节点连不上服务商时，绕过代理直接下载。服务商和本地网络会看到你的真实 IP。切换会重启代理，连接短暂中断。')
    fireEvent.click(toggle)
    expect(onDirectChange).toHaveBeenLastCalledWith(true)
    rerender(<SubsCard subs={remote} running={false} subDirect onDirectChange={onDirectChange} />)
    expect(toggle).toBeChecked()
    fireEvent.click(toggle)
    expect(onDirectChange).toHaveBeenLastCalledWith(false)
    rerender(<SubsCard subs={remote} subDirect loadingAction="subDirect" />)
    expect(toggle).toBeDisabled()
    expect(toggle).toHaveAttribute('aria-busy', 'true')
    rerender(<SubsCard subs={remote} subDirect scheduleBusy />)
    expect(toggle).toBeDisabled()
    expect(toggle).not.toHaveAttribute('aria-busy')
    rerender(<SubsCard subs={[{ url: 'content://a', local: true, state: 'ok', node_count: 1 }]} />)
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()
  })

  it('tells in English that a download was direct or that the direct attempt failed too', () => {
    window.localStorage.setItem(LOCALE_STORAGE_KEY, 'en')
    render(<PrefsProvider><SubsCard subs={[
      { url: 'https://a.example/sub', state: 'ok', node_count: 1, details: ['Downloaded directly from the provider without the proxy'] },
      {
        url: 'https://b.example/sub', state: 'expired', node_count: 2,
        failure: { kind: 'node_dead', node: 'A', direct: { kind: 'access_denied', http_status: 403 } },
      },
    ]} /></PrefsProvider>)
    expect(screen.getByRole('switch', { name: 'Allow direct subscription downloads' })).toBeVisible()
    expect(screen.getByText('The download through the node did not succeed, so this was downloaded without the proxy.')).toBeInTheDocument()
    expect(screen.getByText(/node "A" is not responding/)).toHaveTextContent(
      '; the direct attempt also failed: The provider denied access (HTTP 403); the link may have expired; still using 2 nodes'
    )
  })

  it('adds the direct reason without a node name in Chinese', () => {
    const zh = (key, vars) => translate('zh', key, vars)
    expect(zh('subs.detailDirect')).toBe('经过节点下载没有成功，本次绕过代理直接下载。')
    expect(subFailureText({ kind: 'connect', node: 'A', direct: { kind: 'timeout' } }, zh)).toBe(
      '通过节点「A」连接不到订阅服务器，可换一个节点再刷新；直连也失败：订阅服务器没有及时答复'
    )
  })

  it('builds refresh toasts from structured data', () => {
    const zh = (key, vars) => translate('zh', key, vars)
    expect(refreshToast({ failed: [], total: 1, nodes_changed: false }, zh, 2)).toEqual({
      message: '订阅已刷新，节点没有变化',
      tone: 'success',
    })
    const one = refreshToast({
      failed: [{ host: 'example.com', failure: { kind: 'rate_limited', http_status: 429 } }],
      total: 1,
      nodes_changed: false,
    }, zh, 2)
    expect(one.message).toContain('请求过于频繁（HTTP 429）')
    expect(one.message).toContain('已有节点保留')
    expect(one.tone).toBe('info')
    const several = refreshToast({
      failed: [
        { host: 'a.example.com', failure: { kind: 'no_network' } },
        { host: 'b.example.com', failure: { kind: 'no_network' } },
      ],
      total: 3,
      nodes_changed: false,
      selection_lost: { previous: 'old-node', current: 'new-node' },
    }, zh, 0)
    expect(several.message).toContain('3 个订阅中 2 个刷新失败')
    expect(several.message).toContain('当前网络不通')
    expect(several.message).toContain('之前选择的节点「old-node」已不在订阅中，现在使用「new-node」')
    expect(several.tone).toBe('error')

    const en = (key, vars) => translate('en', key, vars)
    const english = refreshToast({
      failed: [
        { host: 'a.example.com', failure: { kind: 'no_network' } },
        { host: 'b.example.com', failure: { kind: 'no_network' } },
      ],
      total: 2,
      nodes_changed: false,
    }, en, 2)
    expect(english.message).toContain(': The network is unavailable')
    expect(english.message).toContain('; existing nodes kept')
    expect(english.message).not.toMatch(/[\u3000-\u303f\uff00-\uffef]/)
  })

})
