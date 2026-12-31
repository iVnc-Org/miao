import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { SubsCard } from './SubsCard.jsx'
import { translate } from '../i18n.jsx'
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

    const refresh = screen.getByRole('button', { name: '刷新' })
    const add = screen.getByRole('button', { name: '添加订阅' })
    expect(refresh.compareDocumentPosition(add) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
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
