import { memo, useLayoutEffect, useRef, useState } from 'react'
import { Radio, Zap, LoaderCircle, Plus } from 'lucide-react'
import { Button, SectionCard } from './ui.jsx'
import {
  classNames,
  formatDelay,
  getDelayTone,
  serviceState,
  protocolLabel
} from '../utils.js'
import { useI18n } from '../i18n.jsx'

const ProxyTile = memo(function ProxyTile({
  nodeName,
  delay,
  isActive,
  isTesting,
  testingAll,
  disabled,
  onSwitchProxy,
  onTestDelay,
  group,
  testingLabel,
  timeoutLabel,
}) {
  return (
    <div
      className={classNames('proxy-tile', isActive && 'active', disabled && 'disabled')}
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-disabled={disabled}
      onClick={() => !disabled && onSwitchProxy(group, nodeName)}
      onKeyDown={(event) => {
        if (!disabled && event.target === event.currentTarget && (event.key === 'Enter' || event.key === ' ')) {
          event.preventDefault()
          onSwitchProxy(group, nodeName)
        }
      }}
    >
      <div className="proxy-tile-top" title={nodeName}>
        {isActive
          ? <div className="proxy-tag"><span className="proxy-tag-dot" /><span>{nodeName}</span></div>
          : <span className="proxy-node-name">{nodeName}</span>}
      </div>
      <button
        className={classNames('proxy-test-chip', getDelayTone(delay))}
        onClick={(event) => { event.stopPropagation(); onTestDelay(nodeName); }}
        disabled={disabled || isTesting || testingAll}
      >
        {isTesting
          ? <LoaderCircle size={10} className="spin" />
          : <Zap size={10} />}
        <span>{isTesting ? testingLabel : formatDelay(delay, timeoutLabel)}</span>
      </button>
    </div>
  )
})

function elapsedText(elapsedSecs, t) {
  const minutes = Math.floor((elapsedSecs || 0) / 60)
  return minutes < 1
    ? t('proxy.elapsedUnderMinute')
    : t('proxy.elapsedMinutes', { minutes })
}

const SORT_KEY = 'miao.proxy-sort.v1'

function storedSort() {
  try {
    return window.localStorage.getItem(SORT_KEY) === 'delay' ? 'delay' : 'provider'
  } catch {
    return 'provider'
  }
}

function delayOrder(delay) {
  if (!Number.isFinite(delay)) return Number.MAX_VALUE
  return delay < 0 ? Infinity : delay
}

export function ProxyCard({
  status,
  primaryGroup,
  primaryGroupName,
  interactive,
  currentNodeMeta,
  delays,
  testingNodes,
  progress,
  choosing,
  setupMessage,
  autoSwitchBusy,
  showToast,
  onTestDelay,
  onTestGroupDelays,
  onUseFastest,
  onSwitchProxy,
  onToggleAutoSwitch,
  onOpenAddNode
}) {
  const { t } = useI18n()
  const [search, setSearch] = useState('')
  const [sort, setSort] = useState(storedSort)
  const lastOrder = useRef({ sort, delays })
  useLayoutEffect(() => {
    if (!progress) lastOrder.current = { sort, delays }
  }, [progress, sort, delays])

  const nodes = [...new Set(primaryGroup?.all)]
  const nodeCount = nodes.length
  const showTools = nodeCount > 6
  const words = showTools ? search.toLowerCase().trim().split(/\s+/) : []
  const visible = nodes.filter((name) => words.every((word) => name.toLowerCase().includes(word)))
  const order = progress ? lastOrder.current : { sort, delays }
  if (showTools && order.sort === 'delay') {
    visible.sort((a, b) => delayOrder(order.delays[a]) - delayOrder(order.delays[b]))
  }

  const changeSort = (event) => {
    const next = event.target.value
    setSort(next)
    try {
      window.localStorage.setItem(SORT_KEY, next)
    } catch {
      // The selection still works with storage disabled.
    }
  }
  const currentNodeDelay = primaryGroup?.now && Object.hasOwn(delays, primaryGroup.now) ? delays[primaryGroup.now] : undefined
  const isTestingCurrent = testingNodes[primaryGroup?.now] === true
  const timeoutLabel = t('delay.timeout')
  const health = status.node_health || {}
  const autoSwitch = Boolean(health.auto_switch)
  const testDisabled = !interactive || !nodeCount || Boolean(progress || choosing) || Object.keys(testingNodes).length > 0
  const fastestButton = nodeCount >= 2 && (
    <Button tone="primary" size="sm" disabled={testDisabled} onClick={onUseFastest}>
      {t('proxy.useFastest')}
    </Button>
  )
  const autoSwitchDisabled = Boolean(autoSwitchBusy)
    || (status.running && !autoSwitch && nodeCount < 2)
  const healthNode = health.node || primaryGroup?.now || ''
  const healthActive = health.active || primaryGroup?.now || ''
  const state = serviceState(status)
  const unhealthy = state === 'nodeDown'
  let healthMessage = null
  if (health.state === 'down') {
    healthMessage = autoSwitch
      ? t('proxy.healthDownAuto', { node: healthNode })
      : t(nodeCount < 2 ? 'proxy.healthDownManualOne' : 'proxy.healthDownManual', {
        node: healthNode,
        elapsed: elapsedText(health.elapsed_secs, t),
      })
  } else if (health.state === 'switched') {
    healthMessage = t('proxy.healthSwitched', { node: healthNode, active: healthActive })
  } else if (health.state === 'all_down') {
    healthMessage = t('proxy.healthAllDown')
  }

  return (
    <SectionCard
      className={classNames('proxy-card', state)}
      bodyClassName="panel-body-tight"
      header={
        <div className="section-header">
          <div className="section-title-wrap">
            <Radio size={14} className="section-icon" />
            <span>{t('proxy.title')}</span>
          </div>
          <div className="section-header-actions">
            <Button
              tone="secondary"
              size="sm"
              icon={<Zap size={12} />}
              loading={Boolean(progress)}
              disabled={testDisabled}
              onClick={() => onTestGroupDelays(primaryGroupName, primaryGroup.all)}
            >
              {progress ? t('proxy.progress', progress) : t('proxy.testDelay')}
            </Button>
            {fastestButton}
          </div>
        </div>
      }
    >
      <button
        className="current-node-banner"
        onClick={() => primaryGroup?.now && onTestDelay(primaryGroup.now)}
        disabled={!interactive || !primaryGroup?.now || isTestingCurrent || Boolean(progress)}
      >
        <div className="banner-icon-wrap">
          <span className={classNames('banner-dot', unhealthy ? 'danger' : state !== 'running' && 'inactive')} />
        </div>
        <div className="banner-copy">
          <span className="banner-label">{t('proxy.currentNode')}</span>
          <strong>{primaryGroup?.now || t(state === 'unresponsive' ? 'proxy.unknown' : 'proxy.unselected')}</strong>
          <span className="banner-meta">
            {currentNodeMeta
              ? `${currentNodeMeta.server}:${currentNodeMeta.server_port} · ${protocolLabel(currentNodeMeta.node_type)}`
              : primaryGroup
                ? status.running ? t('proxy.fromGroup', { name: primaryGroupName }) : t('proxy.fromInventory')
                : t('proxy.noNodes')}
          </span>
        </div>
        <div className={classNames('banner-delay', getDelayTone(currentNodeDelay))}>
          {isTestingCurrent
            ? <LoaderCircle size={20} className="spin" />
            : <strong>{currentNodeDelay !== undefined && currentNodeDelay >= 0 ? currentNodeDelay : '--'}</strong>}
          <span>ms</span>
        </div>
      </button>

      {setupMessage && <div className="proxy-setup-note" role="status">{setupMessage}</div>}

      {healthMessage && (unhealthy || state === 'running') && (
        <div className={classNames('node-health-banner', unhealthy && 'danger')} role="status">
          <span>{healthMessage}</span>
          {(health.state === 'all_down' || (health.state === 'down' && !autoSwitch)) && fastestButton}
        </div>
      )}

      <div className="auto-switch-row">
        <label className="field checkbox-field auto-switch-control">
          <input
            type="checkbox"
            role="switch"
            checked={autoSwitch}
            disabled={autoSwitchDisabled}
            aria-busy={autoSwitchBusy ? true : undefined}
            aria-describedby="auto-switch-help"
            onChange={(event) => {
              const enabled = event.target.checked
              Promise.resolve(onToggleAutoSwitch?.(enabled)).catch((error) => {
                const message = error instanceof Error ? error.message : String(error)
                showToast?.(message, 'error')
              })
            }}
          />
          <span>{t('proxy.autoSwitch')}</span>
          {autoSwitchBusy && <LoaderCircle size={12} className="spin" aria-hidden="true" />}
        </label>
        <p id="auto-switch-help" className="auto-switch-help">{t('proxy.autoSwitchHelp')}</p>
      </div>

      {showTools && (
        <div className="proxy-tools">
          <input
            type="search"
            aria-label={t('proxy.search')}
            placeholder={t('proxy.search')}
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
          <span aria-live="polite">{visible.length} / {nodeCount}</span>
          <select aria-label={t('proxy.sort')} value={sort} onChange={changeSort}>
            <option value="provider">{t('proxy.providerOrder')}</option>
            <option value="delay">{t('proxy.delay')}</option>
          </select>
        </div>
      )}

      <div className="proxy-grid-wrap">
        {primaryGroup && visible.length ? (
          <div className="proxy-grid">
            {visible.map((nodeName) => (
              <ProxyTile
                key={nodeName}
                nodeName={nodeName}
                delay={Object.hasOwn(delays, nodeName) ? delays[nodeName] : undefined}
                isActive={primaryGroup.now === nodeName}
                isTesting={testingNodes[nodeName] === true}
                testingAll={Boolean(progress)}
                disabled={!interactive}
                group={primaryGroupName}
                onSwitchProxy={onSwitchProxy}
                onTestDelay={onTestDelay}
                testingLabel={t('proxy.testing')}
                timeoutLabel={timeoutLabel}
              />
            ))}
            <button className="proxy-tile add-tile" onClick={onOpenAddNode}>
              <Plus size={13} />
              <span>{t('proxy.addNode')}</span>
            </button>
          </div>
        ) : <div className="empty-block">{t(showTools ? 'proxy.noMatches' : 'proxy.empty')}</div>}
      </div>
    </SectionCard>
  )
}
