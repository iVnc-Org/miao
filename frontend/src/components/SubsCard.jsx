import { memo, useState } from 'react'
import {
  Check,
  CircleAlert,
  CircleX,
  Clock3,
  Database,
  Link2,
  LoaderCircle,
  Plus,
  RefreshCw,
  Rss,
  X,
} from 'lucide-react'
import { Button, SectionCard } from './ui.jsx'
import { SubscriptionModal } from './modals.jsx'
import { classNames, maskSubscription, selectionLostText, subFailureText } from '../utils.js'
import { useI18n } from '../i18n.jsx'

const UPDATE_HOURS = [6, 12, 24, 72, 168]

function intervalLabel(hours, t) {
  if (hours === 1) return t('subs.everyHour')
  if (hours === 72 || hours === 168) return t('subs.everyDays', { count: hours / 24 })
  return t('subs.everyHours', { count: hours })
}

function relativeTime(seconds, locale, t, future = false) {
  if (seconds < 60) return t(future ? 'subs.soon' : 'subs.justNow')
  const [unit, size] = seconds >= 86400 ? ['day', 86400]
    : seconds >= 3600 ? ['hour', 3600] : ['minute', 60]
  const value = future ? Math.round(seconds / size) : -Math.floor(seconds / size)
  const text = new Intl.RelativeTimeFormat(locale).format(value, unit)
  return locale === 'zh' ? text.replace(/(\d+)/, '$1 ') : text
}

function ScheduleRow({ subUpdate, running, busy, onChange }) {
  const { t, locale } = useI18n()
  const { hours, last, next_secs: next } = subUpdate || {}
  const choices = hours && !UPDATE_HOURS.includes(hours) ? [...UPDATE_HOURS, hours] : UPDATE_HOURS
  const status = []
  if (last) {
    const age = relativeTime(last.ago_secs, locale, t)
    status.push(t(`subs.result.${last.result}`, { age }) + selectionLostText(last.selection_lost, t))
  }
  if (!running) status.push(t('subs.scheduleStopped'))
  else if (next != null) status.push(t('subs.scheduleNext', { when: relativeTime(next, locale, t, true) }))

  return (
    <div className="auto-switch-row">
      <div className="subscription-schedule">
        <label className="field checkbox-field auto-switch-control">
          <input
            type="checkbox"
            role="switch"
            checked={Boolean(hours)}
            disabled={busy}
            aria-label={t('subs.scheduleAria')}
            aria-describedby="subscription-schedule-help"
            onChange={(event) => onChange(event.target.checked ? 24 : null)}
          />
          <span>{t('subs.schedule')}</span>
        </label>
        {hours > 0 && (
          <div className="field">
            <select
              value={hours}
              disabled={busy}
              aria-label={t('subs.scheduleInterval')}
              onChange={(event) => onChange(Number(event.target.value))}
            >
              {choices.map((value) => (
                <option key={value} value={value}>{intervalLabel(value, t)}</option>
              ))}
            </select>
          </div>
        )}
      </div>
      <p className="auto-switch-help" id="subscription-schedule-help">{t('subs.scheduleHelp')}</p>
      {hours > 0 && <p className="auto-switch-help" role="status">{status.join(' · ')}</p>}
    </div>
  )
}

function DirectRow({ enabled, saving, busy, onChange }) {
  const { t } = useI18n()
  return (
    <div className="auto-switch-row">
      <label className="field checkbox-field auto-switch-control">
        <input
          type="checkbox"
          role="switch"
          checked={Boolean(enabled)}
          disabled={busy}
          aria-busy={saving ? true : undefined}
          aria-describedby="subscription-direct-help"
          onChange={(event) => onChange(event.target.checked)}
        />
        <span>{t('subs.direct')}</span>
        {saving && <LoaderCircle size={12} className="spin" aria-hidden="true" />}
      </label>
      <p className="auto-switch-help" id="subscription-direct-help">{t('subs.directHelp')}</p>
    </div>
  )
}

function subscriptionStatus(sub, t) {
  if (sub.error) {
    return { tone: sub.node_count > 0 ? 'warning' : 'error', icon: sub.node_count > 0 ? CircleAlert : CircleX, text: sub.error }
  }

  switch (sub.state) {
    case 'ok':
      return {
        tone: 'success',
        icon: Check,
        text: sub.local
          ? t('subs.statusOkLocal', { count: sub.node_count })
          : t('subs.statusOkRemote', { count: sub.node_count }),
      }
    case 'cached':
      return {
        tone: 'cached',
        icon: Database,
        text: sub.local
          ? t('subs.statusCachedLocal', { count: sub.node_count })
          : t('subs.statusCachedRemote', { count: sub.node_count }),
      }
    case 'expired': {
      const retention = sub.node_count > 0
        ? t('subs.stillUsingNodes', { count: sub.node_count })
        : t('subs.noNodesYet')
      return {
        tone: sub.node_count > 0 ? 'warning' : 'error',
        icon: sub.node_count > 0 ? CircleAlert : CircleX,
        text: `${subFailureText(sub.failure, t)}${t('subs.rowReasonJoiner')}${retention}`,
      }
    }
    default:
      return {
        tone: 'pending',
        icon: Clock3,
        text: sub.local ? t('subs.statusPendingLocal') : t('subs.statusPendingRemote'),
      }
  }
}

function formatDetail(detail, t) {
  const fastopen = detail.match(/^URI line #(\d+): fastopen is not applicable to QUIC and was ignored$/)
  if (fastopen) return t('subs.detailFastopen', { line: fastopen[1] })
  const skipped = detail.match(/^(\d+) ordinary or ambiguous HTTP\(S\) web links skipped$/)
  if (skipped) return t('subs.detailWebLinks', { count: skipped[1] })
  if (detail === 'Downloaded directly from the provider without the proxy') return t('subs.detailDirect')
  return detail
}

const SubRow = memo(function SubRow({ sub, disabled, onDelete, onStartReplace }) {
  const { t, locale } = useI18n()
  const status = subscriptionStatus(sub, t)
  if (!sub.local && sub.updated_secs != null) {
    const age = relativeTime(sub.updated_secs, locale, t)
    const summary = sub.state === 'expired' || sub.error
      ? status.text : t(sub.node_count === 1 ? 'subs.oneNode' : 'subs.nodeCount', { count: sub.node_count })
    status.text = `${summary} · ${t('subs.updatedAgo', { age })}`
  }
  const StatusIcon = status.icon
  const title = sub.name || (sub.local ? t('subs.localName') : maskSubscription(sub.url))

  return (
    <div className="list-row">
      <div className={classNames('status-icon-badge', status.tone)}>
        <StatusIcon size={12} />
      </div>
      <div className="list-row-content">
        <div className="list-row-title">{title}</div>
        <div className={classNames('list-row-meta', status.tone)}>{status.text}</div>
        {sub.details?.length > 0 && <details className="subscription-details">
          <summary>{t('subs.details')}</summary>
          <ul>{sub.details.map((detail, index) => <li key={index}>{formatDetail(detail, t)}</li>)}</ul>
        </details>}
      </div>
      <div className="list-row-actions">
        {sub.state === 'expired' && !sub.local && (
          <button
            type="button"
            className="icon-button subtle"
            disabled={disabled}
            onClick={() => onStartReplace(sub.url)}
            title={t('subs.replaceLink')}
            aria-label={t('subs.replaceLinkAria')}
          >
            <Link2 size={13} />
          </button>
        )}
        <button
          type="button"
          className="icon-button subtle"
          disabled={disabled}
          onClick={() => onDelete(sub.url, title)}
          title={t('subs.delete')}
          aria-label={t('subs.delete')}
        >
          <X size={13} />
        </button>
      </div>
    </div>
  )
})

export function SubsCard({
  subs,
  loadingAction,
  onAddSub,
  onDeleteSub,
  onReplaceSub,
  onRefreshSubs,
  isInitializing,
  running,
  subUpdate,
  scheduleBusy,
  onScheduleChange,
  subDirect,
  onDirectChange,
}) {
  const { t } = useI18n()
  const [addModalOpen, setAddModalOpen] = useState(false)
  const [replacingUrl, setReplacingUrl] = useState('')
  const [replacementUrl, setReplacementUrl] = useState('')
  const busy = isInitializing || Boolean(loadingAction)
  const hasLinks = subs.some((sub) => !sub.local && !sub.url.startsWith('content://'))

  const startReplacement = (url) => {
    setReplacingUrl(url)
    setReplacementUrl('')
  }

  const cancelReplacement = () => {
    setReplacingUrl('')
    setReplacementUrl('')
  }

  const submitReplacement = async () => {
    if (!replacingUrl || !replacementUrl.trim() || busy) return
    const replaced = await onReplaceSub(replacingUrl, replacementUrl)
    if (replaced) cancelReplacement()
  }

  return (
    <SectionCard
      className={hasLinks ? 'scheduled-subs-card' : undefined}
      bodyClassName="panel-body-tight"
      header={
        <div className="section-header">
          <div className="section-title-wrap">
            <Rss size={14} className="section-icon" />
            <span>{t('subs.title')}</span>
          </div>
          <div className="section-header-actions">
            <Button
              tone="secondary"
              size="sm"
              icon={<RefreshCw size={12} />}
              loading={loadingAction === 'refreshSubs'}
              disabled={subs.length === 0 || busy}
              onClick={onRefreshSubs}
            >
              {t('subs.refresh')}
            </Button>
            <Button
              tone="secondary"
              size="sm"
              icon={<Plus size={12} />}
              disabled={busy}
              onClick={() => setAddModalOpen(true)}
            >
              {t('subs.add')}
            </Button>
          </div>
        </div>
      }
    >
      <div className="list-stack">
        {subs.length === 0
          ? <div className="empty-block">{t('subs.empty')}</div>
          : subs.map((sub) => (
            <div key={sub.url} className="subscription-entry">
              <SubRow
                sub={sub}
                disabled={busy}
                onDelete={onDeleteSub}
                onStartReplace={startReplacement}
              />
              {replacingUrl === sub.url && (
                <div className="subscription-replace-row">
                  <input
                    value={replacementUrl}
                    disabled={busy}
                    onChange={(event) => setReplacementUrl(event.target.value)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') submitReplacement()
                      if (event.key === 'Escape') cancelReplacement()
                    }}
                    placeholder={t('subs.replacePlaceholder')}
                    aria-label={t('subs.replaceAria')}
                    autoFocus
                  />
                  <Button
                    tone="secondary"
                    size="sm"
                    icon={<Link2 size={12} />}
                    loading={loadingAction === 'replaceSub'}
                    disabled={!replacementUrl.trim() || busy}
                    onClick={submitReplacement}
                  >
                    {t('subs.replace')}
                  </Button>
                  <button
                    type="button"
                    className="icon-button subtle"
                    disabled={busy}
                    onClick={cancelReplacement}
                    title={t('subs.cancelReplace')}
                    aria-label={t('subs.cancelReplace')}
                  >
                    <X size={13} />
                  </button>
                </div>
              )}
            </div>
          ))}
      </div>
      {hasLinks && (
        <ScheduleRow
          subUpdate={subUpdate}
          running={running}
          busy={busy || scheduleBusy}
          onChange={onScheduleChange}
        />
      )}
      {hasLinks && (
        <DirectRow
          enabled={subDirect}
          saving={loadingAction === 'subDirect'}
          busy={busy || scheduleBusy}
          onChange={onDirectChange}
        />
      )}
      {addModalOpen && (
        <SubscriptionModal
          open
          loading={loadingAction === 'addSub'}
          onClose={() => setAddModalOpen(false)}
          onSubmit={onAddSub}
        />
      )}
    </SectionCard>
  )
}
