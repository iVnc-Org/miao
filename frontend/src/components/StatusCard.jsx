import {
  ArrowUp,
  ArrowDown,
  Globe2,
  ListFilter,
  Power,
  Share2,
} from 'lucide-react'
import { Button, SectionCard } from './ui.jsx'
import { classNames, formatUptime, formatSpeed } from '../utils.js'
import { useI18n } from '../i18n.jsx'

export function StatusCard({
  status,
  traffic,
  loadingAction,
  onToggleService,
  onRetryNow,
  onSetMode,
  onOpenConnections
}) {
  const { t } = useI18n()
  const recovery = status.recovery || null
  const recoveryWaiting = recovery?.state === 'waiting'
  const recoveryStarting = recovery?.state === 'starting'
  const recoveryGaveUp = recovery?.state === 'gave_up'
  const interrupted = recoveryWaiting || recoveryGaveUp
  const sourceText = status.config_source === 'cache'
    ? t('status.cacheConfig')
    : status.config_source === 'generated'
      ? t('status.generatedConfig')
      : null
  const runningText = sourceText
    ? t('status.pidUptimeSource', {
      pid: status.pid ?? '--',
      uptime: formatUptime(status.uptime_secs),
      source: sourceText,
    })
    : t('status.pidUptime', {
      pid: status.pid ?? '--',
      uptime: formatUptime(status.uptime_secs),
    })
  const currentMode = status.mode || 'global'
  const modeSwitching = loadingAction === 'mode'
  const starting = loadingAction === 'start' || ['preparing', 'starting'].includes(status.runtime?.phase) || recoveryStarting
  const modeControlDisabled = modeSwitching || status.initializing || starting
  const modes = [
    { value: 'global', label: t('mode.global'), icon: Globe2 },
    { value: 'process', label: t('mode.process'), icon: ListFilter },
    { value: 'pool', label: t('mode.pool'), icon: Share2 },
  ]
  const stateLabel = status.initializing || starting
    ? t('status.initializing')
    : status.running
      ? t('status.running')
      : interrupted
        ? t('status.interrupted')
        : t('status.stopped')

  const waitSeconds = recovery?.next_attempt_secs ?? 0
  const subtitle = status.running
    ? runningText
    : recoveryWaiting
      ? waitSeconds >= 60
        ? t('recovery.countdownMinutes', {
          minutes: Math.ceil(waitSeconds / 60),
          attempt: recovery.attempt ?? 1,
          max: recovery.max_attempts ?? 10,
        })
        : t('recovery.countdownSeconds', {
          seconds: waitSeconds,
          attempt: recovery.attempt ?? 1,
          max: recovery.max_attempts ?? 10,
        })
      : recoveryStarting
        ? t('recovery.startingAttempt', {
          attempt: recovery.attempt ?? 1,
          max: recovery.max_attempts ?? 10,
        })
        : status.initializing || starting
          ? t('status.preparing')
          : t('status.waitStart')

  const modeSentence = t(currentMode === 'pool' ? 'recovery.modePool' : 'recovery.modeDirect')
  const signal9Reason = recovery?.signal === 9
    && /signal 9|SIGKILL/.test(recovery?.last_error || '')
  const memorySentence = signal9Reason ? t('recovery.signal9') : ''
  const recoveryAlert = recoveryWaiting
    ? [
      t((recovery?.exits ?? 0) > 0 ? 'recovery.unexpected' : 'recovery.startFailed'),
      modeSentence,
      memorySentence,
    ].filter(Boolean).join(' ')
    : recoveryGaveUp
      ? [
        t('recovery.gaveUp', { max: recovery?.max_attempts ?? 10 }),
        modeSentence,
        memorySentence,
      ].filter(Boolean).join(' ')
      : ''
  const recoveryAction = recoveryGaveUp ? t('recovery.startAfterFix') : ''
  const runtimeError = status.runtime?.error
  const recoveryReasonShown = Boolean((recoveryWaiting || recoveryGaveUp) && recovery?.last_error)
  const duplicateReason = recoveryReasonShown && runtimeError && (
    runtimeError.includes(recovery.last_error) || recovery.last_error.includes(runtimeError)
  )
  const showRecoveredNote = status.running
    && (recovery?.exits ?? 0) > 0
    && typeof recovery?.last_exit_secs === 'number'
    && recovery.last_exit_secs < 24 * 60 * 60

  return (
    <SectionCard className="status-card" bodyClassName="status-card-body" header={null}>
      <div className="status-left-wrap">
        <div className="status-pill-icon"><span className="status-pill-dot" /></div>
        <div className="status-copy">
          <div className="status-title">
            {t('status.singbox', { state: stateLabel })}
          </div>
          <div className="status-subtitle">{subtitle}</div>
          {status.mode !== 'pool' && !interrupted && (
            <>
              <div className="routing-note" role="status">
                {t(starting || status.initializing ? 'routing.detecting' : status.running ? 'routing.ready' : 'routing.onStart')}
              </div>
              {status.running && status.runtime?.routing?.effective && status.runtime.routing.effective !== 'none' && (
                <details className="routing-diagnostics">
                  <summary>{t('routing.diagnostics')}</summary>
                  <div>{t('routing.effective', { mode: t(`routing.${status.runtime.routing.effective}`) })}</div>
                  {status.runtime.routing.reason && <div>{status.runtime.routing.reason}</div>}
                  {status.runtime.dns?.message && <div>{t('routing.dns', { message: status.runtime.dns.message })}</div>}
                </details>
              )}
            </>
          )}
          {recoveryAlert && (
            <div className="routing-error recovery-alert" role="alert">
              <span>{recoveryAlert}</span>
              {recovery?.last_error && (
                <div className="recovery-reason">
                  {t('recovery.reason', { reason: recovery.last_error })}
                </div>
              )}
              {recoveryAction && <span>{recoveryAction}</span>}
              {recoveryWaiting && (
                <button
                  type="button"
                  className="recovery-inline-action"
                  disabled={Boolean(loadingAction)}
                  onClick={(onRetryNow || onToggleService)}
                >
                  {t('recovery.retryNow')}
                </button>
              )}
            </div>
          )}
          {runtimeError && !duplicateReason && <div className="routing-error" role="alert">{runtimeError}</div>}
          {showRecoveredNote && (
            <div className="routing-note" role="status">
              {t('recovery.recovered', {
                exits: recovery.exits,
                time: formatUptime(Math.max(1, recovery.last_exit_secs)),
              })}
            </div>
          )}
          {recovery?.unrecorded && (
            <div className="routing-note" role="status">{t('recovery.unrecorded')}</div>
          )}
        </div>
      </div>

      <button type="button" className="traffic-chip" onClick={onOpenConnections} title={t('status.viewConnections')}>
        <div className="traffic-item">
          <ArrowUp size={14} className="traffic-icon up" />
          <span>{formatSpeed(traffic.up)}</span>
        </div>
        <div className="traffic-item">
          <ArrowDown size={14} className="traffic-icon down" />
          <span>{formatSpeed(traffic.down)}</span>
        </div>
      </button>

      <div className="status-card-spacer" />
      <div className="route-mode-segment" role="group" aria-label={t('status.modeGroup')}>
        {modes.map(({ value, label, icon: ModeIcon }) => (
          <button
            key={value}
            type="button"
            className={classNames('route-mode-option', currentMode === value && 'active')}
            disabled={modeControlDisabled}
            aria-pressed={currentMode === value}
            onClick={() => onSetMode(value)}
          >
            <ModeIcon size={13} />
            <span>{label}</span>
          </button>
        ))}
      </div>
      <Button
        tone={status.running || starting || recoveryWaiting ? 'danger' : 'success'}
        icon={<Power size={14} />}
        loading={loadingAction === 'stop' || (status.initializing && !starting)}
        disabled={loadingAction === 'stop' || (status.initializing && !starting)}
        onClick={onToggleService}
      >
        {starting ? t('status.cancelStart') : status.running || recoveryWaiting ? t('status.stop') : t('status.start')}
      </Button>
    </SectionCard>
  )
}
