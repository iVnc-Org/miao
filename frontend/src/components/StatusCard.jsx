import { useRef, useState } from 'react'
import {
  ArrowUp,
  ArrowDown,
  LoaderCircle,
  Globe2,
  ListFilter,
  Power,
  Share2,
} from 'lucide-react'
import { Button, SectionCard } from './ui.jsx'
import { classNames, formatUptime, formatSpeed, hasNetworkConflictCode, hasOwnedRuleConflictCode, isLeftoverCoreError, serviceStarting, serviceState } from '../utils.js'
import { useI18n } from '../i18n.jsx'

function autostartReasonText(reason, t, file, fallback) {
  if (!reason?.code) return reason?.message || fallback
  if (reason.code.startsWith('AUTOSTART_STEP_')) {
    return t('autostart.stepFailed', { message: reason.message || fallback })
  }
  const key = `autostart.code.${reason.code}`
  const translated = t(key, { file: reason.file || file })
  return translated === key ? reason.message || fallback : translated
}

function AutostartRow({ autostart, onToggle, showToast }) {
  const { t } = useI18n()
  const [busy, setBusy] = useState(false)
  const [turnedOff, setTurnedOff] = useState(false)
  const { state, reason, file } = autostart
  const checked = state === 'on' || state === 'other_program'
  const blocked = !checked && (!autostart.supported || state !== 'off' || Boolean(reason))

  let help = t('autostart.helpOff')
  if (state === 'other_program') {
    help = t('autostart.otherProgram')
  } else if (state === 'on') {
    if (!autostart.running_as_service) help = t('autostart.nextBoot')
  } else if (blocked) {
    const codes = {
      foreign: 'AUTOSTART_FOREIGN_FILE',
      modified: 'AUTOSTART_MODIFIED_FILE',
      external: 'AUTOSTART_EXTERNAL_START',
      off: 'AUTOSTART_UNSUPPORTED_INIT',
    }
    help = autostartReasonText(reason || { code: codes[state] }, t, file, help)
  } else if (turnedOff) {
    help = t('autostart.stillRunning')
  }

  const handleChange = async (event) => {
    const enabled = event.target.checked
    setBusy(true)
    try {
      await onToggle(enabled)
      setTurnedOff(!enabled)
    } catch (error) {
      showToast?.(autostartReasonText(error.data, t, file, error.message), 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auto-switch-row">
      <label className="field checkbox-field auto-switch-control">
        <input
          type="checkbox"
          role="switch"
          checked={checked}
          disabled={busy || blocked}
          aria-busy={busy ? true : undefined}
          aria-describedby="autostart-help"
          onChange={handleChange}
        />
        <span>{t('autostart.label')}</span>
        {busy && <LoaderCircle size={12} className="spin" aria-hidden="true" />}
      </label>
      <p id="autostart-help" className="auto-switch-help">{help}</p>
      {state === 'on' && autostart.writable_by_others && (
        <p className="auto-switch-help">{t('autostart.writable')}</p>
      )}
    </div>
  )
}

function TimedMessage({ message, time }) {
  const [before, after] = message.split('{time}')
  return <span>{before}<span aria-hidden="true">{time}</span>{after}</span>
}

function UnresponsiveMessage({ seconds, pool, restart }) {
  const { t } = useI18n()
  if (restart?.state === 'restarting') return <span>{t('recovery.autoRestarting')}</span>
  const elapsed = seconds < 60
    ? t('recovery.seconds', { count: seconds })
    : t('recovery.minutes', { count: Math.floor(seconds / 60) })
  const wait = restart?.next_attempt_secs
  return (
    <>
      <TimedMessage message={t(pool ? 'recovery.unresponsivePool' : 'recovery.unresponsive')} time={elapsed} />
      {restart?.state === 'waiting' && (
        <TimedMessage
          message={t('recovery.autoRetry')}
          time={wait < 60
            ? t('recovery.inSeconds', { count: wait })
            : t('recovery.inMinutes', { count: Math.ceil(wait / 60) })}
        />
      )}
      {restart?.state === 'limited' && <span>{t('recovery.autoLimit')}</span>}
    </>
  )
}

export function StatusCard({
  status,
  traffic,
  loadingAction,
  onToggleService,
  onRetryNow,
  onRestart,
  onSetMode,
  onOpenConnections,
  onClearLeftoverRules,
  autostart = null,
  onToggleAutostart,
  showToast
}) {
  const { t } = useI18n()
  const [pendingRestart, setPendingRestart] = useState(null)
  const restartInFlight = useRef(false)
  const state = serviceState(status, loadingAction)
  const leftover = status.leftover_core_pid != null
  const starting = serviceStarting(status, loadingAction)
  const clearing = loadingAction === 'leftoverRules'
  const leftoverRules = !starting && !status.initializing && loadingAction !== 'stop'
    && Array.isArray(status.leftover_rules) && status.leftover_rules.length > 0
    ? status.leftover_rules
    : null
  const leftoverRestart = !status.running && status.runtime?.phase === 'failed'
  const automatic = status.core_restart
  const restarting = automatic?.state === 'restarting'
  const unresponsive = restarting || status.core_unresponsive_secs != null
  const restartAction = pendingRestart || (leftover ? 'recovery.endAndRestart' : unresponsive ? 'recovery.restart' : null)
  const restart = async () => {
    if (restartInFlight.current) return
    restartInFlight.current = true
    setPendingRestart(restartAction)
    try {
      await onRestart()
    } finally {
      restartInFlight.current = false
      setPendingRestart(null)
    }
  }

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
  const modeControlDisabled = modeSwitching || status.initializing || starting || clearing
  const modes = [
    { value: 'global', label: t('mode.global'), icon: Globe2 },
    { value: 'process', label: t('mode.process'), icon: ListFilter },
    { value: 'pool', label: t('mode.pool'), icon: Share2 },
  ]
  const title = {
    unresponsive: t('status.unresponsiveTitle'),
    interrupted: t('status.interruptedTitle'),
    nodeDown: t('status.nodeDown'),
  }[state] || t('status.singbox', { state: t(`status.${state}`) })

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
  const rawRuntimeError = isLeftoverCoreError(status.leftover_core_pid, status.runtime?.error)
    ? null : status.runtime?.error
  const runtimeError = leftoverRules && hasOwnedRuleConflictCode(rawRuntimeError) ? null : rawRuntimeError
  const recoveryError = leftoverRules ? null : recovery?.last_error
  const recoveryReasonShown = Boolean((recoveryWaiting || recoveryGaveUp) && recoveryError)
  const duplicateReason = recoveryReasonShown && runtimeError && (
    runtimeError.includes(recoveryError) || recoveryError.includes(runtimeError)
  )
  const showRecoveredNote = status.running
    && !unresponsive
    && (recovery?.exits ?? 0) > 0
    && typeof recovery?.last_exit_secs === 'number'
    && recovery.last_exit_secs < 24 * 60 * 60
  const showRestartNote = status.running && !unresponsive
    && automatic?.state === 'recovered' && automatic.last_restart_secs < 24 * 60 * 60

  const statusRow = (
    <div className="status-card-body">
      <div className="status-left-wrap">
        <div className={classNames('status-pill-icon', state)}><span className="status-pill-dot" /></div>
        <div className="status-copy">
          <div className="status-title">{title}</div>
          {!leftover && !leftoverRules && !restarting && <div className="status-subtitle">{subtitle}</div>}
          {status.mode !== 'pool' && !interrupted && !restartAction && (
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
          {restartAction && (
            <div className="routing-error recovery-alert restart-alert" role="alert">
              {leftover && <span>{t('recovery.leftover')}</span>}
              {unresponsive && <UnresponsiveMessage seconds={status.core_unresponsive_secs} pool={currentMode === 'pool'} restart={automatic} />}
              {(!restarting || pendingRestart) && (
                <Button
                  tone="primary"
                  disabled={Boolean(loadingAction)}
                  loading={Boolean(pendingRestart) || loadingAction === 'restart'}
                  onClick={restart}
                >
                  {t(restartAction)}
                </Button>
              )}
            </div>
          )}
          {leftoverRules && (
            <div className="routing-error recovery-alert restart-alert leftover-rules-alert" role="alert">
              <span>{t('leftoverRules.explanation')}</span>
              <details className="leftover-rules-list">
                <summary>{t('leftoverRules.list')}</summary>
                <ul>
                  {leftoverRules.map((rule) => <li key={rule}>{rule}</li>)}
                </ul>
              </details>
              <Button
                tone="primary"
                disabled={Boolean(loadingAction) || !onClearLeftoverRules}
                loading={clearing}
                onClick={() => onClearLeftoverRules?.(leftoverRules, leftoverRestart)}
              >
                {t(leftoverRestart ? 'leftoverRules.clearAndRestart' : 'leftoverRules.clear')}
              </Button>
            </div>
          )}
          {!restartAction && !leftoverRules && recoveryAlert && (
            <div className="routing-error recovery-alert" role="alert">
              <span>{recoveryAlert}</span>
              {recoveryError && hasNetworkConflictCode(recoveryError) && (
                <span>{t('leftoverRules.conflict')}</span>
              )}
              {recoveryError && (
                <div className="recovery-reason">
                  {t('recovery.reason', { reason: recoveryError })}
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
          {runtimeError && !duplicateReason && (
            <div className="routing-error" role="alert">
              {hasNetworkConflictCode(runtimeError) ? (
                <>
                  <span>{t('leftoverRules.conflict')}</span>
                  <span className="network-conflict-original">{runtimeError}</span>
                </>
              ) : runtimeError}
            </div>
          )}
          {showRecoveredNote && (
            <div className="routing-note" role="status">
              {t('recovery.recovered', {
                exits: recovery.exits,
                time: formatUptime(Math.max(1, recovery.last_exit_secs)),
              })}
            </div>
          )}
          {showRestartNote && (
            <div className="routing-note" role="status">
              <TimedMessage
                message={automatic.count > 1
                  ? t('recovery.restartedMany', { count: automatic.count, time: '{time}' })
                  : t('recovery.restarted')}
                time={t(automatic.count > 1 ? 'recovery.lastRestart' : 'recovery.restartTime', {
                  time: formatUptime(Math.max(1, automatic.last_restart_secs)),
                })}
              />
            </div>
          )}
          {!restartAction && recovery?.unrecorded && (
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
        disabled={clearing || loadingAction === 'stop' || (status.initializing && !starting)}
        onClick={onToggleService}
      >
        {starting ? t('status.cancelStart') : status.running || recoveryWaiting ? t('status.stop') : t('status.start')}
      </Button>
    </div>
  )

  return (
    <SectionCard className="status-card" bodyClassName="panel-body-tight" header={null}>
      {statusRow}
      {autostart && autostart.reason?.code !== 'AUTOSTART_EMBEDDED' && (
        <AutostartRow autostart={autostart} onToggle={onToggleAutostart} showToast={showToast} />
      )}
    </SectionCard>
  )
}
