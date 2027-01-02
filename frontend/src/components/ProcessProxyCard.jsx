import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CircleCheck, Info, ListFilter, Save, Sparkles, TriangleAlert } from 'lucide-react'
import { Button, SectionCard } from './ui.jsx'
import { classNames } from '../utils.js'
import { normalizeProcessProxyConfig } from '../hooks/useApi.js'
import { usePrograms } from '../hooks/usePrograms.js'
import { useI18n } from '../i18n.jsx'

const GIT_HELPERS = ['git-remote-http', 'git-remote-https']

function namesToText(names) {
  return (names || []).join(', ')
}

function parseProcessNames(value, t) {
  const names = value
    .split(/[,\n，]+/)
    .map((item) => item.trim())
    .filter(Boolean)

  for (const name of names) {
    if (/\s/.test(name)) {
      throw new Error(t('process.nameHasArgs', { name }))
    }
    if (name.includes('/')) {
      throw new Error(t('process.nameHasPath', { name }))
    }
  }

  return Array.from(new Set(names))
}

function systemBypass(program, bypassNames) {
  return program?.seen && !program.proxy && !program.direct && bypassNames.includes(program.name)
}

function exitText(program, bypassed, t) {
  const counts = [
    program?.proxy > 0 && t('process.proxy', { count: program.proxy }),
    program?.direct > 0 && t('process.direct', { count: program.direct }),
  ].filter(Boolean).join(' · ')
  if (counts) return counts
  if (!program?.seen) return t('process.noActivity')
  return t(bypassed ? 'process.bypassed' : 'process.noExit')
}

function NameCheck({ diagnosis, program, names, observing, bypassNames, mode, onEdit, disabled }) {
  const { t } = useI18n()
  const { name, state, target } = diagnosis
  const included = target && names.includes(target)
  const helper = state === 'helper'
  const matched = state === 'matched'
  const contrary = observing && (mode === 'whitelist'
    ? program?.direct > 0 && !program.proxy
    : program?.proxy > 0 && !program.direct)
  const warning = matched ? contrary : !included && state !== 'idle' && state !== 'replaced'
  const Mark = warning ? TriangleAlert : matched ? CircleCheck : Info
  let text
  if (matched) {
    const result = observing
      ? exitText(program, systemBypass(program, bypassNames), t)
      : t(program?.running ? 'process.running' : 'process.seen')
    text = t('process.matched', { name, result })
  } else {
    const key = state === 'script' && target ? 'interpreter' : state
    text = t(`process.${key}`, { name, target })
  }

  return (
    <li className={classNames('process-check', warning && 'warning', matched && !warning && 'matched')}>
      <Mark size={14} aria-label={warning ? t('process.warning') : undefined} />
      <span>{text}{matched && contrary && <small>{t('process.customRules')}</small>}</span>
      {target && !included && (
        <button
          type="button"
          className="process-chip"
          disabled={disabled}
          onClick={() => onEdit(helper ? [...names, target] : names.map((item) => item === name ? target : item))}
        >
          {t(helper ? 'process.addHelper' : 'process.replace', { target })}
        </button>
      )}
    </li>
  )
}

function ProgramList({ programs, names, observing, bypassNames, onEdit, disabled }) {
  const { t } = useI18n()
  const [search, setSearch] = useState('')
  const [searching, setSearching] = useState(false)
  const scroll = useRef(0)
  const restoreScroll = useCallback((list) => {
    if (list) list.scrollTop = scroll.current
  }, [])
  if (!programs && !searching) return null
  const searchable = searching || programs?.length > 8 || Boolean(search)
  const query = search.toLowerCase().trim()
  const listed = new Set(names)
  const rows = (programs || [])
    .filter(({ name, path }) => !query || name.toLowerCase().includes(query) || path.toLowerCase().includes(query))
    .sort((a, b) => Number(listed.has(b.name)) - Number(listed.has(a.name)) || b.last_at - a.last_at)

  return (
    <div className="process-programs">
      <strong>{t('process.programs')}</strong>
      {searchable && (
        <input
          type="search"
          aria-label={t('process.search')}
          placeholder={t('process.search')}
          value={search}
          onFocus={() => setSearching(true)}
          onBlur={() => setSearching(false)}
          onChange={(event) => setSearch(event.target.value)}
        />
      )}
      {programs && rows.length === 0 && (
        <div className="tun-process-note">{t(query ? 'process.noResults' : 'process.empty')}</div>
      )}
      {programs && <ul className="process-list" ref={restoreScroll} onScroll={(event) => { scroll.current = event.currentTarget.scrollTop }}>
        {rows.map((program) => {
          const { name, path } = program
          const selected = listed.has(name)
          const bypassed = systemBypass(program, bypassNames)
          return (
            <li key={name}>
              <div>
                <strong>{name}</strong>
                <small title={path}>{path}</small>
                {observing && (
                  <span>
                    {bypassed && <CircleCheck size={12} color="var(--success)" />}
                    {exitText(program, bypassed, t)}
                  </span>
                )}
              </div>
              <button
                type="button"
                className={classNames('process-chip', selected && 'selected')}
                disabled={disabled}
                onClick={() => onEdit(selected ? names.filter((item) => item !== name) : [...names, name])}
              >
                {t(selected ? 'process.remove' : 'process.add')}
              </button>
            </li>
          )
        })}
      </ul>}
    </div>
  )
}

export function ProcessProxyCard({ proxyMode, modeSetup, corePid, config, loading, disabled, onSave, showToast }) {
  const { t } = useI18n()
  const normalizedConfig = useMemo(() => normalizeProcessProxyConfig(config), [config])
  const savedNames = namesToText(normalizedConfig.match.names)
  const bypassNames = normalizedConfig.mode === 'blacklist' && normalizedConfig.bypass_action === 'bypass'
    ? normalizedConfig.match.names : []
  const [mode, setMode] = useState(normalizedConfig.mode)
  const [namesText, setNamesText] = useState(savedNames)
  const header = useRef(null)

  useEffect(() => {
    if (!modeSetup) return
    const card = header.current?.closest('.process-card')
    if (!card) return
    const { top, bottom } = card.getBoundingClientRect()
    if (top >= 0 && bottom <= window.innerHeight && !card.parentElement.scrollTop) return
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    card.scrollIntoView({ block: 'start', behavior: reduced ? 'auto' : 'smooth' })
  }, [modeSetup])

  useEffect(() => {
    setMode(normalizedConfig.mode)
    setNamesText(savedNames)
  }, [normalizedConfig.mode, savedNames])

  const parsedNames = useMemo(() => {
    try {
      return { names: parseProcessNames(namesText, t), valid: true }
    } catch {
      return { names: [], valid: false }
    }
  }, [namesText, t])
  const names = parsedNames.names
  const report = usePrograms(proxyMode === 'process', names, corePid)
  const observing = report?.observing && !modeSetup && corePid !== null && report.corePid === corePid
  const helper = report?.names.find((item) => item.name === 'git' && item.state === 'helper')?.target
  const suggestions = [
    ['curl', ['curl']],
    ['git (https)', helper ? [helper] : GIT_HELPERS],
    ['ssh', ['ssh']],
  ]

  const dirty = !parsedNames.valid
    || mode !== normalizedConfig.mode
    || namesToText(names) !== savedNames

  const editNames = (next) => {
    if (!parsedNames.valid) return
    setNamesText(namesToText([...new Set(next)]))
  }

  const handleSave = () => {
    let nextNames
    try {
      nextNames = parseProcessNames(namesText, t)
    } catch (error) {
      showToast(error.message, 'error')
      return
    }

    if (nextNames.length === 0) {
      showToast(t('process.needName'), 'error')
      return
    }

    onSave({
      ...normalizedConfig,
      mode,
      match: {
        ...normalizedConfig.match,
        names: nextNames,
      },
      dns_follow_process: true,
      bypass_action: normalizedConfig.bypass_action || 'bypass',
    })
  }

  if (proxyMode !== 'process') return null

  return (
    <SectionCard
      className="process-card"
      bodyClassName="panel-body-tight"
      header={
        <div ref={header} className="section-header">
          <div className="section-title-wrap">
            <ListFilter size={14} className="section-icon" />
            <span>{t('process.title')}</span>
            <span className="counter-pill">{names.length}</span>
          </div>
          {dirty && <span className="process-dirty">{t('process.unsaved')}</span>}
          <Button
            tone="secondary"
            size="sm"
            icon={<Save size={12} />}
            loading={loading}
            disabled={disabled || loading || !dirty}
            onClick={handleSave}
          >
            {t('process.save')}
          </Button>
        </div>
      }
    >
      <div className="tun-process-body">
        <div className="tun-process-segment" role="group" aria-label={t('process.listType')}>
          <button
            type="button"
            className={classNames('route-mode-option', mode === 'blacklist' && 'active')}
            disabled={disabled || loading}
            aria-pressed={mode === 'blacklist'}
            onClick={() => setMode('blacklist')}
          >
            <span>{t('process.blacklist')}</span>
          </button>
          <button
            type="button"
            className={classNames('route-mode-option', mode === 'whitelist' && 'active')}
            disabled={disabled || loading}
            aria-pressed={mode === 'whitelist'}
            onClick={() => setMode('whitelist')}
          >
            <span>{t('process.whitelist')}</span>
          </button>
        </div>

        <label className="field tun-process-field">
          <span>{t('process.names')}</span>
          <textarea
            value={namesText}
            disabled={disabled || loading}
            onChange={(event) => setNamesText(event.target.value)}
            placeholder="curl, git-remote-http, ssh"
            rows={3}
          />
        </label>

        {report && names.length > 0 && (
          <ul className="process-checks">
            {names.map((name) => {
              const diagnosis = report.names.find((item) => item.name === name)
              return diagnosis && (
                <NameCheck
                  key={name}
                  diagnosis={diagnosis}
                  program={report.programs.find((item) => item.name === name)}
                  names={names}
                  mode={mode}
                  observing={observing}
                  bypassNames={bypassNames}
                  onEdit={editNames}
                  disabled={disabled || loading}
                />
              )
            })}
          </ul>
        )}

        <div className="tun-process-suggestions">
          <Sparkles size={12} className="section-icon" />
          {suggestions.map(([label, additions]) => (
            <button
              key={label}
              type="button"
              className="process-chip"
              disabled={disabled || loading || !parsedNames.valid}
              onClick={() => editNames([...names, ...additions])}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="tun-process-note">
          {mode === 'whitelist' ? t('process.noteWhite') : t('process.noteBlack')}
        </div>

        <ProgramList
          programs={report?.programs}
          names={names}
          observing={observing}
          bypassNames={bypassNames}
          onEdit={editNames}
          disabled={disabled || loading || !parsedNames.valid}
        />
      </div>
    </SectionCard>
  )
}
