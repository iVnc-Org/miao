import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import indexHtml from '../index.html?raw'
import { LOCALE_STORAGE_KEY, PrefsProvider, THEME_STORAGE_KEY, revealThemeChange, translate } from './i18n.jsx'
import { TopBar } from './components/TopBar.jsx'

beforeEach(() => {
  window.localStorage.clear()
  window.localStorage.setItem(LOCALE_STORAGE_KEY, 'zh')
  document.documentElement.removeAttribute('data-theme')
})

afterEach(() => {
  vi.restoreAllMocks()
  window.localStorage.clear()
})

function expectInitialTheme(expected) {
  const page = new DOMParser().parseFromString(indexHtml, 'text/html')
  const script = page.head.querySelector('script:not([src])')
  new Function('document', script.textContent)(page)
  expect(page.documentElement.getAttribute('data-theme')).toBe(expected)

  render(<PrefsProvider />)
  expect(document.documentElement).toHaveAttribute('data-theme', expected)
}

describe('i18n and theme prefs', () => {
  it.each([
    [null, 'light'],
    ['dark', 'dark'],
    ['light', 'light'],
    ['invalid', 'light'],
  ])('uses miao.theme=%s consistently before paint and on mount without saving it', (stored, expected) => {
    if (stored !== null) window.localStorage.setItem(THEME_STORAGE_KEY, stored)
    expectInitialTheme(expected)
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe(stored)
  })

  it('uses light before paint and on mount when storage is unreadable', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('Storage unavailable') })
    expectInitialTheme('light')
  })

  it('translates the same key in Chinese and English', () => {
    expect(translate('zh', 'pool.configure')).toBe('配置')
    expect(translate('en', 'pool.configure')).toBe('Configure')
  })

  it('has recovery copy in both languages', () => {
    for (const key of [
      'status.interrupted',
      'recovery.countdownSeconds',
      'recovery.countdownMinutes',
      'recovery.startingAttempt',
      'recovery.unexpected',
      'recovery.startFailed',
      'recovery.modeDirect',
      'recovery.modePool',
      'recovery.signal9',
      'recovery.retryNow',
      'recovery.reason',
      'recovery.gaveUp',
      'recovery.startAfterFix',
      'recovery.recovered',
      'recovery.unrecorded',
    ]) {
      expect(translate('zh', key)).not.toBe(key)
      expect(translate('en', key)).not.toBe(key)
      expect(translate('en', key)).not.toBe(translate('zh', key))
    }
  })

  it('persists theme and locale from the top bar', async () => {
    window.localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    const user = userEvent.setup()
    render(
      <PrefsProvider>
        <TopBar
          status={{ running: false, initializing: false }}
          versionInfo={{ current: 'abc1234', has_update: false }}
          upgrading={false}
          onUpgradeClick={() => {}}
          onChangePassword={() => {}}
          onSignOut={() => {}}
        />
      </PrefsProvider>
    )

    expect(screen.getByRole('button', { name: '修改密码' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '退出登录' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: '升级' })).toBeInTheDocument()
    expect(screen.getByText('abc1234')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: '切换到浅色' }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light')

    await user.click(screen.getByRole('button', { name: 'Switch to English' }))
    expect(document.documentElement.lang).toBe('en')
    expect(window.localStorage.getItem(LOCALE_STORAGE_KEY)).toBe('en')
    expect(screen.getByText('Stopped')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Change password' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign out' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Upgrade' })).toBeInTheDocument()
  })

  it('shows a pending upgrade label and the latest commit after an update is found', () => {
    render(
      <PrefsProvider>
        <TopBar
          status={{ running: true, initializing: false }}
          versionInfo={{
            current: 'abc1234',
            commit_short: 'abc1234',
            latest: 'def5678',
            has_update: true,
            commit_url: 'https://github.com/iVnc-Org/miao/commit/abc1234',
          }}
          upgrading={false}
          onUpgradeClick={() => {}}
          onChangePassword={() => {}}
          onSignOut={() => {}}
        />
      </PrefsProvider>
    )

    expect(screen.getByRole('button', { name: '待升级' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '查看待升级版本提交' })).toHaveAttribute(
      'href',
      'https://github.com/iVnc-Org/miao/commit/def5678'
    )
    expect(screen.getByText('def5678')).toBeInTheDocument()
  })

  it('covers the old theme and then reveals the new one from the toggle', () => {
    document.documentElement.setAttribute('data-theme', 'dark')
    document.body.innerHTML = ''

    const veil = revealThemeChange('light', {
      currentTarget: {
        getBoundingClientRect: () => ({ left: 10, top: 8, width: 20, height: 16 }),
      },
    }, 'dark')

    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
    expect(veil).toBeTruthy()
    expect(veil.className).toContain('theme-reveal-veil')
    expect(veil.getAttribute('data-theme')).toBe('dark')
    expect(veil.style.getPropertyValue('--theme-reveal-x')).toBe('20px')
    expect(veil.style.getPropertyValue('--theme-reveal-y')).toBe('16px')
    veil.remove()
  })
})
