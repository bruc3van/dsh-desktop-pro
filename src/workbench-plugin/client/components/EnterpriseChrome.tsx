import { useEffect, useRef, useState } from 'react'
import { describeAgentRuntime } from '../../../main/agent-runtime-copy.ts'
import type { WorkbenchTabId } from '../bridge.ts'
import type { UseWorkbenchHook } from '../icons.tsx'
import type { TranslateFn } from '../types.ts'

export interface EnterpriseStatusFooterProps {
  useWorkbench: UseWorkbenchHook
  t: TranslateFn
  isChinese?: () => boolean
  onOpenWorkbench: (tab?: WorkbenchTabId) => void
}

type ToastTone = 'err' | 'warn' | 'info' | 'ok'

interface FloatingToastItem {
  key: string
  tone: ToastTone
  title: string
  description: string
  progress?: { percent: number; indeterminate: boolean }
  actionLabel?: string
  actionTab?: WorkbenchTabId
  dismissible?: boolean
  onDismiss?: () => void
}

function ToastGlyph({ tone }: { tone: ToastTone }) {
  if (tone === 'err') {
    return (
      <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M10 3.2L17.4 16a1 1 0 0 1-.86 1.5H3.46A1 1 0 0 1 2.6 16L10 3.2z" />
        <path d="M10 8.2v3.6M10 14.3h.01" />
      </svg>
    )
  }
  if (tone === 'warn') {
    return (
      <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="10" cy="10" r="7.5" />
        <path d="M10 6.5v4.2M10 13.5h.01" />
      </svg>
    )
  }
  if (tone === 'ok') {
    return (
      <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <circle cx="10" cy="10" r="7.5" />
        <path d="M6.8 10.2l2.2 2.2 4.3-4.6" />
      </svg>
    )
  }
  return (
    <svg viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <circle cx="10" cy="10" r="7.5" />
      <path d="M10 6.5v5M7.6 9.5L10 11.9l2.4-2.4" />
    </svg>
  )
}

function CloseGlyph() {
  return (
    <svg viewBox="0 0 16 16" width="14" height="14" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true">
      <path d="M4.2 4.2l7.6 7.6M11.8 4.2l-7.6 7.6" />
    </svg>
  )
}

export function EnterpriseStatusFooter({
  useWorkbench,
  t,
  isChinese,
  onOpenWorkbench,
}: EnterpriseStatusFooterProps) {
  const status = useWorkbench(s => s.status)
  const quotas = useWorkbench(s => s.quotas)
  const ent = status?.enterprise
  const isEnterprise = ent !== undefined && ent.mode !== 'personal'
  const ar = status?.agentRuntime
  const chinese = isChinese !== undefined ? isChinese() : true

  const isInstallingNow = ar !== undefined && (ar.python.kind === 'installing' || ar.repairing)
  const isBundledReadyNow = ar !== undefined && ar.python.kind === 'bundled' && ar.integrity !== 'corrupted' && !ar.repairing
  const wasInstallingRef = useRef(false)
  const [completedBanner, setCompletedBanner] = useState(false)
  const [dismissedKeys, setDismissedKeys] = useState<string[]>([])

  const dismissKey = (key: string): void => {
    setDismissedKeys(prev => (prev.includes(key) ? prev : [...prev, key]))
  }

  useEffect(() => {
    if (isInstallingNow) {
      wasInstallingRef.current = true
      setCompletedBanner(false)
      return
    }
    if (wasInstallingRef.current && isBundledReadyNow) {
      wasInstallingRef.current = false
      setDismissedKeys(prev => prev.filter(k => k !== 'ar-installing' && k !== 'ar-repairing'))
      setCompletedBanner(true)
      const timer = window.setTimeout(() => { setCompletedBanner(false) }, 20_000)
      return () => { window.clearTimeout(timer) }
    }
    if (!isBundledReadyNow) {
      wasInstallingRef.current = false
      setDismissedKeys(prev => prev.filter(k => k !== 'ar-installing' && k !== 'ar-repairing'))
    }
  }, [isInstallingNow, isBundledReadyNow])

  const items: FloatingToastItem[] = []

  if (isEnterprise) {
    const exhaustedQuota = quotas.some(q => q.spent && q.action === 'block')
    const firstProblem = (ent.problems ?? [])[0]
    if (firstProblem !== undefined) {
      items.push({
        key: `ent-problem:${firstProblem}`,
        tone: 'err',
        title: t('wb.footer.problemTitle'),
        description: t('wb.footer.problem', { msg: firstProblem }),
        actionLabel: t('wb.footer.open'),
        actionTab: 'overview',
        dismissible: true,
      })
    } else if (exhaustedQuota) {
      items.push({
        key: 'ent-quota-exhausted',
        tone: 'err',
        title: t('wb.footer.quotaExhaustedTitle'),
        description: t('wb.footer.quotaExhausted'),
        actionLabel: t('wb.footer.open'),
        actionTab: 'quotas',
        dismissible: true,
      })
    } else if (ent.offline === true) {
      items.push({
        key: 'ent-offline',
        tone: 'warn',
        title: t('wb.footer.offlineTitle'),
        description: t('wb.footer.offline'),
        actionLabel: t('wb.footer.open'),
        actionTab: 'overview',
        dismissible: true,
      })
    }
  }

  if (ar !== undefined) {
    const runtimeTab: WorkbenchTabId = isEnterprise ? 'client' : 'runtime'
    if (isInstallingNow) {
      const model = describeAgentRuntime(ar, chinese)
      const pct = model.progressPercent
      items.push({
        key: ar.repairing ? 'ar-repairing' : 'ar-installing',
        tone: 'info',
        title: ar.repairing ? t('wb.footer.runtimeRepairingTitle') : t('wb.footer.runtimeInstallingTitle'),
        description: model.progressText,
        progress: { percent: pct, indeterminate: pct <= 0 },
        actionLabel: t('wb.footer.runtimeView'),
        actionTab: runtimeTab,
        dismissible: true,
      })
    } else if (ar.integrity === 'corrupted' || (ar.python.kind === 'missing' && ar.python.enforced === true)) {
      const model = describeAgentRuntime(ar, chinese)
      items.push({
        key: `ar-issue:${ar.corruptReason ?? ar.lastError ?? ar.integrity}`,
        tone: 'err',
        title: t('wb.footer.runtimeIssueTitle'),
        description: model.friendlyLastError !== '' ? model.friendlyLastError : t('wb.footer.runtimeIssue'),
        actionLabel: t('wb.footer.runtimeFix'),
        actionTab: runtimeTab,
        dismissible: true,
      })
    } else if (completedBanner && isBundledReadyNow) {
      items.push({
        key: 'ar-ready',
        tone: 'ok',
        title: t('wb.footer.runtimeReadyTitle'),
        description: t('wb.footer.runtimeReady'),
        actionLabel: t('wb.footer.runtimeViewDetails'),
        actionTab: runtimeTab,
        dismissible: true,
        onDismiss: () => { setCompletedBanner(false) },
      })
    }
  }

  const activeKeysSig = items.map(i => i.key).join('\0')
  useEffect(() => {
    const active = new Set(activeKeysSig === '' ? [] : activeKeysSig.split('\0'))
    setDismissedKeys(prev => {
      const next = prev.filter(k => active.has(k))
      return next.length === prev.length ? prev : next
    })
  }, [activeKeysSig])

  const visibleItems = items.filter(item => item.dismissible !== true || !dismissedKeys.includes(item.key))
  if (visibleItems.length === 0) return null

  return (
    <div className="dsh_wb_toastStack" aria-live="polite">
      {visibleItems.map(item => (
        <div
          key={item.key}
          className={`dsh_wb_toast is-${item.tone}`}
          role={item.tone === 'err' ? 'alert' : 'status'}
        >
          <span className="dsh_wb_toastIcon">
            <ToastGlyph tone={item.tone} />
          </span>
          <div className="dsh_wb_toastBody">
            <div className="dsh_wb_toastTitle">{item.title}</div>
            <div className="dsh_wb_toastDesc">{item.description}</div>
            {item.progress !== undefined && (
              <div className={`dsh_wb_progressTrack dsh_wb_toastProgress ${item.progress.indeterminate ? 'is-indeterminate' : ''}`}>
                <div
                  className="dsh_wb_progressFill"
                  style={{ width: `${Math.max(4, Math.min(100, item.progress.percent))}%` }}
                />
              </div>
            )}
            {item.actionLabel !== undefined && item.actionTab !== undefined && (
              <div className="dsh_wb_toastActions">
                <button
                  type="button"
                  className="dsh_wb_btn"
                  onClick={() => {
                    item.onDismiss?.()
                    onOpenWorkbench(item.actionTab)
                  }}
                >
                  {item.actionLabel}
                </button>
              </div>
            )}
          </div>
          {item.dismissible === true && (
            <button
              type="button"
              className="dsh_wb_toastClose"
              aria-label={t('wb.footer.dismiss')}
              onClick={() => {
                if (item.onDismiss !== undefined) item.onDismiss()
                else dismissKey(item.key)
              }}
            >
              <CloseGlyph />
            </button>
          )}
        </div>
      ))}
    </div>
  )
}
