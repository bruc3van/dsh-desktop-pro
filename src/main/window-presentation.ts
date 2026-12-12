import { app, type BrowserWindow } from 'electron'
import { devFlag } from './development-options.ts'
import { markWindowReveal } from './window-state.ts'

// Desktop integration tests render into hidden native windows. Packaged
// launches use the existing dev-flag gate.
export const backgroundTestWindows = (process.platform === 'darwin' || process.platform === 'win32')
  && devFlag('DSH_DESKTOP_TEST_BACKGROUND')

if (backgroundTestWindows && process.platform === 'darwin') app.setActivationPolicy('accessory')

// Hidden tests keep the parent relationship. CI exercises native modality.
export const useNativeWindowModals = !backgroundTestWindows

export function visibleDialogParent(owner: BrowserWindow | null): BrowserWindow | null {
  if (owner === null || owner.isDestroyed()) return null
  if (!owner.isVisible() && !backgroundTestWindows) return null
  return owner
}

export function showDesktopWindow(window: BrowserWindow, refocus = false): void {
  if (window.isDestroyed()) return
  if (backgroundTestWindows) {
    window.webContents.backgroundThrottling = false
    return
  }
  markWindowReveal(window)
  if (window.isMinimized()) window.restore()
  window.show()
  if (window.isMinimized()) window.restore()
  if (refocus) {
    if (process.platform === 'win32') {
      if (!window.isAlwaysOnTop()) {
        window.setAlwaysOnTop(true)
        window.setAlwaysOnTop(false)
      }
      window.moveTop()
    }
    window.focus()
  }
}
