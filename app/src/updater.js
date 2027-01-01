'use strict';
// Updates come from this project's GitHub Releases. electron-updater checks the SHA-512 listed in
// the release before anything runs. Nothing is downloaded until the user presses the button.
const { app } = require('electron');

const EVERY = 6 * 3600 * 1000;

/** notify(state) on every change; stopCore() must bring the tunnel down before files are replaced. */
function createUpdater({ notify, log, stopCore }) {
  // phase: unsupported | idle | checking | latest | available | downloading | installing | error
  let state = { phase: 'idle', current: app.getVersion() };
  const set = (s) => { state = { current: state.current, version: state.version, ...s }; notify(state); };
  if (!app.isPackaged) {
    state.phase = 'unsupported';
    return { get: () => state, check: async () => state, install: async () => { throw new Error('آپدیت فقط توی نسخه‌ی نصب‌شده کار می‌کنه'); }, schedule() {} };
  }

  const { autoUpdater } = require('electron-updater');
  autoUpdater.autoDownload = false;
  autoUpdater.autoInstallOnAppQuit = false;
  autoUpdater.allowDowngrade = false;
  autoUpdater.disableWebInstaller = true;
  const write = (m) => log(`[update] ${String(m?.message || m).split('\n')[0]}`);
  autoUpdater.logger = { info: write, warn: write, error: write, debug() {} };
  autoUpdater.on('error', () => {}); // every call below reports its own failure
  autoUpdater.on('download-progress', (p) => { if (state.phase === 'downloading') set({ phase: 'downloading', percent: Math.floor(p.percent) }); });

  const busy = () => ['checking', 'downloading', 'installing'].includes(state.phase);

  let running = null;
  const check = (quiet) => (running ||= look(quiet).finally(() => { running = null; }));

  async function look(quiet) {
    if (busy()) return state;
    const before = state;
    set({ phase: 'checking' });
    try {
      const r = await autoUpdater.checkForUpdates();
      if (r?.isUpdateAvailable) set({ phase: 'available', version: r.updateInfo.version });
      else set({ phase: 'latest', version: undefined });
    } catch {
      if (before.phase === 'available') set({ phase: 'available' });
      else set(quiet ? { phase: 'idle' } : { phase: 'error', error: 'به GitHub وصل نشدم. اینترنتت رو چک کن و دوباره امتحان کن.' });
    }
    return state;
  }

  async function install() {
    if (state.phase !== 'available') return;
    set({ phase: 'downloading', percent: 0 });
    try {
      await autoUpdater.downloadUpdate();
    } catch (e) {
      set({ phase: 'available' });
      throw new Error(/sha512|checksum/i.test(e.message) ? 'فایل آپدیت سالم نبود و نصب نشد. دوباره امتحان کن.' : 'دانلود آپدیت کامل نشد. دوباره امتحان کن.');
    }
    set({ phase: 'installing' });
    await stopCore();
    autoUpdater.quitAndInstall(true, true);
  }

  return {
    get: () => state, check, install,
    schedule() { setTimeout(() => check(true), 5000); setInterval(() => check(true), EVERY); }
  };
}

module.exports = { createUpdater };
