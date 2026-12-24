import { useSyncExternalStore } from 'react';

export type ThemeChoice = 'system' | 'dark' | 'light';

const STORAGE_KEY = 'snaphound-theme';
const lightScheme = window.matchMedia('(prefers-color-scheme: light)');
const listeners = new Set<() => void>();
let choice: ThemeChoice = read();

function read(): ThemeChoice {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored === 'system' || stored === 'light' || stored === 'dark') return stored;
  } catch {
    // Storage can be blocked by browser policy; the default still applies.
  }
  return 'system';
}

function apply() {
  const resolved = choice === 'system' ? (lightScheme.matches ? 'light' : 'dark') : choice;
  document.documentElement.dataset.theme = resolved;
}

export function initTheme() {
  apply();
  lightScheme.addEventListener('change', apply);
}

export function setTheme(next: ThemeChoice) {
  choice = next;
  try {
    localStorage.setItem(STORAGE_KEY, next);
  } catch {
    // The choice then lasts until the page is closed.
  }
  apply();
  listeners.forEach((fn) => fn());
}

export function useTheme(): ThemeChoice {
  return useSyncExternalStore(
    (fn) => {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    () => choice,
  );
}
