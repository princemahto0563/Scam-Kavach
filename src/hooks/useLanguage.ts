import { useCallback, useEffect, useState } from 'react';
import type { Language } from '../types/scan';

export const LANGUAGE_STORAGE_KEY = 'scam_kavach_language_v1';
const LEGACY_LANGUAGE_KEY = 'jaanch_language_v1';

export function migrateAndLoadLanguage(storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>): Language {
  try {
    const current = storage.getItem(LANGUAGE_STORAGE_KEY);
    if (current === 'hi' || current === 'en') {
      return current;
    }

    const legacy = storage.getItem(LEGACY_LANGUAGE_KEY);
    if (legacy === 'hi' || legacy === 'en') {
      storage.setItem(LANGUAGE_STORAGE_KEY, legacy);
      storage.removeItem(LEGACY_LANGUAGE_KEY);
      return legacy;
    }
  } catch {
    // Fallback cleanly if storage is unavailable
  }
  return 'en';
}

export function useLanguage() {
  const [language, setLanguageState] = useState<Language>(() => {
    if (typeof window === 'undefined') return 'en';
    const langParam = new URLSearchParams(window.location.search).get('lang');
    if (langParam === 'hi' || langParam === 'en') {
      return langParam;
    }
    return migrateAndLoadLanguage(window.localStorage);
  });

  useEffect(() => {
    try {
      window.localStorage.setItem(LANGUAGE_STORAGE_KEY, language);
      document.documentElement.lang = language === 'hi' ? 'hi' : 'en';
    } catch {
      // Ignore storage errors in restricted browser contexts
    }
  }, [language]);

  const setLanguage = useCallback((next: Language) => {
    setLanguageState(next);
  }, []);

  const toggleLanguage = useCallback(() => {
    setLanguageState((prev) => (prev === 'en' ? 'hi' : 'en'));
  }, []);

  return { language, setLanguage, toggleLanguage };
}
