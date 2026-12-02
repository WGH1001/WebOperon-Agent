const KEY_PREFIX = 'weboperon.hidden_tasks';

function storageKey(tenantId: string, userId: string): string {
  return `${KEY_PREFIX}.${tenantId.trim()}.${userId.trim()}`;
}

export function loadHiddenTaskIds(tenantId: string | null | undefined, userId: string | null | undefined): string[] {
  const t = String(tenantId ?? '').trim();
  const u = String(userId ?? '').trim();
  if (!t || !u || typeof window === 'undefined' || !window.localStorage) {
    return [];
  }
  const raw = window.localStorage.getItem(storageKey(t, u));
  if (!raw) {
    return [];
  }
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) {
      return [];
    }
    const clean: string[] = [];
    for (const item of parsed) {
      if (typeof item === 'string' && item.trim() && !clean.includes(item.trim())) {
        clean.push(item.trim());
      }
    }
    return clean;
  } catch {
    return [];
  }
}

export function saveHiddenTaskIds(
  tenantId: string | null | undefined,
  userId: string | null | undefined,
  ids: string[],
): void {
  const t = String(tenantId ?? '').trim();
  const u = String(userId ?? '').trim();
  if (!t || !u || typeof window === 'undefined' || !window.localStorage) {
    return;
  }
  const unique: string[] = [];
  for (const id of ids) {
    const clean = String(id ?? '').trim();
    if (clean && !unique.includes(clean)) {
      unique.push(clean);
    }
  }
  const key = storageKey(t, u);
  if (unique.length === 0) {
    window.localStorage.removeItem(key);
  } else {
    window.localStorage.setItem(key, JSON.stringify(unique));
  }
}
