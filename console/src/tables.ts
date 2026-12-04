export type RoutePair = readonly [string, string];

export interface ConsoleTables {
  LIMITS: Record<string, number>;
  API: Record<string, RoutePair>;
  LINKS: Record<string, RoutePair>;
}

declare global {
  interface Window {
    POPOPX_TABLES: ConsoleTables;
  }
}

export const tables: ConsoleTables = window.POPOPX_TABLES;

export function apiSpec(key: string): RoutePair {
  const spec = tables.API[key];
  if (!spec) throw new Error(`控制台 API 表缺少键 ${key}`);
  return spec;
}
