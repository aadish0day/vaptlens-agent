export type Span = { from: number; to: number };
export function statements(sql: string): Span[];
export function statementAt(sql: string, pos: number): Span | null;
export function classify(text: string): { keyword: string; write: boolean; destructive: string; dml: boolean; masked: string };
export function protectedHit(text: string, list: string[]): string;
export function sideEffectCall(sql: string): string | null;
