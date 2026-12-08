/**
 * Canvas-drawn surfaces (sparkline, power ring, tab glyphs) need concrete
 * colour strings, and Canvas cannot resolve `$r()` resources. This palette
 * mirrors resources/base/element/color.json and resources/dark/element/color.json
 * exactly — if you change a colour there, change it here too.
 */

export interface ThemeColors {
  bg: string;
  surface: string;
  surfaceAlt: string;
  hairline: string;
  text: string;
  textDim: string;
  textFaint: string;
  teal: string;
  indigo: string;
  ok: string;
  warn: string;
  err: string;
}

export function darkTheme(): ThemeColors {
  const c: ThemeColors = {
    bg: '#090C10',
    surface: '#12161F',
    surfaceAlt: '#1A202C',
    hairline: '#252D3D',
    text: '#F1F5F9',
    textDim: '#94A3B8',
    textFaint: '#7C8798',
    teal: '#2DD4BF',
    indigo: '#818CF8',
    ok: '#34D399',
    warn: '#FBBF24',
    err: '#F87171'
  };
  return c;
}

export function lightTheme(): ThemeColors {
  const c: ThemeColors = {
    bg: '#F2F4F8',
    surface: '#FFFFFF',
    surfaceAlt: '#EAEFF6',
    hairline: '#DFE5EF',
    text: '#0F172A',
    textDim: '#475569',
    textFaint: '#64748B',
    teal: '#0D9488',
    indigo: '#4F46E5',
    ok: '#059669',
    warn: '#D97706',
    err: '#DC2626'
  };
  return c;
}

export function themeOf(dark: boolean): ThemeColors {
  return dark ? darkTheme() : lightTheme();
}

/** Phase → accent colour. The UI never shows "connected" without a phase. */
export function phaseColor(dark: boolean, phase: string): string {
  const c: ThemeColors = themeOf(dark);
  if (phase === 'running') {
    return c.teal;
  }
  if (phase === 'degraded') {
    return c.warn;
  }
  if (phase === 'failed') {
    return c.err;
  }
  if (phase === 'starting' || phase === 'stopping') {
    return c.indigo;
  }
  return c.textFaint;
}

export function phaseLabel(phase: string): string {
  if (phase === 'running') {
    return '已连接';
  }
  if (phase === 'starting') {
    return '正在启动';
  }
  if (phase === 'stopping') {
    return '正在停止';
  }
  if (phase === 'degraded') {
    return '连接降级';
  }
  if (phase === 'failed') {
    return '启动失败';
  }
  return '未连接';
}

export function modeLabel(mode: string): string {
  if (mode === 'global') {
    return '全局代理';
  }
  if (mode === 'direct') {
    return '全部直连';
  }
  return '规则分流';
}

export function modeDescription(mode: string): string {
  if (mode === 'global') {
    return '所有流量经由所选代理节点转发';
  }
  if (mode === 'direct') {
    return '所有流量直接访问，不经由代理节点';
  }
  return '中国大陆域名与 IP 直连，海外流量走代理';
}

/** Delay → colour bucket, shared by the node list and the status card. */
export function delayColor(dark: boolean, delayMs: number): string {
  const c: ThemeColors = themeOf(dark);
  if (delayMs <= 0) {
    return c.textFaint;
  }
  if (delayMs < 150) {
    return c.teal;
  }
  if (delayMs < 400) {
    return c.ok;
  }
  if (delayMs < 800) {
    return c.warn;
  }
  return c.err;
}
