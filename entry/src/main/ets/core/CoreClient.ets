import { common, Want } from '@kit.AbilityKit';
import { vpnExtension } from '@kit.NetworkKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { LocalRpc, RpcError } from './LocalRpc';
import {
  normalizeConfig,
  normalizeStatus,
  Conn,
  ConnParams,
  DelayParams,
  DelayResult,
  DeleteParams,
  EmptyParams,
  GroupStatus,
  ImportParams,
  ImportResult,
  LogsParams,
  LogsResult,
  ModeParams,
  NodeStatus,
  SelectParams,
  SetConfigParams,
  StartParams,
  Status,
  SubParams,
  SubUpdateParams,
  VeilConfig,
  VersionResult
} from '../model/Types';

const TAG = 'VeilCore';

/** Liveness of the socket to the core, as observed by the UI. */
export enum CoreState {
  Idle = 0,
  Connecting = 1,
  Ready = 2,
  Unavailable = 3
}

const SOCKET_NAME = '/veil.sock';
const HOST_ABILITY = 'VeilVpnAbility';
const RECONNECT_TRIES = 20;
const RECONNECT_DELAY_MS = 250;

export class CoreClient {
  private static instance: CoreClient | null = null;

  private rpc: LocalRpc = new LocalRpc();
  private filesDir: string = '';
  private bundleName: string = 'org.bobli.veil';
  private state: CoreState = CoreState.Idle;
  private lastError: string = '';
  private bootInFlight: Promise<boolean> | null = null;
  private stateSubs: ((s: CoreState) => void)[] = [];
  private ctx: common.UIAbilityContext | null = null;

  static get(): CoreClient {
    if (CoreClient.instance === null) {
      CoreClient.instance = new CoreClient();
    }
    return CoreClient.instance;
  }

  init(ctx: common.UIAbilityContext): void {
    this.ctx = ctx;
    this.filesDir = ctx.filesDir;
    this.bundleName = ctx.abilityInfo.bundleName;
    this.rpc.onClose((reason: string) => {
      this.lastError = reason;
      this.setState(CoreState.Unavailable);
    });
  }

  abilityContext(): common.UIAbilityContext | null {
    return this.ctx;
  }

  getState(): CoreState {
    return this.state;
  }

  getLastError(): string {
    return this.lastError;
  }

  socketPath(): string {
    return this.filesDir + SOCKET_NAME;
  }

  onState(listener: (s: CoreState) => void): void {
    this.stateSubs.push(listener);
  }

  offState(listener: (s: CoreState) => void): void {
    const idx: number = this.stateSubs.indexOf(listener);
    if (idx >= 0) {
      this.stateSubs.splice(idx, 1);
    }
  }

  /**
   * Ensures the VPN extension host is alive and connected over the Unix socket.
   * Concurrent callers share the same in-flight attempt.
   */
  async bootstrap(): Promise<boolean> {
    if (this.state === CoreState.Ready && this.rpc.isOpen()) {
      return true;
    }
    if (this.bootInFlight !== null) {
      return this.bootInFlight;
    }
    this.bootInFlight = this.bootstrapInner();
    try {
      return await this.bootInFlight;
    } finally {
      this.bootInFlight = null;
    }
  }

  private async bootstrapInner(): Promise<boolean> {
    this.setState(CoreState.Connecting);
    this.lastError = '';

    // First try connecting directly in case the VPN extension is already alive
    // (avoids unnecessary startVpnExtensionAbility calls).
    const path: string = this.socketPath();
    if (await this.tryConnectOnce(path)) {
      return true;
    }

    const want: Want = { bundleName: this.bundleName, abilityName: HOST_ABILITY };
    try {
      await vpnExtension.startVpnExtensionAbility(want);
    } catch (err) {
      const be: BusinessError = err as BusinessError;
      hilog.warn(0x0000, TAG, 'startVpnExtensionAbility failed: %{public}s', be.message);
      this.lastError = '启动 VPN 扩展失败: ' + be.message;
    }

    for (let attempt = 0; attempt < RECONNECT_TRIES; attempt++) {
      if (await this.tryConnectOnce(path)) {
        return true;
      }
      await sleep(RECONNECT_DELAY_MS);
    }
    this.setState(CoreState.Unavailable);
    return false;
  }

  private async tryConnectOnce(path: string): Promise<boolean> {
    try {
      await this.rpc.connect(path, 1500);
      const st: Status = normalizeStatus(await this.rpc.request('status', emptyParams()) as Status);
      this.setState(CoreState.Ready);
      this.lastError = '';
      hilog.info(0x0000, TAG, 'core ready, phase=%{public}s', st.phase);
      return true;
    } catch (err) {
      const re: RpcError = err as RpcError;
      this.lastError = re.message;
      return false;
    }
  }

  /** Re-bootstraps the extension and reconnects (used by the "重试" buttons). */
  async reconnect(): Promise<boolean> {
    this.rpc.close();
    this.setState(CoreState.Unavailable);
    return this.bootstrap();
  }

  shutdown(): void {
    this.rpc.close();
    this.setState(CoreState.Unavailable);
  }

  private setState(s: CoreState): void {
    if (this.state === s) {
      return;
    }
    this.state = s;
    for (let i = 0; i < this.stateSubs.length; i++) {
      this.stateSubs[i](s);
    }
  }

  // -- typed façade ---------------------------------------------------------

  /**
   * Executes one RPC with safe transport-only self-healing:
   * - Never closes a live socket or retries on server business errors
   *   (e.g. "node not found", "subscription already exists", timeouts).
   * - Only re-bootstraps when the underlying Unix socket actually dropped or
   *   is not connected yet, coordinating via bootInFlight.
   */
  private async callT(method: string, params: Object, timeoutMs: number): Promise<Object> {
    if (!this.rpc.isOpen()) {
      const ok: boolean = await this.bootstrap();
      if (!ok) {
        throw new RpcError(this.lastError.length > 0 ? this.lastError : '核心未连接', 0, true);
      }
    }
    try {
      return await this.rpc.request(method, params, timeoutMs);
    } catch (err) {
      const re: RpcError = err as RpcError;
      if (!re.isTransport) {
        throw err as Error;
      }
      this.rpc.close();
      const ok: boolean = await this.bootstrap();
      if (!ok) {
        throw err as Error;
      }
      return await this.rpc.request(method, params, timeoutMs);
    }
  }

  private async call(method: string, params: Object): Promise<Object> {
    return this.callT(method, params, 8000);
  }

  async status(): Promise<Status> {
    const r: Object = await this.call('status', emptyParams());
    return normalizeStatus(r as Status);
  }

  async groups(): Promise<GroupStatus[]> {
    const r: Object = await this.call('groups', emptyParams());
    const gs: GroupStatus[] = (r === undefined || r === null) ? [] : r as GroupStatus[];
    for (let i = 0; i < gs.length; i++) {
      if (gs[i].members === undefined || gs[i].members === null) {
        gs[i].members = [];
      }
    }
    return gs;
  }

  async nodes(): Promise<NodeStatus[]> {
    const r: Object = await this.call('nodes', emptyParams());
    return (r === undefined || r === null) ? [] : r as NodeStatus[];
  }

  async config(): Promise<VeilConfig> {
    const r: Object = await this.call('config', emptyParams());
    return normalizeConfig(r as VeilConfig);
  }

  async version(): Promise<VersionResult> {
    const r: Object = await this.call('version', emptyParams());
    return r as VersionResult;
  }

  async conns(): Promise<Conn[]> {
    const r: Object = await this.call('conns', emptyParams());
    return (r === undefined || r === null) ? [] : r as Conn[];
  }

  async start(): Promise<void> {
    const p: StartParams = { tun_fd: -1 };
    await this.callT('start', p, 25000);
  }

  async stop(): Promise<void> {
    await this.callT('stop', emptyParams(), 20000);
  }

  async setMode(mode: string): Promise<Status> {
    const p: ModeParams = { mode: mode };
    const r: Object = await this.call('set_mode', p);
    return normalizeStatus(r as Status);
  }

  async select(group: string, tag: string): Promise<GroupStatus[]> {
    const p: SelectParams = { group: group, tag: tag };
    const r: Object = await this.call('select', p);
    return (r === undefined || r === null) ? [] : r as GroupStatus[];
  }

  async delay(tag: string, timeoutMs: number = 4000): Promise<DelayResult> {
    const p: DelayParams = { tag: tag, timeout_ms: timeoutMs };
    const r: Object = await this.callT('delay', p, timeoutMs + 3000);
    return r as DelayResult;
  }

  async importText(text: string): Promise<ImportResult> {
    const p: ImportParams = { text: text };
    const r: Object = await this.callT('import', p, 30000);
    return r as ImportResult;
  }

  async deleteNode(tag: string): Promise<void> {
    const p: DeleteParams = { tag: tag };
    await this.call('delete', p);
  }

  async subAdd(name: string, url: string): Promise<void> {
    const p: SubParams = { name: name, url: url };
    // Backend fetches the subscription (up to 25s + proxy fallback), so give it 60s.
    await this.callT('sub_add', p, 60000);
  }

  async subUpdate(name: string): Promise<NodeStatus[]> {
    const p: SubUpdateParams = { name: name };
    const r: Object = await this.callT('sub_update', p, 60000);
    return (r === undefined || r === null) ? [] : r as NodeStatus[];
  }

  async subDelete(name: string): Promise<void> {
    const p: SubUpdateParams = { name: name };
    await this.call('sub_delete', p);
  }

  async logs(afterId: number, limit: number = 200, level: string = ''): Promise<LogsResult> {
    const p: LogsParams = { after_id: afterId, limit: limit };
    if (level.length > 0) {
      p.level = level;
    }
    const r: Object = await this.call('logs', p);
    const res: LogsResult = r as LogsResult;
    if (res.lines === undefined || res.lines === null) {
      res.lines = [];
    }
    return res;
  }

  async setConfig(cfg: VeilConfig): Promise<Status> {
    const p: SetConfigParams = { config: cfg };
    const r: Object = await this.callT('set_config', p, 15000);
    return normalizeStatus(r as Status);
  }

  async resetStats(): Promise<void> {
    await this.call('reset_stats', emptyParams());
  }

  async closeConn(id: number): Promise<void> {
    const p: ConnParams = { id: id };
    await this.call('close_conn', p);
  }

  async closeAll(): Promise<void> {
    await this.call('close_all', emptyParams());
  }
}

function emptyParams(): EmptyParams {
  const p: EmptyParams = {};
  return p;
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void): void => {
    setTimeout(() => {
      resolve();
    }, ms);
  });
}
