import { formBindingData, formProvider } from '@kit.FormKit';
import { preferences } from '@kit.ArkData';
import { common } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { CoreClient } from './CoreClient';
import { formatBytes, formatRate } from './Format';
import { activeNodeName, emptyStatus, normalizeStatus, Phase, Status } from '../model/Types';

const TAG = 'VeilStore';

/** AppStorage keys shared by every screen (and written optimistically on tap). */
export const K_STATUS: string = 'veilStatus';
export const K_MODE: string = 'veilMode';
export const K_TAB: string = 'veilActiveTab';

/** Data the desktop card renders; field names must match VeilCard's props. */
export class CardData {
  phase: string = Phase.STOPPED;
  connected: boolean = false;
  node: string = '未选择节点';
  downRate: string = '—';
  upRate: string = '—';
  totalDown: string = '0 B';
  totalUp: string = '0 B';
  stateLabel: string = '未连接';
  accent: string = '#64748B';
  mode: string = 'rule';
  nodeCount: number = 0;
}

function labelOf(phase: string): string {
  if (phase === Phase.RUNNING) {
    return '已连接';
  }
  if (phase === Phase.DEGRADED) {
    return '已降级';
  }
  if (phase === Phase.STARTING) {
    return '连接中';
  }
  if (phase === Phase.STOPPING) {
    return '断开中';
  }
  if (phase === Phase.FAILED) {
    return '失败';
  }
  return '未连接';
}

function accentOf(phase: string): string {
  if (phase === Phase.RUNNING) {
    return '#14B8A6';
  }
  if (phase === Phase.DEGRADED) {
    return '#F59E0B';
  }
  if (phase === Phase.STARTING || phase === Phase.STOPPING) {
    return '#6366F1';
  }
  if (phase === Phase.FAILED) {
    return '#EF4444';
  }
  return '#64748B';
}

export class Store {
  private static inst: Store | null = null;

  static get(): Store {
    if (Store.inst === null) {
      Store.inst = new Store();
    }
    return Store.inst;
  }

  /** Clears stale status when the core disconnects so UI never lies. */
  resetOffline(): void {
    AppStorage.setOrCreate(K_STATUS, emptyStatus());
  }

  /** Pulls status once and publishes it. */
  async refresh(): Promise<Status | null> {
    try {
      const s: Status = normalizeStatus(await CoreClient.get().status());
      AppStorage.setOrCreate(K_STATUS, s);
      if (s.mode.length > 0) {
        AppStorage.setOrCreate(K_MODE, s.mode);
      }
      return s;
    } catch (err) {
      return null;
    }
  }

  /** Optimistically sets the mode locally, then confirms with the core. */
  async setMode(mode: string): Promise<void> {
    const rawPrev: string | undefined = AppStorage.get<string>(K_MODE);
    const prev: string = rawPrev !== undefined && rawPrev.length > 0 ? rawPrev : 'rule';
    AppStorage.setOrCreate(K_MODE, mode);
    try {
      const s: Status = normalizeStatus(await CoreClient.get().setMode(mode));
      AppStorage.setOrCreate(K_STATUS, s);
      AppStorage.setOrCreate(K_MODE, s.mode.length > 0 ? s.mode : mode);
      this.pushCards(s);
    } catch (err) {
      AppStorage.setOrCreate(K_MODE, prev);
      throw err as Error;
    }
  }

  /** Switches the active node and publishes the refreshed status. */
  async select(group: string, tag: string): Promise<void> {
    await CoreClient.get().select(group, tag);
    const fresh: Status | null = await this.refresh();
    if (fresh !== null) {
      this.pushCards(fresh);
    }
  }

  async start(): Promise<void> {
    try {
      await CoreClient.get().start();
    } catch (err) {
      await this.refresh();
      throw err as Error;
    }
    const s: Status | null = await this.refresh();
    if (s !== null) {
      this.pushCards(s);
    }
  }

  async stop(): Promise<void> {
    try {
      await CoreClient.get().stop();
    } catch (err) {
      await this.refresh();
      throw err as Error;
    }
    const s: Status | null = await this.refresh();
    if (s !== null) {
      this.pushCards(s);
    }
  }

  /** Rotates to the next member of the group holding the active node. */
  async rotateNode(): Promise<void> {
    const s: Status = normalizeStatus(await CoreClient.get().status());
    for (let i = 0; i < s.groups.length; i++) {
      const g = s.groups[i];
      if (g.members.length === 0) {
        continue;
      }
      let idx: number = 0;
      for (let j = 0; j < g.members.length; j++) {
        if (g.members[j].tag === g.now) {
          idx = j;
          break;
        }
      }
      const next = g.members[(idx + 1) % g.members.length];
      await this.select(g.tag, next.tag);
      return;
    }
  }

  /** Pushes the current state into every desktop card (best effort). */
  async pushCards(rawStatus: Status): Promise<void> {
    try {
      const s: Status = normalizeStatus(rawStatus);
      const ctx: common.UIAbilityContext | null = CoreClient.get().abilityContext();
      if (ctx === null) {
        return;
      }
      // Drop cross-process in-memory cache so newly added card formIds from
      // the :form process are always observed.
      try {
        const prefOpts: preferences.Options = { name: 'veil_cards' };
        await preferences.removePreferencesFromCache(ctx, prefOpts);
      } catch (_e) {
      }
      const store = await preferences.getPreferences(ctx, 'veil_cards');
      const raw: string = await store.get('formIds', '[]') as string;
      const ids: string[] = JSON.parse(raw) as string[];
      if (ids.length === 0) {
        return;
      }
      const data: CardData = new CardData();
      const active: boolean = Phase.isActive(s.phase);
      data.phase = s.phase;
      data.connected = active;
      data.stateLabel = labelOf(s.phase);
      data.accent = accentOf(s.phase);
      data.downRate = formatRate(s.traffic.down_rate);
      data.upRate = formatRate(s.traffic.up_rate);
      data.totalDown = formatBytes(s.traffic.down);
      data.totalUp = formatBytes(s.traffic.up);
      data.mode = s.mode.length > 0 ? s.mode : 'rule';
      data.node = activeNodeName(s);
      for (let i = 0; i < s.groups.length; i++) {
        data.nodeCount += s.groups[i].members.length;
      }
      try {
        await store.put('lastData', JSON.stringify(data));
        await store.flush();
      } catch (err) {
        hilog.debug(0x00FF, TAG, 'cache card data: %{public}s', String(err));
      }
      const bd: formBindingData.FormBindingData = formBindingData.createFormBindingData(data);
      for (let i = 0; i < ids.length; i++) {
        try {
          await formProvider.updateForm(ids[i], bd);
        } catch (err) {
          hilog.debug(0x00FF, TAG, 'updateForm %{public}s: %{public}s', ids[i], String(err));
        }
      }
    } catch (err) {
      hilog.debug(0x00FF, TAG, 'pushCards: %{public}s', String(err));
    }
  }
}
