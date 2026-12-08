import { CoreClient } from '../core/CoreClient';
import { K_STATUS, K_TAB, Store } from '../core/Store';
import { formatDelay } from '../core/Format';
import { emptyStatus, GroupStatus, Node, NodeStatus, Phase, Status, VeilConfig } from '../model/Types';
import { delayColor, themeOf } from '../theme/Theme';
import { EmptyBlock, Hairline, PageHeader, Tag } from './Ui';
import { Glyph } from './Glyph';
import { errorText, toast } from './Common';

interface DelayEntry {
  tag: string;
  delay: number;
  err: string;
}

const REFRESH_MS: number = 8000;
const PROBE_CONCURRENCY: number = 5;

/**
 * 节点 — policy groups & nodes from `status.groups`.
 * Supports concurrent speed testing, latency sorting, quick single-node probe,
 * and a full scrollable node editor sheet with delete support.
 */
@Component
export struct NodesView {
  @StorageProp('veilDark') dark: boolean = true;
  @Link @Watch('onCoreReady') coreReady: boolean;
  @StorageProp(K_STATUS) status: Status = emptyStatus();
  @State delays: DelayEntry[] = [];
  @State delayVersion: number = 0;
  @State refreshing: boolean = false;
  @State batchProbing: boolean = false;
  @State probingTags: string[] = [];
  @State collapsed: string[] = [];
  @State sortByDelay: boolean = false;

  // Scrollable sheet node editor
  @State editing: boolean = false;
  @State eTag: string = '';
  @State eType: string = '';
  @State eRemark: string = '';
  @State eServer: string = '';
  @State ePort: string = '';
  @State eUUID: string = '';
  @State ePassword: string = '';
  @State eMethod: string = '';
  @State eFlow: string = '';
  @State eSaving: boolean = false;

  private timer: number = -1;
  private loading: boolean = false;
  private mounted: boolean = false;
  private visible: boolean = false;

  aboutToAppear(): void {
    this.mounted = true;
    this.visible = true;
    if (this.coreReady) {
      this.startPolling();
    }
  }

  aboutToDisappear(): void {
    this.mounted = false;
    this.visible = false;
    this.stopPolling();
  }

  onCoreReady(): void {
    if (this.coreReady && this.mounted && this.visible) {
      this.startPolling();
    } else if (!this.coreReady) {
      this.stopPolling();
    }
  }

  private groupsOf(): GroupStatus[] {
    const g: GroupStatus[] = this.status.groups;
    return (g === undefined || g === null) ? [] : g;
  }

  private membersOf(group: GroupStatus): NodeStatus[] {
    const raw: NodeStatus[] = (group.members === undefined || group.members === null) ? [] : group.members;
    if (!this.sortByDelay) {
      return raw;
    }
    const copy: NodeStatus[] = raw.slice();
    copy.sort((a: NodeStatus, b: NodeStatus): number => {
      const ea: boolean = this.errorOf(a).length > 0;
      const eb: boolean = this.errorOf(b).length > 0;
      const da: number = ea ? 999999 : (this.delayOf(a) > 0 ? this.delayOf(a) : 500000);
      const db: number = eb ? 999999 : (this.delayOf(b) > 0 ? this.delayOf(b) : 500000);
      return da - db;
    });
    return copy;
  }

  private totalNodes(): number {
    const gs: GroupStatus[] = this.groupsOf();
    let count: number = 0;
    for (let i = 0; i < gs.length; i++) {
      const m: NodeStatus[] = gs[i].members;
      if (m !== undefined && m !== null) {
        count += m.length;
      }
    }
    return count;
  }

  private startPolling(): void {
    if (!this.mounted || !this.visible || !this.coreReady) {
      return;
    }
    this.stopPolling();
    this.load();
    this.timer = setInterval(() => {
      this.load();
    }, REFRESH_MS);
  }

  private stopPolling(): void {
    if (this.timer >= 0) {
      clearInterval(this.timer);
      this.timer = -1;
    }
  }

  private async load(): Promise<void> {
    if (this.loading || !this.coreReady) {
      return;
    }
    this.loading = true;
    try {
      await Store.get().refresh();
    } catch (_err) {
      // Keep the last known list; banner reports connectivity.
    }
    this.loading = false;
  }

  private isProbing(tag: string): boolean {
    return this.probingTags.indexOf(tag) >= 0;
  }

  private addProbing(tag: string): void {
    if (this.probingTags.indexOf(tag) < 0) {
      const next: string[] = this.probingTags.slice();
      next.push(tag);
      this.probingTags = next;
    }
  }

  private removeProbing(tag: string): void {
    const idx: number = this.probingTags.indexOf(tag);
    if (idx >= 0) {
      const next: string[] = this.probingTags.slice();
      next.splice(idx, 1);
      this.probingTags = next;
    }
  }

  private delayOf(node: NodeStatus): number {
    for (let i = 0; i < this.delays.length; i++) {
      if (this.delays[i].tag === node.tag) {
        return this.delays[i].delay;
      }
    }
    return node.delay_ms;
  }

  private errorOf(node: NodeStatus): string {
    for (let i = 0; i < this.delays.length; i++) {
      if (this.delays[i].tag === node.tag) {
        return this.delays[i].err;
      }
    }
    return '';
  }

  private setDelay(tag: string, delay: number, err: string): void {
    const next: DelayEntry[] = this.delays.slice();
    let found: boolean = false;
    for (let i = 0; i < next.length; i++) {
      if (next[i].tag === tag) {
        const entry: DelayEntry = { tag: tag, delay: delay, err: err };
        next[i] = entry;
        found = true;
        break;
      }
    }
    if (!found) {
      const entry: DelayEntry = { tag: tag, delay: delay, err: err };
      next.push(entry);
    }
    this.delays = next;
    this.delayVersion++;
  }

  private async probe(tag: string): Promise<void> {
    if (this.isProbing(tag) || !this.coreReady) {
      return;
    }
    if (!Phase.isActive(this.status.phase)) {
      toast('请先在「连接」页开启代理后再测速');
      return;
    }
    this.addProbing(tag);
    try {
      const r = await CoreClient.get().delay(tag, 4000);
      const err: string = r.err === undefined ? '' : r.err;
      this.setDelay(r.tag, r.delay_ms, err);
      if (err.length > 0) {
        toast(tag + ' 测速失败：' + err);
      }
    } catch (err) {
      this.setDelay(tag, 0, errorText(err));
      toast(errorText(err));
    }
    this.removeProbing(tag);
  }

  private async probeAll(): Promise<void> {
    if (this.batchProbing || !this.coreReady) {
      return;
    }
    if (!Phase.isActive(this.status.phase)) {
      toast('请先在「连接」页开启代理后再测速');
      return;
    }
    const seen: string[] = [];
    const gs: GroupStatus[] = this.groupsOf();
    for (let i = 0; i < gs.length; i++) {
      const members: NodeStatus[] = gs[i].members === undefined || gs[i].members === null ? [] : gs[i].members;
      for (let j = 0; j < members.length; j++) {
        const t: string = members[j].tag;
        if (seen.indexOf(t) < 0) {
          seen.push(t);
        }
      }
    }
    if (seen.length === 0) {
      return;
    }

    this.batchProbing = true;
    let cursor: number = 0;
    const worker = async (): Promise<void> => {
      while (cursor < seen.length && this.mounted) {
        const idx: number = cursor;
        cursor++;
        const tag: string = seen[idx];
        this.addProbing(tag);
        try {
          const r = await CoreClient.get().delay(tag, 4000);
          this.setDelay(r.tag, r.delay_ms, r.err === undefined ? '' : r.err);
        } catch (err) {
          this.setDelay(tag, 0, errorText(err));
        }
        this.removeProbing(tag);
      }
    };

    const tasks: Promise<void>[] = [];
    const nWorkers: number = seen.length < PROBE_CONCURRENCY ? seen.length : PROBE_CONCURRENCY;
    for (let i = 0; i < nWorkers; i++) {
      tasks.push(worker());
    }
    await Promise.all(tasks);
    this.batchProbing = false;
    await this.load();
    toast('全部节点测速完成');
  }

  private onPull(): void {
    this.refreshing = true;
    this.probeAll().then(() => {
      this.refreshing = false;
    }).catch(() => {
      this.refreshing = false;
    });
  }

  private async openEditor(tag: string): Promise<void> {
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      for (let i = 0; i < cfg.nodes.length; i++) {
        const n: Node = cfg.nodes[i];
        if (n.tag !== tag) {
          continue;
        }
        this.eTag = n.tag;
        this.eType = n.type;
        this.eRemark = n.remark === undefined ? '' : n.remark;
        this.eServer = n.server;
        this.ePort = n.port.toString();
        this.eUUID = n.uuid === undefined ? '' : n.uuid;
        this.ePassword = n.password === undefined ? '' : n.password;
        this.eMethod = n.method === undefined ? '' : n.method;
        this.eFlow = n.flow === undefined ? '' : n.flow;
        this.editing = true;
        return;
      }
      toast('找不到节点 ' + tag);
    } catch (err) {
      toast(errorText(err));
    }
  }

  private async saveEditor(): Promise<void> {
    if (this.eSaving) {
      return;
    }
    const server: string = this.eServer.trim();
    if (server.length === 0) {
      toast('服务器地址不能为空');
      return;
    }
    const port: number = parseInt(this.ePort.trim(), 10);
    if (isNaN(port) || port <= 0 || port > 65535) {
      toast('端口需为 1 - 65535 之间的整数');
      return;
    }
    this.eSaving = true;
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      let found: boolean = false;
      for (let i = 0; i < cfg.nodes.length; i++) {
        const n: Node = cfg.nodes[i];
        if (n.tag !== this.eTag) {
          continue;
        }
        found = true;
        n.remark = this.eRemark.trim();
        n.server = server;
        n.port = port;
        if (n.type === 'vless' || n.type === 'vmess') {
          n.uuid = this.eUUID.trim();
        }
        if (n.type === 'vless') {
          n.flow = this.eFlow.trim();
        }
        if (n.type === 'ss' || n.type === 'trojan' || n.type === 'hysteria2') {
          n.password = this.ePassword.trim();
        }
        if (n.type === 'ss' && this.eMethod.trim().length > 0) {
          n.method = this.eMethod.trim();
        }
      }
      if (!found) {
        toast('找不到该节点');
        this.eSaving = false;
        return;
      }
      await CoreClient.get().setConfig(cfg);
      this.editing = false;
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
      toast('节点配置已保存');
    } catch (err) {
      toast(errorText(err));
    }
    this.eSaving = false;
  }

  private confirmDeleteNode(): void {
    const tag: string = this.eTag;
    const display: string = this.eRemark.trim().length > 0 ? this.eRemark.trim() : tag;
    AlertDialog.show({
      title: '删除节点',
      message: '确定删除节点「' + display + '」吗？此操作不可撤销。',
      primaryButton: {
        value: '取消',
        action: () => {
        }
      },
      secondaryButton: {
        value: '删除',
        fontColor: '#DC2626',
        action: () => {
          this.deleteNode(tag);
        }
      }
    });
  }

  private async deleteNode(tag: string): Promise<void> {
    try {
      await CoreClient.get().deleteNode(tag);
      this.editing = false;
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
      toast('已删除节点');
    } catch (err) {
      toast(errorText(err));
    }
  }

  private async choose(group: string, node: NodeStatus): Promise<void> {
    if (!this.coreReady) {
      toast('核心不可用');
      return;
    }
    const label: string = (node.remark !== undefined && node.remark.length > 0) ? node.remark : node.tag;
    try {
      await Store.get().select(group, node.tag);
      const st: Status = AppStorage.get<Status>(K_STATUS) as Status;
      const live: boolean = st !== undefined && st !== null && Phase.isActive(st.phase);
      toast(live ? '已切换到 ' + label : '已选择 ' + label + '（连接后生效）');
    } catch (err) {
      toast(errorText(err));
    }
  }

  private isCollapsed(tag: string): boolean {
    return this.collapsed.indexOf(tag) >= 0;
  }

  private toggleGroup(tag: string): void {
    const next: string[] = this.collapsed.slice();
    const idx: number = next.indexOf(tag);
    if (idx >= 0) {
      next.splice(idx, 1);
    } else {
      next.push(tag);
    }
    this.collapsed = next;
  }

  private delayLabel(node: NodeStatus): string {
    if (this.isProbing(node.tag)) {
      return '测速中';
    }
    if (this.errorOf(node).length > 0) {
      return '超时';
    }
    const d: number = this.delayOf(node);
    if (d <= 0) {
      return '测速';
    }
    return formatDelay(d);
  }

  private groupNowLabel(group: GroupStatus): string {
    if (group.now.length === 0) {
      return '自动';
    }
    const ms: NodeStatus[] = group.members === undefined || group.members === null ? [] : group.members;
    for (let i = 0; i < ms.length; i++) {
      if (ms[i].tag === group.now) {
        const r: string | undefined = ms[i].remark;
        return r !== undefined && r.length > 0 ? r : ms[i].tag;
      }
    }
    return group.now;
  }

  private async retryCore(): Promise<void> {
    const ok: boolean = await CoreClient.get().reconnect();
    this.coreReady = ok;
    if (ok) {
      await this.load();
    } else {
      toast('核心仍不可用：' + CoreClient.get().getLastError());
    }
  }

  @Builder
  probeSwipe(tag: string) {
    Row({ space: 6 }) {
      Text(this.isProbing(tag) ? '测速中' : '测速')
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor('#FFFFFF')
        .padding({ left: 14, right: 14, top: 8, bottom: 8 })
        .borderRadius(10)
        .backgroundColor($r('app.color.veil_teal'))
        .onClick(() => {
          this.probe(tag);
        })

      Text('编辑')
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_text'))
        .padding({ left: 14, right: 14, top: 8, bottom: 8 })
        .borderRadius(10)
        .backgroundColor($r('app.color.veil_surface_alt'))
        .onClick(() => {
          this.openEditor(tag);
        })
    }
    .padding({ left: 8, right: 4 })
    .height('100%')
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  groupHeader(group: GroupStatus) {
    Row({ space: 8 }) {
      Text(group.tag)
        .fontSize(14)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_text'))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })

      Tag({ label: group.type, tone: themeOf(this.dark).indigo })

      Blank()

      Text(this.groupNowLabel(group))
        .fontSize(12)
        .fontColor($r('app.color.veil_text_dim'))
        .maxLines(1)
        .textOverflow({ overflow: TextOverflow.Ellipsis })
        .constraintSize({ maxWidth: 120 })

      Glyph({
        kind: this.isCollapsed(group.tag) ? 'chevronDown' : 'chevronUp',
        tint: themeOf(this.dark).textFaint,
        dim: 16,
        weight: 1.8
      })
    }
    .width('100%')
    .padding({ left: 14, right: 14, top: 12, bottom: 12 })
    .borderRadius(14)
    .backgroundColor($r('app.color.veil_surface_alt'))
    .margin({ bottom: 8 })
    .onClick(() => {
      this.toggleGroup(group.tag);
    })
  }

  @Builder
  memberRow(group: string, node: NodeStatus, selected: boolean) {
    Row({ space: 10 }) {
      Column()
        .width(3)
        .height(28)
        .borderRadius(2)
        .backgroundColor(selected ? $r('app.color.veil_teal') : Color.Transparent)

      Column({ space: 4 }) {
        Text(node.remark !== undefined && node.remark.length > 0 ? node.remark : node.tag)
          .fontSize(14)
          .fontWeight(selected ? FontWeight.Medium : FontWeight.Regular)
          .fontColor(selected ? $r('app.color.veil_teal') : $r('app.color.veil_text'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
          .textAlign(TextAlign.Start)

        Row({ space: 6 }) {
          Tag({ label: node.type.toUpperCase(), tone: themeOf(this.dark).textDim })
          if (node.remark !== undefined && node.remark.length > 0 && node.remark !== node.tag) {
            Text(node.tag)
              .fontSize(11)
              .fontColor($r('app.color.veil_text_faint'))
              .maxLines(1)
              .textOverflow({ overflow: TextOverflow.Ellipsis })
              .layoutWeight(1)
          }
        }
        .width('100%')
        .alignItems(VerticalAlign.Center)
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)

      Text(this.delayLabel(node))
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontFeature('"tnum" 1')
        .fontColor(this.errorOf(node).length > 0 ?
          themeOf(this.dark).err :
          (this.delayOf(node) > 0 ? delayColor(this.dark, this.delayOf(node)) : themeOf(this.dark).textFaint))
        .padding({ left: 10, right: 10, top: 5, bottom: 5 })
        .borderRadius(10)
        .backgroundColor($r('app.color.veil_surface_alt'))
        .onClick(() => {
          this.probe(node.tag);
        })

      Column() {
        Glyph({
          kind: 'edit',
          tint: themeOf(this.dark).textFaint,
          dim: 16,
          weight: 1.7
        })
      }
      .width(30)
      .height(30)
      .borderRadius(8)
      .justifyContent(FlexAlign.Center)
      .alignItems(HorizontalAlign.Center)
      .onClick(() => {
        this.openEditor(node.tag);
      })
    }
    .width('100%')
    .padding({ left: 10, right: 10, top: 12, bottom: 12 })
    .borderRadius(16)
    .backgroundColor($r('app.color.veil_surface'))
    .border({
      width: selected ? 1 : 0.5,
      color: selected ? themeOf(this.dark).teal + '88' : $r('app.color.veil_hairline')
    })
    .margin({ bottom: 8 })
    .onClick(() => {
      this.choose(group, node);
    })
    .gesture(LongPressGesture().onAction(() => {
      this.openEditor(node.tag);
    }))
  }

  @Builder
  editorSheet() {
    Scroll() {
      Column({ space: 14 }) {
        Row() {
          Column({ space: 2 }) {
            Text('编辑节点')
              .fontSize(18)
              .fontWeight(FontWeight.Bold)
              .fontColor($r('app.color.veil_text'))
            Text(this.eType.toUpperCase() + ' · ' + this.eTag)
              .fontSize(12)
              .fontColor($r('app.color.veil_text_faint'))
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)

          Text(this.eSaving ? '保存中…' : '保存')
            .fontSize(14)
            .fontWeight(FontWeight.Medium)
            .fontColor('#FFFFFF')
            .padding({ left: 18, right: 18, top: 8, bottom: 8 })
            .borderRadius(12)
            .backgroundColor($r('app.color.veil_teal'))
            .onClick(() => {
              this.saveEditor();
            })
        }
        .width('100%')

        Column({ space: 6 }) {
          Text('显示名称（备注）')
            .fontSize(12)
            .fontColor($r('app.color.veil_text_dim'))
          TextInput({ text: this.eRemark, placeholder: '自定义名称' })
            .height(42)
            .fontSize(14)
            .backgroundColor($r('app.color.veil_surface_alt'))
            .borderRadius(12)
            .onChange((v: string) => {
              this.eRemark = v;
            })
        }
        .alignItems(HorizontalAlign.Start)
        .width('100%')

        Row({ space: 10 }) {
          Column({ space: 6 }) {
            Text('服务器地址')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.eServer, placeholder: 'example.com' })
              .height(42)
              .fontSize(14)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.eServer = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(2)

          Column({ space: 6 }) {
            Text('端口')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.ePort, placeholder: '443' })
              .height(42)
              .fontSize(14)
              .type(InputType.Number)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.ePort = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .layoutWeight(1)
        }
        .width('100%')

        if (this.eType === 'vless' || this.eType === 'vmess') {
          Column({ space: 6 }) {
            Text('UUID')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.eUUID, placeholder: '用户 UUID' })
              .height(42)
              .fontSize(13)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.eUUID = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .width('100%')
        }

        if (this.eType === 'ss') {
          Column({ space: 6 }) {
            Text('加密方式')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.eMethod, placeholder: '如 aes-256-gcm / 2022-blake3-aes-128-gcm' })
              .height(42)
              .fontSize(13)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.eMethod = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .width('100%')
        }

        if (this.eType === 'ss' || this.eType === 'trojan' || this.eType === 'hysteria2') {
          Column({ space: 6 }) {
            Text('密码')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.ePassword, placeholder: '节点密码' })
              .height(42)
              .fontSize(13)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.ePassword = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .width('100%')
        }

        if (this.eType === 'vless') {
          Column({ space: 6 }) {
            Text('Flow（流控）')
              .fontSize(12)
              .fontColor($r('app.color.veil_text_dim'))
            TextInput({ text: this.eFlow, placeholder: '如 xtls-rprx-vision（可留空）' })
              .height(42)
              .fontSize(13)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .borderRadius(12)
              .onChange((v: string) => {
                this.eFlow = v;
              })
          }
          .alignItems(HorizontalAlign.Start)
          .width('100%')
        }

        Hairline()

        Button('删除此节点')
          .width('100%')
          .height(42)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_err'))
          .backgroundColor(themeOf(this.dark).err + '1A')
          .borderRadius(14)
          .onClick(() => {
            this.confirmDeleteNode();
          })

        Column().height(20)
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 10, bottom: 20 })
    }
    .scrollBar(BarState.Off)
    .width('100%')
  }

  build() {
    Column() {
      PageHeader({
        title: '节点',
        subtitle: this.totalNodes() > 0 ?
          '共 ' + this.totalNodes().toString() + ' 个节点 · 点击延迟测速，左滑更多操作' :
          '导入订阅或分享链接后即可切换出口节点',
        action: '+ 导入',
        actionAccent: false,
        onAction: () => {
          AppStorage.setOrCreate(K_TAB, 2);
        }
      })

      if (!this.coreReady) {
        EmptyBlock({
          title: '核心未启动',
          subtitle: '后台核心进程尚未就绪，暂时无法读取节点列表。',
          action: '重试启动核心',
          onAction: () => {
            this.retryCore();
          }
        })
      } else if (this.groupsOf().length === 0) {
        EmptyBlock({
          title: '还没有节点',
          subtitle: '前往「规则」页粘贴分享链接或添加订阅地址，节点会自动出现在这里。',
          action: '前往导入',
          onAction: () => {
            AppStorage.setOrCreate(K_TAB, 2);
          }
        })
      } else {
        // ---- quick toolbar: test all + sort by latency ------------------
        Row({ space: 10 }) {
          Row({ space: 6 }) {
            Glyph({
              kind: 'bolt',
              tint: themeOf(this.dark).teal,
              dim: 16,
              weight: 1.8,
              active: this.batchProbing
            })
            Text(this.batchProbing ? '测速中…' : '全部测速')
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.veil_teal'))
          }
          .padding({ left: 14, right: 14, top: 8, bottom: 8 })
          .borderRadius(12)
          .backgroundColor(themeOf(this.dark).teal + '18')
          .onClick(() => {
            this.probeAll();
          })

          Row({ space: 6 }) {
            Glyph({
              kind: 'sort',
              tint: this.sortByDelay ? themeOf(this.dark).teal : themeOf(this.dark).textDim,
              dim: 16,
              weight: 1.8
            })
            Text(this.sortByDelay ? '按延迟排序' : '默认顺序')
              .fontSize(13)
              .fontWeight(this.sortByDelay ? FontWeight.Medium : FontWeight.Regular)
              .fontColor(this.sortByDelay ? $r('app.color.veil_teal') : $r('app.color.veil_text_dim'))
          }
          .padding({ left: 14, right: 14, top: 8, bottom: 8 })
          .borderRadius(12)
          .backgroundColor($r('app.color.veil_surface'))
          .border({
            width: 0.5,
            color: this.sortByDelay ? themeOf(this.dark).teal + '66' : $r('app.color.veil_hairline')
          })
          .onClick(() => {
            this.sortByDelay = !this.sortByDelay;
          })

          Blank()
        }
        .width('100%')
        .padding({ left: 16, right: 16, bottom: 10 })

        Refresh({ refreshing: $$this.refreshing }) {
          List({ space: 0 }) {
            ForEach(this.groupsOf(), (group: GroupStatus) => {
              ListItemGroup({ header: this.groupHeader(group) }) {
                if (!this.isCollapsed(group.tag)) {
                  ForEach(this.membersOf(group), (node: NodeStatus) => {
                    ListItem() {
                      this.memberRow(group.tag, node, group.now === node.tag)
                    }
                    .swipeAction({ end: this.probeSwipe(node.tag) })
                  }, (node: NodeStatus) => group.tag + '/' + node.tag + '|' +
                    (group.now === node.tag ? '1' : '0') + '|' +
                    (node.remark === undefined ? '' : node.remark) + '|' +
                    this.delayOf(node).toString() + '|' +
                    this.errorOf(node) + '|' +
                    (this.isProbing(node.tag) ? 'P' : ''))
                }
              }
              .margin({ bottom: 8 })
            }, (group: GroupStatus) => group.tag + '|' + group.now + '|' +
              (this.isCollapsed(group.tag) ? '1' : '0') + '|' +
              (group.members === undefined || group.members === null ? '0' : group.members.length.toString()) + '|' +
              (this.sortByDelay ? 'S' : 'N') + '|' + this.delayVersion.toString())
          }
          .width('100%')
          .height('100%')
          .padding({ left: 16, right: 16, bottom: 16 })
          .scrollBar(BarState.Off)
          .edgeEffect(EdgeEffect.Spring)
        }
        .onRefreshing(() => {
          this.onPull();
        })
        .layoutWeight(1)
        .width('100%')
      }
    }
    .width('100%')
    .height('100%')
    .bindSheet($$this.editing, this.editorSheet(), {
      height: SheetSize.LARGE,
      dragBar: true,
      backgroundColor: $r('app.color.veil_surface')
    })
    .onVisibleAreaChange([0.0, 1.0], (isVisible: boolean, ratio: number) => {
      const nowVisible: boolean = isVisible && ratio > 0;
      if (nowVisible === this.visible) {
        return;
      }
      this.visible = nowVisible;
      if (nowVisible && this.coreReady) {
        this.startPolling();
      } else {
        this.stopPolling();
      }
    })
  }
}
