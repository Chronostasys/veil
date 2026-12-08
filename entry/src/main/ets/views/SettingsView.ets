import { CoreClient } from '../core/CoreClient';
import { K_STATUS, Store } from '../core/Store';
import { formatBytes, formatClock, formatCount } from '../core/Format';
import { Conn, emptyConfig, emptyStatus, LogLine, LogsResult, Status, VeilConfig, VersionResult } from '../model/Types';
import { phaseColor, phaseLabel, themeOf } from '../theme/Theme';
import { Chip, EmptyBlock, Hairline, KeyValueRow, NavRow, PageHeader, SectionTitle, Tag } from './Ui';
import { errorText, toast } from './Common';

const LOG_POLL_MS: number = 1500;
const CONN_POLL_MS: number = 2500;
const LOG_CAP: number = 300;

/**
 * 设置 — tunnel & DNS settings, traffic totals, about block, plus spacious
 * modal sheets for live connections, core logs, and process diagnostics.
 *
 * Every config mutation fetches a fresh copy from the core before patching so
 * concurrent edits from Nodes/Rules are never silently overwritten.
 */
@Component
export struct SettingsView {
  @StorageProp('veilDark') dark: boolean = true;
  @Link @Watch('onCoreReady') coreReady: boolean;
  @StorageProp(K_STATUS) status: Status = emptyStatus();

  @State cfg: VeilConfig = emptyConfig();
  @State loaded: boolean = false;
  @State mtuText: string = '1280';
  @State ipv4Text: string = '172.19.0.1';
  @State dnsText: string = '172.19.0.2';
  @State mixedText: string = '127.0.0.1:7890';
  @State saving: boolean = false;

  @State trafficUp: number = 0;
  @State trafficDown: number = 0;
  @State trafficTotal: number = 0;

  @State version: string = '';
  @State commit: string = '';

  // Modal sheets (zero idle polling when sheets are closed!)
  @State showConnsSheet: boolean = false;
  @State conns: Conn[] = [];

  @State showLogsSheet: boolean = false;
  @State logLines: LogLine[] = [];
  @State logLevel: string = '';
  @State autoScroll: boolean = true;

  @State showHealthSheet: boolean = false;

  private logTimer: number = -1;
  private connTimer: number = -1;
  private afterId: number = 0;
  private logScroller: Scroller = new Scroller();
  private logBusy: boolean = false;

  aboutToAppear(): void {
    if (this.coreReady) {
      this.refreshPage();
    }
  }

  aboutToDisappear(): void {
    this.stopSheetTimers();
  }

  onCoreReady(): void {
    if (this.coreReady) {
      this.refreshPage();
    } else {
      this.stopSheetTimers();
    }
  }

  private stopSheetTimers(): void {
    this.stopLogTimer();
    this.stopConnTimer();
  }

  private stopLogTimer(): void {
    if (this.logTimer >= 0) {
      clearInterval(this.logTimer);
      this.logTimer = -1;
    }
  }

  private stopConnTimer(): void {
    if (this.connTimer >= 0) {
      clearInterval(this.connTimer);
      this.connTimer = -1;
    }
  }

  private async refreshPage(): Promise<void> {
    await this.loadConfig();
    await this.loadVersion();
    await this.refreshTraffic();
  }

  private async loadConfig(): Promise<void> {
    if (!this.coreReady) {
      return;
    }
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      this.cfg = cfg;
      this.mtuText = cfg.tun.mtu.toString();
      this.ipv4Text = cfg.tun.ipv4;
      this.dnsText = cfg.tun.dns;
      this.mixedText = cfg.mixed;
      this.loaded = true;
    } catch (err) {
      toast(errorText(err));
    }
  }

  private async loadVersion(): Promise<void> {
    try {
      const v: VersionResult = await CoreClient.get().version();
      this.version = v.version;
      this.commit = v.commit === undefined ? '' : v.commit;
    } catch (_err) {
      // Version is cosmetic.
    }
  }

  private async refreshTraffic(): Promise<void> {
    try {
      const s: Status | null = await Store.get().refresh();
      if (s !== null) {
        this.trafficUp = s.traffic.up;
        this.trafficDown = s.traffic.down;
        this.trafficTotal = s.traffic.total_conn;
      }
    } catch (_err) {
      // Handled by CoreClient state callbacks.
    }
  }

  private isNetworkDirty(): boolean {
    if (!this.loaded) {
      return false;
    }
    return this.mtuText.trim() !== this.cfg.tun.mtu.toString() ||
      this.ipv4Text.trim() !== this.cfg.tun.ipv4 ||
      this.dnsText.trim() !== this.cfg.tun.dns ||
      this.mixedText.trim() !== this.cfg.mixed;
  }

  /**
   * Always reads a fresh config from the core before applying `mutator`, so
   * edits made on Nodes/Rules tabs are never clobbered.
   */
  private async applyFresh(mutator: (c: VeilConfig) => void): Promise<boolean> {
    if (this.saving) {
      return false;
    }
    if (!this.coreReady) {
      toast('核心不可用');
      return false;
    }
    this.saving = true;
    try {
      const fresh: VeilConfig = await CoreClient.get().config();
      mutator(fresh);
      await CoreClient.get().setConfig(fresh);
      this.cfg = fresh;
      this.mtuText = fresh.tun.mtu.toString();
      this.ipv4Text = fresh.tun.ipv4;
      this.dnsText = fresh.tun.dns;
      this.mixedText = fresh.mixed;
      toast('配置已保存');
      await this.refreshTraffic();
      this.saving = false;
      return true;
    } catch (err) {
      toast(errorText(err));
      this.saving = false;
      return false;
    }
  }

  private async saveNetworkFields(): Promise<void> {
    const mtu: number = parseInt(this.mtuText.trim(), 10);
    if (isNaN(mtu) || mtu < 576 || mtu > 9000) {
      toast('MTU 需在 576 - 9000 之间');
      return;
    }
    const ipv4: string = this.ipv4Text.trim();
    if (ipv4.length === 0) {
      toast('隧道地址不能为空');
      return;
    }
    const dns: string = this.dnsText.trim();
    if (dns.length === 0) {
      toast('DNS 地址不能为空');
      return;
    }
    const mixed: string = this.mixedText.trim();
    const parts: string[] = mixed.split(':');
    const port: number = parts.length === 2 ? parseInt(parts[1], 10) : NaN;
    if (parts.length !== 2 || parts[0].length === 0 || isNaN(port) || port <= 0 || port > 65535) {
      toast('本地混合端口格式应为 host:port，例如 127.0.0.1:7890');
      return;
    }
    await this.applyFresh((c: VeilConfig) => {
      c.tun.mtu = mtu;
      c.tun.ipv4 = ipv4;
      c.tun.dns = dns;
      c.mixed = mixed;
    });
  }

  private setLogLevel(level: string): void {
    if (!this.loaded || level === this.cfg.log_level) {
      return;
    }
    this.applyFresh((c: VeilConfig) => {
      c.log_level = level;
    });
  }

  private setAutoRoute(on: boolean): void {
    if (!this.loaded || this.saving || on === this.cfg.tun.auto_route) {
      return;
    }
    this.applyFresh((c: VeilConfig) => {
      c.tun.auto_route = on;
    });
  }

  private setBypassLan(on: boolean): void {
    if (!this.loaded || this.saving || on === this.cfg.tun.bypass_lan) {
      return;
    }
    this.applyFresh((c: VeilConfig) => {
      c.tun.bypass_lan = on;
    });
  }

  private setDnsEnable(on: boolean): void {
    if (!this.loaded || this.saving || on === this.cfg.dns.enable) {
      return;
    }
    this.applyFresh((c: VeilConfig) => {
      c.dns.enable = on;
    });
  }

  private confirmResetStats(): void {
    AlertDialog.show({
      title: '重置流量统计',
      message: '将累计上传、下载和连接计数归零。',
      primaryButton: {
        value: '取消',
        action: () => {
        }
      },
      secondaryButton: {
        value: '重置',
        fontColor: '#DC2626',
        action: () => {
          this.resetStats();
        }
      }
    });
  }

  private async resetStats(): Promise<void> {
    try {
      await CoreClient.get().resetStats();
      this.trafficUp = 0;
      this.trafficDown = 0;
      this.trafficTotal = 0;
      toast('流量统计已重置');
    } catch (err) {
      toast(errorText(err));
    }
  }

  // ---- Connections modal -------------------------------------------------

  private openConnsSheet(): void {
    this.showConnsSheet = true;
    this.pullConns();
    this.stopConnTimer();
    this.connTimer = setInterval(() => {
      this.pullConns();
    }, CONN_POLL_MS);
  }

  private async pullConns(): Promise<void> {
    if (!this.coreReady || !this.showConnsSheet) {
      return;
    }
    try {
      this.conns = await CoreClient.get().conns();
    } catch (_err) {
      // keep last snapshot
    }
  }

  private async closeConn(c: Conn): Promise<void> {
    try {
      await CoreClient.get().closeConn(c.id);
      await this.pullConns();
      toast('已断开 ' + c.dest);
    } catch (err) {
      toast(errorText(err));
    }
  }

  private closeAllConns(): void {
    AlertDialog.show({
      title: '断开全部连接',
      message: '所有活动连接将被关闭，后续流量会自动重新建立连接。',
      primaryButton: {
        value: '取消',
        action: () => {
        }
      },
      secondaryButton: {
        value: '断开全部',
        fontColor: '#DC2626',
        action: () => {
          CoreClient.get().closeAll().then(() => {
            this.pullConns();
            toast('已断开全部连接');
          }).catch((e: Object) => {
            toast(errorText(e));
          });
        }
      }
    });
  }

  // ---- Logs modal --------------------------------------------------------

  private openLogsSheet(): void {
    this.showLogsSheet = true;
    this.pullLogs();
    this.stopLogTimer();
    this.logTimer = setInterval(() => {
      this.pullLogs();
    }, LOG_POLL_MS);
  }

  private applyLogLevelFilter(level: string): void {
    this.logLevel = level;
    this.logLines = [];
    this.afterId = 0;
    this.pullLogs();
  }

  private clearLogView(): void {
    this.logLines = [];
  }

  private async pullLogs(): Promise<void> {
    if (this.logBusy || !this.coreReady || !this.showLogsSheet) {
      return;
    }
    this.logBusy = true;
    try {
      const r: LogsResult = await CoreClient.get().logs(this.afterId, 200, this.logLevel);
      if (r.lines !== undefined && r.lines.length > 0) {
        const next: LogLine[] = this.logLines.slice();
        for (let i = 0; i < r.lines.length; i++) {
          next.push(r.lines[i]);
        }
        while (next.length > LOG_CAP) {
          next.shift();
        }
        this.logLines = next;
        this.afterId = r.last_id;
        if (this.autoScroll) {
          setTimeout(() => {
            this.logScroller.scrollEdge(Edge.Bottom);
          }, 40);
        }
      }
    } catch (_err) {
      // silent
    }
    this.logBusy = false;
  }

  private levelTone(level: string): string {
    const l: string = level.toLowerCase();
    if (l === 'error' || l === 'fatal') {
      return themeOf(this.dark).err;
    }
    if (l === 'warn' || l === 'warning') {
      return themeOf(this.dark).warn;
    }
    if (l === 'debug') {
      return themeOf(this.dark).textFaint;
    }
    return themeOf(this.dark).textDim;
  }

  @Builder
  connRow(c: Conn) {
    Row({ space: 10 }) {
      Column({ space: 3 }) {
        Text(c.dest)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(c.network.toUpperCase() + ' · ' + c.outbound + (c.rule !== undefined && c.rule.length > 0 ?
          ' · ' + c.rule : ''))
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
          .width('100%')
          .textAlign(TextAlign.Start)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)

      Text(formatBytes(c.up + c.down))
        .fontSize(12)
        .fontFeature('"tnum" 1')
        .fontColor($r('app.color.veil_text_dim'))

      Text('断开')
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_err'))
        .padding({ left: 10, right: 10, top: 5, bottom: 5 })
        .borderRadius(8)
        .backgroundColor(themeOf(this.dark).err + '18')
        .onClick(() => {
          this.closeConn(c);
        })
    }
    .width('100%')
    .padding({ top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  connsSheet() {
    Column({ space: 12 }) {
      Row() {
        Text('活动连接 · ' + this.conns.length.toString())
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
        Blank()
        if (this.conns.length > 0) {
          Text('断开全部')
            .fontSize(13)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.veil_err'))
            .padding({ left: 12, right: 12, top: 6, bottom: 6 })
            .borderRadius(10)
            .backgroundColor(themeOf(this.dark).err + '18')
            .onClick(() => {
              this.closeAllConns();
            })
        }
      }
      .width('100%')

      if (this.conns.length === 0) {
        EmptyBlock({
          title: '暂无活动连接',
          subtitle: '隧道运行并产生流量时，这里会实时展示每条连接的去向与命中规则。'
        })
      } else {
        List({ space: 0 }) {
          ForEach(this.conns, (c: Conn) => {
            ListItem() {
              Column() {
                this.connRow(c)
                Hairline()
              }
            }
          }, (c: Conn) => c.id.toString() + '|' + c.up.toString() + '|' + c.down.toString())
        }
        .layoutWeight(1)
        .width('100%')
        .scrollBar(BarState.Off)
      }
    }
    .width('100%')
    .height('100%')
    .padding({ left: 18, right: 18, top: 10, bottom: 16 })
  }

  @Builder
  logsSheet() {
    Column({ space: 12 }) {
      Row({ space: 10 }) {
        Text('运行日志')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
        Blank()
        Text(this.autoScroll ? '自动滚动' : '已暂停')
          .fontSize(12)
          .fontColor(this.autoScroll ? $r('app.color.veil_teal') : $r('app.color.veil_text_faint'))
          .padding({ left: 10, right: 10, top: 5, bottom: 5 })
          .borderRadius(10)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .onClick(() => {
            this.autoScroll = !this.autoScroll;
          })
        Text('清屏')
          .fontSize(12)
          .fontColor($r('app.color.veil_text_dim'))
          .padding({ left: 10, right: 10, top: 5, bottom: 5 })
          .borderRadius(10)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .onClick(() => {
            this.clearLogView();
          })
      }
      .width('100%')

      Row({ space: 8 }) {
        Chip({
          label: '全部', active: this.logLevel.length === 0,
          tone: themeOf(this.dark).teal,
          onTap: () => {
            this.applyLogLevelFilter('');
          }
        })
        Chip({
          label: 'info', active: this.logLevel === 'info',
          tone: themeOf(this.dark).teal,
          onTap: () => {
            this.applyLogLevelFilter('info');
          }
        })
        Chip({
          label: 'warn', active: this.logLevel === 'warn',
          tone: themeOf(this.dark).warn,
          onTap: () => {
            this.applyLogLevelFilter('warn');
          }
        })
        Chip({
          label: 'error', active: this.logLevel === 'error',
          tone: themeOf(this.dark).err,
          onTap: () => {
            this.applyLogLevelFilter('error');
          }
        })
      }
      .width('100%')

      List({ space: 0, scroller: this.logScroller }) {
        ForEach(this.logLines, (line: LogLine) => {
          ListItem() {
            Row({ space: 8 }) {
              Text(formatClock(line.time))
                .fontSize(10)
                .fontColor($r('app.color.veil_text_faint'))
                .fontFeature('"tnum" 1')
              Text(line.level.toUpperCase())
                .fontSize(10)
                .fontWeight(FontWeight.Medium)
                .fontColor(this.levelTone(line.level))
                .width(40)
              Text(line.msg)
                .fontSize(12)
                .fontColor($r('app.color.veil_text'))
                .layoutWeight(1)
                .maxLines(6)
            }
            .width('100%')
            .alignItems(VerticalAlign.Top)
            .padding({ top: 5, bottom: 5 })
          }
        }, (line: LogLine) => line.id.toString())
      }
      .layoutWeight(1)
      .width('100%')
      .padding(12)
      .borderRadius(16)
      .backgroundColor($r('app.color.veil_surface_alt'))
      .scrollBar(BarState.Auto)
    }
    .width('100%')
    .height('100%')
    .padding({ left: 18, right: 18, top: 10, bottom: 16 })
  }

  @Builder
  healthSheet() {
    Scroll() {
      Column({ space: 4 }) {
        Text('核心运行诊断')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)
          .margin({ bottom: 8 })

        KeyValueRow({
          label: '隧道阶段',
          value: phaseLabel(this.status.phase),
          tone: phaseColor(this.dark, this.status.phase)
        })
        Hairline()
        KeyValueRow({
          label: '心跳间隔',
          value: this.status.health.heartbeat_ago_ms < 0 ?
            '—' : this.status.health.heartbeat_ago_ms.toString() + ' ms 前',
          tone: this.status.health.heartbeat_ago_ms > 3000 ? themeOf(this.dark).err : ''
        })
        Hairline()
        KeyValueRow({
          label: '守护重启次数',
          value: this.status.health.restarts.toString(),
          tone: this.status.health.restarts > 0 ? themeOf(this.dark).warn : ''
        })
        Hairline()
        KeyValueRow({
          label: 'Go 协程 / 文件句柄',
          value: this.status.health.goroutines.toString() + ' / ' + this.status.health.open_fds.toString()
        })
        Hairline()
        KeyValueRow({
          label: '核心堆内存',
          value: this.status.health.heap_mb > 0 ? this.status.health.heap_mb.toFixed(1) + ' MB' : '—'
        })
        Hairline()
        Row() {
          Text('TUN / 内置 DNS')
            .fontSize(14)
            .fontColor($r('app.color.veil_text_dim'))
          Blank()
          Tag({
            label: this.status.tun.up ? 'TUN 就绪' : 'TUN 未就绪',
            tone: this.status.tun.up ? themeOf(this.dark).ok : themeOf(this.dark).textFaint
          })
          Blank().width(6)
          Tag({
            label: this.status.dns.enabled ? 'DNS 已启用' : 'DNS 关闭',
            tone: this.status.dns.enabled ? themeOf(this.dark).teal : themeOf(this.dark).textFaint
          })
        }
        .width('100%')
        .padding({ top: 11, bottom: 11 })

        if (this.status.tun.err !== undefined && this.status.tun.err.length > 0) {
          Hairline()
          KeyValueRow({ label: 'TUN 错误', value: this.status.tun.err, tone: themeOf(this.dark).err })
        }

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
        title: '设置',
        subtitle: '网络隧道、分流 DNS 与运行诊断'
      })

      if (!this.coreReady) {
        EmptyBlock({
          title: '核心不可用',
          subtitle: '设置项直接持久化在后台核心配置中，未连接时无法读取或修改。'
        })
      } else {
        Scroll() {
          Column({ space: 14 }) {
            // ---- network & tunnel ---------------------------------------
            Column({ space: 0 }) {
              SectionTitle({
                title: '网络与隧道',
                action: this.isNetworkDirty() ? (this.saving ? '保存中…' : '保存更改') : '',
                onAction: () => {
                  this.saveNetworkFields();
                }
              })

              Row() {
                Text('MTU')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                TextInput({ text: $$this.mtuText })
                  .width(104)
                  .height(36)
                  .fontSize(14)
                  .type(InputType.Number)
                  .textAlign(TextAlign.End)
                  .backgroundColor($r('app.color.veil_surface_alt'))
                  .borderRadius(10)
                  .onSubmit(() => {
                    this.saveNetworkFields();
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })

              Hairline()

              Row() {
                Text('隧道地址')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                TextInput({ text: $$this.ipv4Text })
                  .width(164)
                  .height(36)
                  .fontSize(14)
                  .textAlign(TextAlign.End)
                  .backgroundColor($r('app.color.veil_surface_alt'))
                  .borderRadius(10)
                  .onSubmit(() => {
                    this.saveNetworkFields();
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })

              Hairline()

              Row() {
                Text('隧道 DNS')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                TextInput({ text: $$this.dnsText })
                  .width(164)
                  .height(36)
                  .fontSize(14)
                  .textAlign(TextAlign.End)
                  .backgroundColor($r('app.color.veil_surface_alt'))
                  .borderRadius(10)
                  .onSubmit(() => {
                    this.saveNetworkFields();
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })

              Hairline()

              Row() {
                Text('本地混合端口')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                TextInput({ text: $$this.mixedText })
                  .width(164)
                  .height(36)
                  .fontSize(14)
                  .textAlign(TextAlign.End)
                  .backgroundColor($r('app.color.veil_surface_alt'))
                  .borderRadius(10)
                  .onSubmit(() => {
                    this.saveNetworkFields();
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })

              if (this.isNetworkDirty()) {
                Button(this.saving ? '正在保存…' : '保存网络参数')
                  .width('100%')
                  .height(40)
                  .fontSize(13)
                  .fontWeight(FontWeight.Medium)
                  .backgroundColor($r('app.color.veil_teal'))
                  .fontColor('#FFFFFF')
                  .borderRadius(12)
                  .margin({ top: 8, bottom: 6 })
                  .enabled(!this.saving)
                  .onClick(() => {
                    this.saveNetworkFields();
                  })
              }

              Hairline()

              Row() {
                Column({ space: 2 }) {
                  Text('智能 DNS 分流')
                    .fontSize(14)
                    .fontColor($r('app.color.veil_text'))
                  Text('国内域名走直连 DoH，海外域名走 Fake-IP 防污染')
                    .fontSize(11)
                    .fontColor($r('app.color.veil_text_faint'))
                }
                .alignItems(HorizontalAlign.Start)
                .layoutWeight(1)

                Toggle({ type: ToggleType.Switch, isOn: this.cfg.dns.enable })
                  .selectedColor($r('app.color.veil_teal'))
                  .onChange((on: boolean) => {
                    this.setDnsEnable(on);
                  })
              }
              .width('100%')
              .padding({ top: 8, bottom: 8 })

              Hairline()

              Row() {
                Text('自动路由')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                Toggle({ type: ToggleType.Switch, isOn: this.cfg.tun.auto_route })
                  .selectedColor($r('app.color.veil_teal'))
                  .onChange((on: boolean) => {
                    this.setAutoRoute(on);
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })

              Hairline()

              Row() {
                Text('绕过局域网')
                  .fontSize(14)
                  .fontColor($r('app.color.veil_text_dim'))
                Blank()
                Toggle({ type: ToggleType.Switch, isOn: this.cfg.tun.bypass_lan })
                  .selectedColor($r('app.color.veil_teal'))
                  .onChange((on: boolean) => {
                    this.setBypassLan(on);
                  })
              }
              .width('100%')
              .padding({ top: 6, bottom: 6 })
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            // ---- monitoring & diagnostics (spacious sheets) -------------
            Column({ space: 0 }) {
              SectionTitle({ title: '监控与诊断' })

              Column() {
                NavRow({
                  icon: 'activity',
                  title: '活动连接',
                  subtitle: '实时查看各应用连接的去向与命中规则',
                  badge: formatCount(this.status.traffic.active),
                  onTap: () => {
                    this.openConnsSheet();
                  }
                })
              }
              .width('100%')
              .bindSheet($$this.showConnsSheet, this.connsSheet(), {
                height: SheetSize.LARGE,
                dragBar: true,
                backgroundColor: $r('app.color.veil_surface'),
                onDisappear: () => {
                  this.stopConnTimer();
                }
              })
              Hairline()
              Column() {
                NavRow({
                  icon: 'terminal',
                  title: '运行日志',
                  subtitle: '按级别筛选查看核心实时日志',
                  badge: this.cfg.log_level,
                  onTap: () => {
                    this.openLogsSheet();
                  }
                })
              }
              .width('100%')
              .bindSheet($$this.showLogsSheet, this.logsSheet(), {
                height: SheetSize.LARGE,
                dragBar: true,
                backgroundColor: $r('app.color.veil_surface'),
                onDisappear: () => {
                  this.stopLogTimer();
                }
              })
              Hairline()
              Column() {
                NavRow({
                  icon: 'shield',
                  title: '核心诊断',
                  subtitle: '心跳、协程、句柄与 TUN/DNS 健康状态',
                  badge: phaseLabel(this.status.phase),
                  onTap: () => {
                    this.showHealthSheet = true;
                  }
                })
              }
              .width('100%')
              .bindSheet($$this.showHealthSheet, this.healthSheet(), {
                height: SheetSize.MEDIUM,
                dragBar: true,
                backgroundColor: $r('app.color.veil_surface')
              })
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            // ---- log level ----------------------------------------------
            Column({ space: 10 }) {
              SectionTitle({ title: '日志记录级别' })
              Row({ space: 8 }) {
                Chip({
                  label: 'debug', active: this.cfg.log_level === 'debug',
                  tone: themeOf(this.dark).teal,
                  onTap: () => {
                    this.setLogLevel('debug');
                  }
                })
                Chip({
                  label: 'info', active: this.cfg.log_level === 'info',
                  tone: themeOf(this.dark).teal,
                  onTap: () => {
                    this.setLogLevel('info');
                  }
                })
                Chip({
                  label: 'warn', active: this.cfg.log_level === 'warn',
                  tone: themeOf(this.dark).warn,
                  onTap: () => {
                    this.setLogLevel('warn');
                  }
                })
                Chip({
                  label: 'error', active: this.cfg.log_level === 'error',
                  tone: themeOf(this.dark).err,
                  onTap: () => {
                    this.setLogLevel('error');
                  }
                })
              }
              .width('100%')
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            // ---- traffic totals -----------------------------------------
            Column({ space: 0 }) {
              SectionTitle({
                title: '流量统计',
                action: '重置',
                actionTone: themeOf(this.dark).err,
                onAction: () => {
                  this.confirmResetStats();
                }
              })
              KeyValueRow({ label: '累计上传', value: formatBytes(this.trafficUp) })
              Hairline()
              KeyValueRow({ label: '累计下载', value: formatBytes(this.trafficDown) })
              Hairline()
              KeyValueRow({ label: '累计连接', value: formatCount(this.trafficTotal) })
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            // ---- about --------------------------------------------------
            Column({ space: 0 }) {
              SectionTitle({ title: '关于 Veil' })
              KeyValueRow({ label: '版本', value: this.version.length > 0 ? this.version : '未知' })
              Hairline()
              KeyValueRow({
                label: '构建',
                value: this.commit.length > 0 ? this.commit : '本地构建'
              })
              Hairline()
              KeyValueRow({
                label: '配置状态',
                value: this.loaded ? '已同步' : '读取中',
                tone: this.loaded ? themeOf(this.dark).ok : themeOf(this.dark).textDim
              })
              Hairline()
              Text('Veil — 轻量、透明、专注真实状态与国内智能分流的 HarmonyOS NEXT 代理客户端。')
                .fontSize(12)
                .lineHeight(18)
                .fontColor($r('app.color.veil_text_faint'))
                .width('100%')
                .padding({ top: 12 })
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            Column().height(20)
          }
          .width('100%')
          .padding({ left: 16, right: 16, top: 4 })
        }
        .scrollBar(BarState.Off)
        .edgeEffect(EdgeEffect.Spring)
        .layoutWeight(1)
        .width('100%')
      }
    }
    .width('100%')
    .height('100%')
    .onVisibleAreaChange([0.0, 1.0], (isVisible: boolean, ratio: number) => {
      if (isVisible && ratio > 0 && this.coreReady) {
        this.refreshPage();
      } else if (!isVisible || ratio === 0) {
        this.stopSheetTimers();
      }
    })
  }
}
