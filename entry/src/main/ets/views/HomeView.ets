import { K_MODE, K_STATUS, K_TAB, Store } from '../core/Store';
import { formatBytes, formatCount, formatDelay, formatDuration, formatRate } from '../core/Format';
import { activeNodeName, emptyStatus, GroupStatus, NodeStatus, Phase, Status } from '../model/Types';
import {
  delayColor,
  modeDescription,
  modeLabel,
  phaseColor,
  phaseLabel,
  themeOf,
  ThemeColors
} from '../theme/Theme';
import { EmptyBlock, Hairline, ModeSegment, Tag } from './Ui';
import { Glyph } from './Glyph';
import { errorText, toast } from './Common';

const SAMPLE_COUNT: number = 60;
const POLL_ACTIVE_MS: number = 900;
const POLL_IDLE_MS: number = 3000;

/**
 * 连接 — clean HarmonyOS NEXT home dashboard.
 * Connection truth always comes from `status.phase` reported by the core.
 */
@Component
export struct HomeView {
  @StorageProp('veilDark') @Watch('drawSpark') dark: boolean = true;
  @Link @Watch('onCoreReady') coreReady: boolean;
  @StorageProp(K_STATUS) status: Status = emptyStatus();
  @StorageProp(K_MODE) mode: string = 'rule';
  @State samples: number[] = [];
  @State busy: boolean = false;
  @State canvasReady: boolean = false;
  @State pressScale: number = 1;

  private timer: number = -1;
  private inFlight: boolean = false;
  private mounted: boolean = false;
  private visible: boolean = false;
  private settings: RenderingContextSettings = new RenderingContextSettings(true);
  private ctx: CanvasRenderingContext2D = new CanvasRenderingContext2D(this.settings);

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

  private startPolling(): void {
    if (!this.mounted || !this.visible || !this.coreReady) {
      return;
    }
    this.stopPolling();
    this.poll();
  }

  private schedule(): void {
    this.stopPolling();
    if (!this.mounted || !this.visible || !this.coreReady) {
      return;
    }
    const active: boolean = Phase.isActive(this.status.phase) || this.busy;
    this.timer = setTimeout(() => {
      this.timer = -1;
      this.poll();
    }, active ? POLL_ACTIVE_MS : POLL_IDLE_MS);
  }

  private stopPolling(): void {
    if (this.timer >= 0) {
      clearTimeout(this.timer);
      this.timer = -1;
    }
  }

  private async poll(): Promise<void> {
    if (!this.mounted || !this.visible || !this.coreReady) {
      this.stopPolling();
      return;
    }
    if (this.inFlight) {
      return;
    }
    this.inFlight = true;
    const prevPhase: string = this.status.phase;
    try {
      const s: Status | null = await Store.get().refresh();
      if (s !== null && this.mounted) {
        this.pushSample(s.traffic.down_rate);
        this.notifyPhase(prevPhase, s);
      }
    } catch (_err) {
      // Transient RPC failures are handled by CoreClient state callbacks.
    }
    this.inFlight = false;
    if (this.mounted && this.visible && this.coreReady) {
      this.schedule();
    }
  }

  private notifyPhase(prev: string, cur: Status): void {
    const now: string = cur.phase;
    if (prev === now || prev.length === 0) {
      return;
    }
    const reason: string = cur.reason === undefined ? '' : cur.reason;
    if (now === Phase.RUNNING) {
      toast('代理已连接');
    } else if (now === Phase.DEGRADED) {
      toast('连接降级：' + (reason.length > 0 ? reason : '数据面异常'));
    } else if (now === Phase.FAILED) {
      toast('启动失败：' + (reason.length > 0 ? reason : '核心报错'));
    } else if (now === Phase.STOPPED && (prev === Phase.RUNNING || prev === Phase.DEGRADED)) {
      toast('代理已断开');
    }
  }

  private pushSample(value: number): void {
    const next: number[] = this.samples.slice();
    next.push(value < 0 ? 0 : value);
    while (next.length > SAMPLE_COUNT) {
      next.shift();
    }
    this.samples = next;
    this.drawSpark();
  }

  private async togglePower(): Promise<void> {
    if (this.busy) {
      return;
    }
    if (!this.coreReady) {
      toast('后台核心未就绪，请先重试启动');
      return;
    }
    const active: boolean = Phase.isActive(this.status.phase);
    this.busy = true;
    try {
      if (active) {
        await Store.get().stop();
      } else {
        await Store.get().start();
      }
      const s: Status | null = await Store.get().refresh();
      if (s !== null) {
        this.pushSample(s.traffic.down_rate);
        if (active && !Phase.isActive(s.phase)) {
          toast('已断开代理');
        } else if (!active && s.phase === Phase.RUNNING) {
          toast('代理已连接');
        } else if (!active && s.phase === Phase.STARTING) {
          toast('正在建立隧道…');
        }
      }
    } catch (err) {
      toast(errorText(err));
    }
    this.busy = false;
    if (this.mounted && this.visible && this.coreReady) {
      this.schedule();
    }
  }

  private async switchMode(nextMode: string): Promise<void> {
    if (this.mode === nextMode) {
      return;
    }
    if (!this.coreReady) {
      toast('后台核心未就绪');
      return;
    }
    try {
      await Store.get().setMode(nextMode);
      toast('已切换至' + modeLabel(nextMode));
    } catch (err) {
      toast(errorText(err));
    }
  }

  private activeNode(): NodeStatus | null {
    const groups: GroupStatus[] = this.status.groups;
    for (let i = 0; i < groups.length; i++) {
      const g: GroupStatus = groups[i];
      if (g.now.length > 0) {
        for (let j = 0; j < g.members.length; j++) {
          if (g.members[j].tag === g.now) {
            return g.members[j];
          }
        }
      }
    }
    return null;
  }

  private totalNodeCount(): number {
    let n: number = 0;
    const groups: GroupStatus[] = this.status.groups;
    for (let i = 0; i < groups.length; i++) {
      n += groups[i].members.length;
    }
    return n;
  }

  private reasonText(): string {
    const reason: string = this.status.reason === undefined ? '' : this.status.reason;
    if (reason.length > 0) {
      return reason;
    }
    const tunErr: string = this.status.tun.err === undefined ? '' : this.status.tun.err;
    if (tunErr.length > 0) {
      return 'TUN 异常：' + tunErr;
    }
    return '';
  }

  private powerGlyphTint(): string {
    if (this.status.phase === Phase.RUNNING ||
      this.status.phase === Phase.DEGRADED ||
      this.status.phase === Phase.FAILED ||
      this.status.phase === Phase.STARTING ||
      this.status.phase === Phase.STOPPING) {
      return '#FFFFFF';
    }
    return themeOf(this.dark).text;
  }

  private powerShadowColor(): string {
    const p: string = this.status.phase;
    if (p === Phase.RUNNING) {
      return themeOf(this.dark).teal + '55';
    }
    if (p === Phase.DEGRADED) {
      return themeOf(this.dark).warn + '44';
    }
    if (p === Phase.FAILED) {
      return themeOf(this.dark).err + '44';
    }
    return this.dark ? '#00000000' : '#140F172A';
  }

  private drawSpark(): void {
    if (!this.canvasReady) {
      return;
    }
    const ctx: CanvasRenderingContext2D = this.ctx;
    const w: number = ctx.width;
    const h: number = ctx.height;
    if (w <= 0 || h <= 0) {
      return;
    }
    const c: ThemeColors = themeOf(this.dark);
    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = c.hairline;
    ctx.lineWidth = 0.75;
    ctx.beginPath();
    ctx.moveTo(0, h - 0.5);
    ctx.lineTo(w, h - 0.5);
    ctx.stroke();

    const n: number = this.samples.length;
    if (n < 2) {
      return;
    }
    let max: number = 1;
    for (let i = 0; i < n; i++) {
      if (this.samples[i] > max) {
        max = this.samples[i];
      }
    }

    const top: number = 6;
    const usable: number = h - top - 3;
    const xOf = (i: number): number => (i / (n - 1)) * w;
    const yOf = (v: number): number => h - 2 - (v / max) * usable;

    const grad: CanvasGradient = ctx.createLinearGradient(0, 0, 0, h);
    grad.addColorStop(0, c.teal + '44');
    grad.addColorStop(1, c.teal + '00');
    ctx.beginPath();
    ctx.moveTo(xOf(0), h);
    for (let i = 0; i < n; i++) {
      ctx.lineTo(xOf(i), yOf(this.samples[i]));
    }
    ctx.lineTo(xOf(n - 1), h);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    ctx.beginPath();
    ctx.moveTo(xOf(0), yOf(this.samples[0]));
    for (let i = 1; i < n; i++) {
      ctx.lineTo(xOf(i), yOf(this.samples[i]));
    }
    ctx.strokeStyle = c.teal;
    ctx.lineWidth = 1.8;
    ctx.lineJoin = 'round';
    ctx.lineCap = 'round';
    ctx.stroke();
  }

  @Builder
  powerButton() {
    Stack() {
      if (this.status.phase === Phase.RUNNING) {
        Column()
          .width(84)
          .height(84)
          .borderRadius(42)
          .linearGradient({
            angle: 145,
            colors: [[$r('app.color.veil_teal'), 0.0], [$r('app.color.veil_indigo'), 1.0]]
          })
      } else if (this.status.phase === Phase.DEGRADED) {
        Column()
          .width(84)
          .height(84)
          .borderRadius(42)
          .backgroundColor($r('app.color.veil_warn'))
      } else if (this.status.phase === Phase.FAILED) {
        Column()
          .width(84)
          .height(84)
          .borderRadius(42)
          .backgroundColor($r('app.color.veil_err'))
      } else if (this.status.phase === Phase.STARTING || this.status.phase === Phase.STOPPING || this.busy) {
        Column()
          .width(84)
          .height(84)
          .borderRadius(42)
          .backgroundColor($r('app.color.veil_indigo'))
      } else {
        Column()
          .width(84)
          .height(84)
          .borderRadius(42)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .border({ width: 1.5, color: $r('app.color.veil_hairline') })
      }

      if (this.busy || this.status.phase === Phase.STARTING || this.status.phase === Phase.STOPPING) {
        LoadingProgress()
          .width(32)
          .height(32)
          .color('#FFFFFF')
      } else {
        Glyph({
          kind: 'power',
          tint: this.powerGlyphTint(),
          dim: 34,
          weight: 2.1
        })
      }
    }
    .width(84)
    .height(84)
    .borderRadius(42)
    .scale({ x: this.pressScale, y: this.pressScale })
    .shadow({
      radius: 20,
      color: this.powerShadowColor(),
      offsetX: 0,
      offsetY: 6
    })
    .onTouch((event: TouchEvent) => {
      if (event.type === TouchType.Down) {
        animateTo({ duration: 90, curve: Curve.Sharp }, () => {
          this.pressScale = 0.93;
        });
      } else if (event.type === TouchType.Up || event.type === TouchType.Cancel) {
        animateTo({ duration: 180, curve: Curve.Friction }, () => {
          this.pressScale = 1;
        });
      }
    })
    .onClick(() => {
      this.togglePower();
    })
  }

  @Builder
  metricBlock(label: string, value: string, dotColor: ResourceColor) {
    Column({ space: 4 }) {
      Row({ space: 5 }) {
        Circle()
          .width(6)
          .height(6)
          .fill(dotColor)
        Text(label)
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
      }
      .alignItems(VerticalAlign.Center)

      Text(value)
        .fontSize(15)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_text'))
        .fontFeature('"tnum" 1')
        .maxLines(1)
    }
    .alignItems(HorizontalAlign.Start)
    .layoutWeight(1)
  }

  build() {
    Column() {
      // ---- clean brand header --------------------------------------------
      Row() {
        Row({ space: 8 }) {
          Glyph({
            kind: 'shield',
            tint: this.status.phase === Phase.RUNNING ? themeOf(this.dark).teal : themeOf(this.dark).textDim,
            dim: 22,
            weight: 1.8,
            active: this.status.phase === Phase.RUNNING
          })
          Text('Veil')
            .fontSize(22)
            .fontWeight(FontWeight.Bold)
            .fontColor($r('app.color.veil_text'))
            .letterSpacing(0.8)
        }
        .alignItems(VerticalAlign.Center)

        Blank()

        Row({ space: 6 }) {
          Circle()
            .width(6)
            .height(6)
            .fill(this.coreReady ? phaseColor(this.dark, this.status.phase) : $r('app.color.veil_warn'))
          Text(this.coreReady ? phaseLabel(this.status.phase) : '连接核心中')
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.veil_text_dim'))
        }
        .padding({ left: 11, right: 11, top: 5, bottom: 5 })
        .borderRadius(12)
        .backgroundColor($r('app.color.veil_surface'))
        .border({ width: 0.5, color: $r('app.color.veil_hairline') })
      }
      .width('100%')
      .padding({ left: 18, right: 18, top: 10, bottom: 8 })
      .alignItems(VerticalAlign.Center)

      Scroll() {
        Column({ space: 14 }) {
          // ---- hero connection card ---------------------------------------
          Column({ space: 16 }) {
            Row({ space: 14 }) {
              Column({ space: 6 }) {
                Text(phaseLabel(this.status.phase))
                  .fontSize(24)
                  .fontWeight(FontWeight.Bold)
                  .fontColor($r('app.color.veil_text'))

                Text(Phase.isActive(this.status.phase) ?
                  modeLabel(this.mode) + ' · 已运行 ' + formatDuration(this.status.uptime_sec) :
                  (this.totalNodeCount() > 0 ? '点击右侧按钮开启保护' : '请先在「规则」页导入订阅或节点'))
                  .fontSize(13)
                  .fontColor($r('app.color.veil_text_dim'))
                  .fontFeature('"tnum" 1')
                  .maxLines(2)

                if (Phase.isActive(this.status.phase)) {
                  Row({ space: 6 }) {
                    if (this.status.tun.up) {
                      Tag({ label: 'TUN 正常', tone: themeOf(this.dark).ok })
                    }
                    if (this.status.dns.enabled) {
                      Tag({ label: '智能 DNS 分流', tone: themeOf(this.dark).teal })
                    }
                  }
                  .margin({ top: 2 })
                }
              }
              .alignItems(HorizontalAlign.Start)
              .layoutWeight(1)

              this.powerButton()
            }
            .width('100%')
            .alignItems(VerticalAlign.Center)

            if (this.reasonText().length > 0) {
              Row({ space: 8 }) {
                Column()
                  .width(3)
                  .height(30)
                  .borderRadius(2)
                  .backgroundColor(phaseColor(this.dark, this.status.phase))
                Text(this.reasonText())
                  .fontSize(12)
                  .fontColor($r('app.color.veil_text_dim'))
                  .layoutWeight(1)
                  .maxLines(3)
              }
              .width('100%')
              .padding({ left: 10, right: 10, top: 8, bottom: 8 })
              .borderRadius(12)
              .backgroundColor($r('app.color.veil_surface_alt'))
              .alignItems(VerticalAlign.Center)
            }
          }
          .width('100%')
          .padding(20)
          .borderRadius(22)
          .backgroundColor($r('app.color.veil_surface'))
          .border({ width: 0.5, color: $r('app.color.veil_hairline') })
          .shadow({
            radius: this.dark ? 0 : 14,
            color: this.dark ? '#00000000' : '#0E0F172A',
            offsetX: 0,
            offsetY: this.dark ? 0 : 4
          })

          // ---- clickable active node quick-card ---------------------------
          Row({ space: 12 }) {
            Column() {
              Glyph({
                kind: 'nodes',
                tint: themeOf(this.dark).teal,
                dim: 20,
                weight: 1.75,
                active: true
              })
            }
            .width(40)
            .height(40)
            .borderRadius(12)
            .backgroundColor(themeOf(this.dark).teal + '18')
            .justifyContent(FlexAlign.Center)
            .alignItems(HorizontalAlign.Center)

            Column({ space: 3 }) {
              Text('当前节点')
                .fontSize(11)
                .fontColor($r('app.color.veil_text_faint'))
              Text(activeNodeName(this.status))
                .fontSize(15)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.veil_text'))
                .maxLines(1)
                .textOverflow({ overflow: TextOverflow.Ellipsis })
                .width('100%')
            }
            .alignItems(HorizontalAlign.Start)
            .layoutWeight(1)

            if (this.activeNode() !== null) {
              Row({ space: 6 }) {
                Tag({
                  label: (this.activeNode() as NodeStatus).type.toUpperCase(),
                  tone: themeOf(this.dark).indigo
                })
                if ((this.activeNode() as NodeStatus).delay_ms > 0) {
                  Text(formatDelay((this.activeNode() as NodeStatus).delay_ms))
                    .fontSize(12)
                    .fontWeight(FontWeight.Medium)
                    .fontFeature('"tnum" 1')
                    .fontColor(delayColor(this.dark, (this.activeNode() as NodeStatus).delay_ms))
                }
              }
            }

            Glyph({
              kind: 'chevron',
              tint: themeOf(this.dark).textFaint,
              dim: 16,
              weight: 1.8
            })
          }
          .width('100%')
          .padding({ left: 16, right: 14, top: 14, bottom: 14 })
          .borderRadius(20)
          .backgroundColor($r('app.color.veil_surface'))
          .border({ width: 0.5, color: $r('app.color.veil_hairline') })
          .shadow({
            radius: this.dark ? 0 : 12,
            color: this.dark ? '#00000000' : '#0C0F172A',
            offsetX: 0,
            offsetY: this.dark ? 0 : 3
          })
          .onClick(() => {
            AppStorage.setOrCreate(K_TAB, this.totalNodeCount() > 0 ? 1 : 2);
          })

          // ---- routing mode capsule card ----------------------------------
          Column({ space: 10 }) {
            Row() {
              Text('分流模式')
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.veil_text'))
              Blank()
              Text(modeLabel(this.mode))
                .fontSize(12)
                .fontColor($r('app.color.veil_teal'))
            }
            .width('100%')

            ModeSegment({
              current: this.mode,
              onSelect: (m: string) => {
                this.switchMode(m);
              }
            })

            Text(modeDescription(this.mode))
              .fontSize(12)
              .fontColor($r('app.color.veil_text_faint'))
              .width('100%')
              .textAlign(TextAlign.Start)
          }
          .width('100%')
          .padding(16)
          .borderRadius(20)
          .backgroundColor($r('app.color.veil_surface'))
          .border({ width: 0.5, color: $r('app.color.veil_hairline') })
          .shadow({
            radius: this.dark ? 0 : 12,
            color: this.dark ? '#00000000' : '#0C0F172A',
            offsetX: 0,
            offsetY: this.dark ? 0 : 3
          })

          // ---- live traffic & sparkline card ------------------------------
          Column({ space: 12 }) {
            Row() {
              Text('实时流量')
                .fontSize(14)
                .fontWeight(FontWeight.Medium)
                .fontColor($r('app.color.veil_text'))
              Blank()
              Text('累计 ↓ ' + formatBytes(this.status.traffic.down) + ' · ↑ ' + formatBytes(this.status.traffic.up))
                .fontSize(11)
                .fontColor($r('app.color.veil_text_faint'))
                .fontFeature('"tnum" 1')
            }
            .width('100%')

            Canvas(this.ctx)
              .width('100%')
              .height(58)
              .onReady(() => {
                this.canvasReady = true;
                this.drawSpark();
              })

            Hairline()

            Row({ space: 8 }) {
              this.metricBlock('下载速率', formatRate(this.status.traffic.down_rate), $r('app.color.veil_teal'))
              this.metricBlock('上传速率', formatRate(this.status.traffic.up_rate), $r('app.color.veil_indigo'))
              this.metricBlock('活跃连接', formatCount(this.status.traffic.active), $r('app.color.veil_ok'))
            }
            .width('100%')
          }
          .width('100%')
          .padding(16)
          .borderRadius(20)
          .backgroundColor($r('app.color.veil_surface'))
          .border({ width: 0.5, color: $r('app.color.veil_hairline') })
          .shadow({
            radius: this.dark ? 0 : 12,
            color: this.dark ? '#00000000' : '#0C0F172A',
            offsetX: 0,
            offsetY: this.dark ? 0 : 3
          })

          if (!this.coreReady) {
            EmptyBlock({
              title: '正在等待核心就绪',
              subtitle: '所有状态与统计均来自后台核心进程实时上报，未就绪时不会伪造已连接状态。'
            })
          }

          Column().height(16)
        }
        .width('100%')
        .padding({ left: 16, right: 16, top: 4 })
      }
      .scrollBar(BarState.Off)
      .edgeEffect(EdgeEffect.Spring)
      .layoutWeight(1)
      .width('100%')
    }
    .width('100%')
    .height('100%')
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
