import { mediaquery } from '@kit.ArkUI';
import { CoreClient, CoreState } from '../core/CoreClient';
import { K_TAB, Store } from '../core/Store';
import { Status } from '../model/Types';
import { Glyph } from '../views/Glyph';
import { themeOf } from '../theme/Theme';
import { HomeView } from '../views/HomeView';
import { NodesView } from '../views/NodesView';
import { RulesView } from '../views/RulesView';
import { SettingsView } from '../views/SettingsView';

const ICONS: string[] = ['link', 'nodes', 'rules', 'settings'];
const TAB_LABELS: string[] = ['连接', '节点', '规则', '设置'];

/**
 * Single @Entry shell owning core connectivity state, dark-mode sync, and
 * bottom tab navigation. Individual tabs render their own clean headers.
 */
@Entry
@Component
struct Index {
  @State coreReady: boolean = false;
  @State coreState: CoreState = CoreState.Idle;
  @StorageLink(K_TAB) @Watch('onTabLinkChange') tabSelection: number = 0;
  @State retrying: boolean = false;
  @StorageProp('veilDark') dark: boolean = true;

  private listener: mediaquery.MediaQueryListener | null = null;
  private controller: TabsController = new TabsController();

  private onCoreState: (s: CoreState) => void = (s: CoreState) => {
    this.coreState = s;
    this.coreReady = s === CoreState.Ready;
    if (s === CoreState.Unavailable) {
      Store.get().resetOffline();
    }
  };

  onTabLinkChange(): void {
    if (this.tabSelection >= 0 && this.tabSelection < TAB_LABELS.length) {
      this.controller.changeIndex(this.tabSelection);
    }
  }

  aboutToAppear(): void {
    AppStorage.setOrCreate(K_TAB, 0);
    const mq: mediaquery.MediaQueryListener = mediaquery.matchMediaSync('(dark-mode: true)');
    this.listener = mq;
    AppStorage.setOrCreate('veilDark', mq.matches);
    mq.on('change', (result: mediaquery.MediaQueryResult) => {
      AppStorage.setOrCreate('veilDark', result.matches);
    });

    CoreClient.get().onState(this.onCoreState);
    this.coreState = CoreClient.get().getState();
    this.coreReady = this.coreState === CoreState.Ready;
    this.bootstrap();
  }

  aboutToDisappear(): void {
    CoreClient.get().offState(this.onCoreState);
    const mq: mediaquery.MediaQueryListener | null = this.listener;
    if (mq !== null) {
      mq.off('change');
      this.listener = null;
    }
  }

  private async bootstrap(): Promise<void> {
    const ok: boolean = await CoreClient.get().bootstrap();
    this.coreReady = ok;
    this.coreState = CoreClient.get().getState();
    if (ok) {
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
    }
  }

  private async retry(): Promise<void> {
    if (this.retrying) {
      return;
    }
    this.retrying = true;
    const ok: boolean = await CoreClient.get().reconnect();
    this.coreReady = ok;
    this.coreState = CoreClient.get().getState();
    if (ok) {
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
    }
    this.retrying = false;
  }

  @Builder
  tabItem(index: number, label: string) {
    Column({ space: 3 }) {
      Column() {
        Glyph({
          kind: ICONS[index],
          tint: this.tabSelection === index ? themeOf(this.dark).teal : themeOf(this.dark).textFaint,
          dim: 21,
          weight: 1.65,
          active: this.tabSelection === index
        })
      }
      .width(48)
      .height(28)
      .borderRadius(14)
      .backgroundColor(this.tabSelection === index ?
        (themeOf(this.dark).teal + '1C') : Color.Transparent)
      .justifyContent(FlexAlign.Center)
      .alignItems(HorizontalAlign.Center)

      Text(label)
        .fontSize(11)
        .fontWeight(this.tabSelection === index ? FontWeight.Medium : FontWeight.Regular)
        .fontColor(this.tabSelection === index ?
          $r('app.color.veil_teal') : $r('app.color.veil_text_faint'))
    }
    .width('100%')
    .height(58)
    .justifyContent(FlexAlign.Center)
  }

  @Builder
  offlineBanner() {
    Column() {
      Row({ space: 12 }) {
        Column({ space: 3 }) {
          Row({ space: 6 }) {
            Circle()
              .width(7)
              .height(7)
              .fill($r('app.color.veil_err'))
            Text('后台核心暂未就绪')
              .fontSize(13)
              .fontWeight(FontWeight.Medium)
              .fontColor($r('app.color.veil_text'))
          }
          Text(CoreClient.get().getLastError().length > 0 ?
            CoreClient.get().getLastError() : '点击重试以重新拉起 VPN 扩展进程')
            .fontSize(11)
            .fontColor($r('app.color.veil_text_faint'))
            .maxLines(2)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
        .alignItems(HorizontalAlign.Start)
        .layoutWeight(1)

        Text(this.retrying ? '启动中' : '重试启动')
          .fontSize(12)
          .fontWeight(FontWeight.Medium)
          .fontColor('#FFFFFF')
          .padding({ left: 14, right: 14, top: 7, bottom: 7 })
          .borderRadius(12)
          .backgroundColor($r('app.color.veil_teal'))
          .onClick(() => {
            this.retry();
          })
      }
      .width('100%')
      .padding(14)
      .borderRadius(16)
      .backgroundColor($r('app.color.veil_surface'))
      .border({ width: 0.5, color: themeOf(this.dark).err + '55' })
    }
    .width('100%')
    .padding({ left: 16, right: 16, top: 8, bottom: 2 })
  }

  build() {
    Column() {
      if (this.coreState === CoreState.Unavailable) {
        this.offlineBanner()
      }

      Tabs({ barPosition: BarPosition.End, index: this.tabSelection, controller: this.controller }) {
        TabContent() {
          HomeView({ coreReady: $coreReady })
        }
        .tabBar(this.tabItem(0, TAB_LABELS[0]))

        TabContent() {
          NodesView({ coreReady: $coreReady })
        }
        .tabBar(this.tabItem(1, TAB_LABELS[1]))

        TabContent() {
          RulesView({ coreReady: $coreReady })
        }
        .tabBar(this.tabItem(2, TAB_LABELS[2]))

        TabContent() {
          SettingsView({ coreReady: $coreReady })
        }
        .tabBar(this.tabItem(3, TAB_LABELS[3]))
      }
      .barMode(BarMode.Fixed)
      .barHeight(58)
      .barBackgroundColor($r('app.color.veil_surface'))
      .divider({ strokeWidth: 0.5, color: $r('app.color.veil_hairline') })
      .scrollable(false)
      .animationDuration(180)
      .layoutWeight(1)
      .onChange((index: number) => {
        if (this.tabSelection !== index) {
          this.tabSelection = index;
        }
      })
    }
    .width('100%')
    .height('100%')
    .backgroundColor($r('app.color.veil_bg'))
    .expandSafeArea([SafeAreaType.SYSTEM], [SafeAreaEdge.TOP, SafeAreaEdge.BOTTOM])
  }
}
