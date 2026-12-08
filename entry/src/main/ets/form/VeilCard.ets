/**
 * Veil 桌面卡片（2*2 / 2*4）。
 *
 * 适配深浅色桌面主题：点击顶部标题打开主应用，点击节点名快速轮换节点，
 * 底部支持一键切换模式与启停隧道。
 */
@Entry
@Component
struct VeilCard {
  @LocalStorageProp('phase') phase: string = 'stopped';
  @LocalStorageProp('connected') connected: boolean = false;
  @LocalStorageProp('node') node: string = '未选择节点';
  @LocalStorageProp('downRate') downRate: string = '0 B/s';
  @LocalStorageProp('upRate') upRate: string = '0 B/s';
  @LocalStorageProp('stateLabel') stateLabel: string = '未连接';
  @LocalStorageProp('accent') accent: string = '#64748B';
  @LocalStorageProp('mode') mode: string = 'rule';

  build() {
    Column() {
      // ---- header: tap to open app -------------------------------------
      Row() {
        Row({ space: 6 }) {
          Circle()
            .width(7)
            .height(7)
            .fill(this.accent)
          Text(this.stateLabel)
            .fontSize(11)
            .fontWeight(FontWeight.Medium)
            .fontColor(this.accent)
            .maxLines(1)
        }

        Blank()

        Text('VEIL')
          .fontSize(10)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text_faint'))
          .letterSpacing(1.5)
      }
      .width('100%')
      .onClick(() => {
        postCardAction(this, {
          action: 'router',
          abilityName: 'EntryAbility',
          params: { source: 'card' }
        });
      })

      // ---- node (tap to rotate) ----------------------------------------
      Row({ space: 6 }) {
        Text(this.node)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .layoutWeight(1)

        Text('切换')
          .fontSize(10)
          .fontColor($r('app.color.veil_teal'))
      }
      .width('100%')
      .padding({ top: 6, bottom: 5 })
      .onClick(() => {
        postCardAction(this, {
          action: 'message',
          params: { event: 'nextNode' }
        });
      })

      // ---- rates -------------------------------------------------------
      Row() {
        Text('↓ ' + this.downRate)
          .fontSize(11)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_teal'))
          .fontFeature('"tnum" 1')
          .maxLines(1)
        Blank()
        Text('↑ ' + this.upRate)
          .fontSize(11)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_indigo'))
          .fontFeature('"tnum" 1')
          .maxLines(1)
      }
      .width('100%')

      // ---- mode pills --------------------------------------------------
      Row({ space: 4 }) {
        Text('规则')
          .fontSize(10)
          .fontWeight(this.mode === 'rule' ? FontWeight.Medium : FontWeight.Regular)
          .fontColor(this.mode === 'rule' ? '#FFFFFF' : $r('app.color.veil_text_dim'))
          .backgroundColor(this.mode === 'rule' ? $r('app.color.veil_teal') : $r('app.color.veil_surface_alt'))
          .borderRadius(8)
          .padding({ left: 4, right: 4, top: 4, bottom: 4 })
          .layoutWeight(1)
          .textAlign(TextAlign.Center)
          .onClick(() => {
            postCardAction(this, { action: 'message', params: { event: 'mode:rule' } });
          })

        Text('全局')
          .fontSize(10)
          .fontWeight(this.mode === 'global' ? FontWeight.Medium : FontWeight.Regular)
          .fontColor(this.mode === 'global' ? '#FFFFFF' : $r('app.color.veil_text_dim'))
          .backgroundColor(this.mode === 'global' ? $r('app.color.veil_teal') : $r('app.color.veil_surface_alt'))
          .borderRadius(8)
          .padding({ left: 4, right: 4, top: 4, bottom: 4 })
          .layoutWeight(1)
          .textAlign(TextAlign.Center)
          .onClick(() => {
            postCardAction(this, { action: 'message', params: { event: 'mode:global' } });
          })

        Text('直连')
          .fontSize(10)
          .fontWeight(this.mode === 'direct' ? FontWeight.Medium : FontWeight.Regular)
          .fontColor(this.mode === 'direct' ? '#FFFFFF' : $r('app.color.veil_text_dim'))
          .backgroundColor(this.mode === 'direct' ? $r('app.color.veil_teal') : $r('app.color.veil_surface_alt'))
          .borderRadius(8)
          .padding({ left: 4, right: 4, top: 4, bottom: 4 })
          .layoutWeight(1)
          .textAlign(TextAlign.Center)
          .onClick(() => {
            postCardAction(this, { action: 'message', params: { event: 'mode:direct' } });
          })
      }
      .width('100%')
      .margin({ top: 6 })

      Blank()

      // ---- power -------------------------------------------------------
      Text(this.connected ? '断开连接' : '一键连接')
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor(this.connected ? $r('app.color.veil_err') : '#FFFFFF')
        .backgroundColor(this.connected ? $r('app.color.veil_surface_alt') : $r('app.color.veil_teal'))
        .borderRadius(10)
        .height(28)
        .width('100%')
        .textAlign(TextAlign.Center)
        .margin({ top: 6 })
        .onClick(() => {
          postCardAction(this, {
            action: 'message',
            params: { event: this.connected ? 'stop' : 'start' }
          });
        })
    }
    .width('100%')
    .height('100%')
    .padding(12)
    .backgroundColor($r('app.color.veil_surface'))
    .borderRadius(16)
    .border({ width: 0.5, color: $r('app.color.veil_hairline') })
    .alignItems(HorizontalAlign.Start)
  }
}
