import { ThemeColors, themeOf } from '../theme/Theme';
import { Glyph } from './Glyph';

/**
 * Shared HarmonyOS NEXT UI atoms: consistent radii, contrast-checked typography,
 * subtle light-mode shadows, and tactile feedback.
 */

/** A pill used for filter chips and log levels. */
@Component
export struct Chip {
  @Prop label: string = '';
  @Prop active: boolean = false;
  @Prop tone: string = '#2DD4BF';
  @State private pressed: boolean = false;
  onTap: () => void = () => {
  };

  build() {
    Text(this.label)
      .fontSize(12)
      .fontWeight(this.active ? FontWeight.Medium : FontWeight.Regular)
      .fontColor(this.active ? this.tone : $r('app.color.veil_text_dim'))
      .padding({ left: 13, right: 13, top: 7, bottom: 7 })
      .borderRadius(12)
      .backgroundColor(this.active ? (this.tone + '1A') :
        (this.pressed ? $r('app.color.veil_surface_alt') : Color.Transparent))
      .border({
        width: this.active ? 1 : 0.5,
        color: this.active ? (this.tone + '66') : $r('app.color.veil_hairline')
      })
      .scale({ x: this.pressed ? 0.95 : 1, y: this.pressed ? 0.95 : 1 })
      .animation({ duration: 110, curve: Curve.Sharp })
      .onTouch((event: TouchEvent) => {
        if (event.type === TouchType.Down) {
          this.pressed = true;
        } else if (event.type === TouchType.Up || event.type === TouchType.Cancel) {
          this.pressed = false;
        }
      })
      .onClick(() => {
        this.onTap();
      })
  }
}

/** Full-width 3-segment capsule control (e.g. 规则 / 全局 / 直连). */
@Component
export struct ModeSegment {
  @Prop current: string = 'rule';
  @StorageProp('veilDark') dark: boolean = true;
  onSelect: (mode: string) => void = (_mode: string) => {
  };

  @Builder
  segItem(value: string, label: string) {
    Text(label)
      .fontSize(13)
      .fontWeight(this.current === value ? FontWeight.Medium : FontWeight.Regular)
      .fontColor(this.current === value ?
        (this.dark ? '#090C10' : '#FFFFFF') : $r('app.color.veil_text_dim'))
      .height(36)
      .layoutWeight(1)
      .textAlign(TextAlign.Center)
      .borderRadius(12)
      .backgroundColor(this.current === value ? $r('app.color.veil_teal') : Color.Transparent)
      .animation({ duration: 160, curve: Curve.EaseOut })
      .onClick(() => {
        this.onSelect(value);
      })
  }

  build() {
    Row({ space: 4 }) {
      this.segItem('rule', '规则')
      this.segItem('global', '全局')
      this.segItem('direct', '直连')
    }
    .width('100%')
    .padding(4)
    .borderRadius(15)
    .backgroundColor($r('app.color.veil_surface_alt'))
  }
}

/** Read-only label pill (e.g. node protocol, rule action, status badge). */
@Component
export struct Tag {
  @Prop label: string = '';
  @Prop tone: string = '#94A3B8';

  build() {
    Text(this.label)
      .fontSize(11)
      .fontWeight(FontWeight.Medium)
      .fontColor(this.tone)
      .padding({ left: 8, right: 8, top: 3, bottom: 3 })
      .borderRadius(8)
      .backgroundColor(this.tone + '1A')
      .maxLines(1)
  }
}

/** Hairline separator. */
@Component
export struct Hairline {
  @Prop inset: number = 0;

  build() {
    Divider()
      .strokeWidth(0.5)
      .color($r('app.color.veil_hairline'))
      .margin({ left: this.inset, right: this.inset })
  }
}

/** Page-level HarmonyOS title bar. */
@Component
export struct PageHeader {
  @Prop title: string = '';
  @Prop subtitle: string = '';
  @Prop action: string = '';
  @Prop actionAccent: boolean = false;
  onAction: () => void = () => {
  };

  build() {
    Row({ space: 12 }) {
      Column({ space: 2 }) {
        Text(this.title)
          .fontSize(24)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
          .maxLines(1)
        if (this.subtitle.length > 0) {
          Text(this.subtitle)
            .fontSize(12)
            .fontColor($r('app.color.veil_text_faint'))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)

      if (this.action.length > 0) {
        Text(this.action)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.actionAccent ? '#FFFFFF' : $r('app.color.veil_teal'))
          .padding({ left: 14, right: 14, top: 7, bottom: 7 })
          .borderRadius(14)
          .backgroundColor(this.actionAccent ? $r('app.color.veil_teal') : $r('app.color.veil_surface_alt'))
          .onClick(() => {
            this.onAction();
          })
      }
    }
    .width('100%')
    .padding({ left: 18, right: 18, top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
  }
}

/** Section title with an optional trailing action. */
@Component
export struct SectionTitle {
  @Prop title: string = '';
  @Prop action: string = '';
  @Prop actionTone: string = '';
  onAction: () => void = () => {
  };

  build() {
    Row() {
      Text(this.title)
        .fontSize(13)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_text_dim'))
        .letterSpacing(0.3)
      Blank()
      if (this.action.length > 0) {
        Text(this.action)
          .fontSize(12)
          .fontWeight(FontWeight.Medium)
          .fontColor(this.actionTone.length > 0 ? this.actionTone : $r('app.color.veil_teal'))
          .padding({ left: 8, top: 2, bottom: 2 })
          .onClick(() => {
            this.onAction();
          })
      }
    }
    .width('100%')
    .padding({ top: 2, bottom: 6 })
  }
}

/** Neutral empty/placeholder state. Never claims "connected". */
@Component
export struct EmptyBlock {
  @Prop title: string = '';
  @Prop subtitle: string = '';
  @Prop action: string = '';
  onAction: () => void = () => {
  };

  build() {
    Column({ space: 10 }) {
      Column({ space: 5 }) {
        Divider().strokeWidth(2).color($r('app.color.veil_hairline')).width(44).lineCap(LineCapStyle.Round)
        Divider().strokeWidth(2).color($r('app.color.veil_hairline')).width(28).lineCap(LineCapStyle.Round)
      }
      .margin({ bottom: 4 })

      Text(this.title)
        .fontSize(15)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_text'))
      if (this.subtitle.length > 0) {
        Text(this.subtitle)
          .fontSize(13)
          .fontColor($r('app.color.veil_text_faint'))
          .textAlign(TextAlign.Center)
          .lineHeight(19)
          .maxLines(4)
      }
      if (this.action.length > 0) {
        Text(this.action)
          .fontSize(13)
          .fontWeight(FontWeight.Medium)
          .fontColor('#FFFFFF')
          .padding({ left: 20, right: 20, top: 10, bottom: 10 })
          .margin({ top: 6 })
          .borderRadius(14)
          .backgroundColor($r('app.color.veil_teal'))
          .onClick(() => {
            this.onAction();
          })
      }
    }
    .width('100%')
    .padding({ top: 44, bottom: 44, left: 28, right: 28 })
    .alignItems(HorizontalAlign.Center)
  }
}

/** Label / value row used in settings and diagnostic views. */
@Component
export struct KeyValueRow {
  @Prop label: string = '';
  @Prop value: string = '';
  /** Empty string defaults to adaptive primary text colour. */
  @Prop tone: string = '';

  build() {
    Row({ space: 12 }) {
      Text(this.label)
        .fontSize(14)
        .fontColor($r('app.color.veil_text_dim'))
      Blank()
      Text(this.value)
        .fontSize(14)
        .fontColor(this.tone.length > 0 ? this.tone : $r('app.color.veil_text'))
        .fontFeature('"tnum" 1')
        .textAlign(TextAlign.End)
        .maxLines(2)
    }
    .width('100%')
    .padding({ top: 11, bottom: 11 })
  }
}

/** Disclosure row for Settings / diagnostic sheets. */
@Component
export struct NavRow {
  @StorageProp('veilDark') dark: boolean = true;
  @Prop icon: string = 'activity';
  @Prop title: string = '';
  @Prop subtitle: string = '';
  @Prop badge: string = '';
  onTap: () => void = () => {
  };

  build() {
    Row({ space: 12 }) {
      Column() {
        Glyph({
          kind: this.icon,
          tint: themeOf(this.dark).teal,
          dim: 18,
          weight: 1.7
        })
      }
      .width(34)
      .height(34)
      .borderRadius(10)
      .backgroundColor(themeOf(this.dark).teal + '18')
      .justifyContent(FlexAlign.Center)
      .alignItems(HorizontalAlign.Center)

      Column({ space: 2 }) {
        Text(this.title)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text'))
        if (this.subtitle.length > 0) {
          Text(this.subtitle)
            .fontSize(11)
            .fontColor($r('app.color.veil_text_faint'))
            .maxLines(1)
            .textOverflow({ overflow: TextOverflow.Ellipsis })
        }
      }
      .alignItems(HorizontalAlign.Start)
      .layoutWeight(1)

      if (this.badge.length > 0) {
        Text(this.badge)
          .fontSize(12)
          .fontColor($r('app.color.veil_text_dim'))
          .fontFeature('"tnum" 1')
      }

      Glyph({
        kind: 'chevron',
        tint: themeOf(this.dark).textFaint,
        dim: 16,
        weight: 1.8
      })
    }
    .width('100%')
    .padding({ top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
    .onClick(() => {
      this.onTap();
    })
  }
}

/** Card container: 20vp radius, subtle border and light-mode elevation. */
@Component
export struct Card {
  @StorageProp('veilDark') dark: boolean = true;
  @Prop pad: number = 16;
  @BuilderParam content: () => void;

  build() {
    Column() {
      this.content()
    }
    .width('100%')
    .padding(this.pad)
    .borderRadius(20)
    .backgroundColor($r('app.color.veil_surface'))
    .border({ width: 0.5, color: $r('app.color.veil_hairline') })
    .shadow({
      radius: this.dark ? 0 : 12,
      color: this.dark ? '#00000000' : '#0D0F172A',
      offsetX: 0,
      offsetY: this.dark ? 0 : 3
    })
  }
}

export function cardColors(dark: boolean): ThemeColors {
  return themeOf(dark);
}
