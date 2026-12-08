import { CoreClient } from '../core/CoreClient';
import { K_MODE, K_STATUS, Store } from '../core/Store';
import { formatDateTime } from '../core/Format';
import { ImportResult, NodeStatus, Phase, Rule, Status, Subscription, VeilConfig } from '../model/Types';
import { modeDescription, modeLabel, themeOf } from '../theme/Theme';
import { Chip, EmptyBlock, Hairline, ModeSegment, PageHeader, Tag } from './Ui';
import { errorText, toast } from './Common';

function defaultChinaRules(): Rule[] {
  return [
    { type: 'geosite', value: 'private', action: 'direct' },
    { type: 'geosite', value: 'cn', action: 'direct' },
    { type: 'geosite', value: 'geolocation-!cn', action: 'proxy' },
    { type: 'geoip', value: 'private', action: 'direct' },
    { type: 'geoip', value: 'cn', action: 'direct' },
    { type: 'final', value: '', action: 'proxy' }
  ];
}

/**
 * 规则与订阅 — routing mode, subscriptions (prominently accessible), China
 * split-routing rules with custom rule management, and scrollable import sheet.
 */
@Component
export struct RulesView {
  @StorageProp('veilDark') dark: boolean = true;
  @Link @Watch('onCoreReady') coreReady: boolean;
  @StorageProp(K_MODE) mode: string = 'rule';
  @State rules: Rule[] = [];
  @State subs: Subscription[] = [];
  @State loaded: boolean = false;
  @State busyName: string = '';
  @State updatingAll: boolean = false;
  @State ruleQuery: string = '';

  // import sheet
  @State showImport: boolean = false;
  @State pasteText: string = '';
  @State subName: string = '';
  @State subUrl: string = '';
  @State importing: boolean = false;
  @State addingSub: boolean = false;
  @State resultLine: string = '';
  @State resultErrors: string[] = [];

  // add custom rule sheet
  @State showAddRule: boolean = false;
  @State newRuleType: string = 'domain_suffix';
  @State newRuleValue: string = '';
  @State newRuleAction: string = 'direct';
  @State savingRule: boolean = false;

  aboutToAppear(): void {
    if (this.coreReady) {
      this.load();
    }
  }

  onCoreReady(): void {
    if (this.coreReady) {
      this.load();
    }
  }

  private async load(): Promise<void> {
    if (!this.coreReady) {
      return;
    }
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      AppStorage.setOrCreate(K_MODE, cfg.mode);
      this.rules = cfg.rules;
      this.subs = cfg.subscriptions;
      this.loaded = true;
    } catch (err) {
      toast(errorText(err));
    }
  }

  private openImport(): void {
    this.resultLine = '';
    this.resultErrors = [];
    this.showImport = true;
  }

  private openAddRule(): void {
    this.newRuleType = 'domain_suffix';
    this.newRuleValue = '';
    this.newRuleAction = 'direct';
    this.showAddRule = true;
  }

  private async switchMode(nextMode: string): Promise<void> {
    if (nextMode === this.mode) {
      return;
    }
    try {
      await Store.get().setMode(nextMode);
      const st: Status = AppStorage.get<Status>(K_STATUS) as Status;
      const live: boolean = st !== undefined && st !== null && Phase.isActive(st.phase);
      toast(live ? '已切换至' + modeLabel(nextMode) : '已保存' + modeLabel(nextMode) + '（连接后生效）');
    } catch (err) {
      toast(errorText(err));
    }
  }

  private actionTone(action: string): string {
    if (action === 'direct') {
      return themeOf(this.dark).ok;
    }
    if (action === 'reject') {
      return themeOf(this.dark).err;
    }
    return themeOf(this.dark).teal;
  }

  private actionLabel(action: string): string {
    if (action === 'direct') {
      return '直连';
    }
    if (action === 'reject') {
      return '拦截';
    }
    if (action === 'proxy') {
      return '代理';
    }
    return action;
  }

  private ruleTypeLabel(type: string): string {
    if (type === 'geosite') {
      return '域名集';
    }
    if (type === 'geoip') {
      return 'IP 集';
    }
    if (type === 'domain') {
      return '完整域名';
    }
    if (type === 'domain_suffix') {
      return '域名后缀';
    }
    if (type === 'domain_keyword') {
      return '域名关键词';
    }
    if (type === 'ip_cidr') {
      return 'IP 网段';
    }
    if (type === 'final') {
      return '兜底规则';
    }
    return type;
  }

  private ruleDisplayValue(rule: Rule): string {
    if (rule.type === 'geosite') {
      if (rule.value === 'cn') {
        return 'cn（中国大陆常见网站与国内服务）';
      }
      if (rule.value === 'private') {
        return 'private（本机与局域网域名）';
      }
      if (rule.value === 'geolocation-!cn' || rule.value === 'gfw' || rule.value === 'proxy') {
        return rule.value + '（常见海外站点）';
      }
    }
    if (rule.type === 'geoip') {
      if (rule.value === 'cn') {
        return 'cn（中国大陆 IP 地址段）';
      }
      if (rule.value === 'private') {
        return 'private（局域网与保留 IP 段）';
      }
    }
    if (rule.type === 'final') {
      return '未命中以上规则的所有流量';
    }
    return rule.value.length > 0 ? rule.value : '（任意）';
  }

  private filteredRules(): Rule[] {
    const q: string = this.ruleQuery.trim().toLowerCase();
    if (q.length === 0) {
      return this.rules;
    }
    const out: Rule[] = [];
    for (let i = 0; i < this.rules.length; i++) {
      const r: Rule = this.rules[i];
      if (r.value.toLowerCase().indexOf(q) >= 0 ||
        r.type.toLowerCase().indexOf(q) >= 0 ||
        r.action.toLowerCase().indexOf(q) >= 0) {
        out.push(r);
      }
    }
    return out;
  }

  private async updateSub(name: string): Promise<void> {
    if (this.busyName.length > 0) {
      return;
    }
    this.busyName = name;
    try {
      const nodes: NodeStatus[] = await CoreClient.get().subUpdate(name);
      toast('订阅已更新，共 ' + nodes.length.toString() + ' 个节点');
      await this.load();
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
    } catch (err) {
      toast(errorText(err));
    }
    this.busyName = '';
  }

  private async updateAllSubs(): Promise<void> {
    if (this.updatingAll || this.busyName.length > 0 || this.subs.length === 0) {
      return;
    }
    this.updatingAll = true;
    let okCount: number = 0;
    for (let i = 0; i < this.subs.length; i++) {
      const name: string = this.subs[i].name;
      this.busyName = name;
      try {
        await CoreClient.get().subUpdate(name);
        okCount++;
      } catch (err) {
        toast(name + ' 更新失败：' + errorText(err));
      }
    }
    this.busyName = '';
    this.updatingAll = false;
    await this.load();
    const st: Status | null = await Store.get().refresh();
    if (st !== null) {
      await Store.get().pushCards(st);
    }
    if (okCount > 0) {
      toast('已更新 ' + okCount.toString() + ' 个订阅');
    }
  }

  private confirmDeleteSub(name: string): void {
    AlertDialog.show({
      title: '删除订阅',
      message: '确定删除订阅「' + name + '」及其导入的节点吗？',
      primaryButton: {
        value: '取消',
        action: () => {
        }
      },
      secondaryButton: {
        value: '删除',
        fontColor: '#DC2626',
        action: () => {
          this.deleteSub(name);
        }
      }
    });
  }

  private async deleteSub(name: string): Promise<void> {
    try {
      await CoreClient.get().subDelete(name);
      toast('已删除订阅 ' + name);
      await this.load();
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
    } catch (err) {
      toast(errorText(err));
    }
  }

  private async doImport(): Promise<void> {
    if (this.importing) {
      return;
    }
    const text: string = this.pasteText.trim();
    if (text.length === 0) {
      toast('请先粘贴节点链接或订阅内容');
      return;
    }
    this.importing = true;
    this.resultErrors = [];
    try {
      const r: ImportResult = await CoreClient.get().importText(text);
      this.resultLine = '新增 ' + r.added.toString() + ' · 更新 ' + r.updated.toString() +
        ' · 失败 ' + r.failed.toString();
      this.resultErrors = r.errors === undefined ? [] : r.errors;
      this.pasteText = '';
      await this.load();
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
      if (r.added > 0 || r.updated > 0) {
        toast('导入完成：新增 ' + r.added.toString() + ' 个节点');
      }
    } catch (err) {
      this.resultLine = '';
      this.resultErrors = [errorText(err)];
    }
    this.importing = false;
  }

  private async addSub(): Promise<void> {
    if (this.addingSub) {
      return;
    }
    const url: string = this.subUrl.trim();
    if (url.length === 0) {
      toast('请填写订阅地址');
      return;
    }
    const name: string = this.subName.trim().length > 0 ? this.subName.trim() : ('订阅 ' +
      (this.subs.length + 1).toString());
    this.addingSub = true;
    this.resultErrors = [];
    try {
      await CoreClient.get().subAdd(name, url);
      this.subName = '';
      this.subUrl = '';
      this.resultLine = '订阅已添加并拉取成功：' + name;
      await this.load();
      const st: Status | null = await Store.get().refresh();
      if (st !== null) {
        await Store.get().pushCards(st);
      }
      toast('订阅已添加');
    } catch (err) {
      this.resultErrors = [errorText(err)];
    }
    this.addingSub = false;
  }

  private async addCustomRule(): Promise<void> {
    if (this.savingRule) {
      return;
    }
    const val: string = this.newRuleValue.trim();
    if (val.length === 0) {
      toast('请填写匹配内容（如 baidu.com 或 1.2.3.0/24）');
      return;
    }
    this.savingRule = true;
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      const rule: Rule = {
        type: this.newRuleType,
        value: val,
        action: this.newRuleAction
      };
      const next: Rule[] = [rule];
      for (let i = 0; i < cfg.rules.length; i++) {
        next.push(cfg.rules[i]);
      }
      cfg.rules = next;
      await CoreClient.get().setConfig(cfg);
      this.showAddRule = false;
      await this.load();
      toast('已添加分流规则');
    } catch (err) {
      toast(errorText(err));
    }
    this.savingRule = false;
  }

  private async removeRuleAt(target: Rule): Promise<void> {
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      const next: Rule[] = [];
      let removed: boolean = false;
      for (let i = 0; i < cfg.rules.length; i++) {
        const r: Rule = cfg.rules[i];
        if (!removed && r.type === target.type && r.value === target.value && r.action === target.action) {
          removed = true;
          continue;
        }
        next.push(r);
      }
      cfg.rules = next;
      await CoreClient.get().setConfig(cfg);
      await this.load();
      toast('已删除规则');
    } catch (err) {
      toast(errorText(err));
    }
  }

  private confirmResetRules(): void {
    AlertDialog.show({
      title: '恢复国内分流默认规则',
      message: '将规则表重置为内置智能国内分流配置（中国大陆域名/IP 直连、局域网直连、海外走代理）。',
      primaryButton: {
        value: '取消',
        action: () => {
        }
      },
      secondaryButton: {
        value: '恢复默认',
        action: () => {
          this.resetRules();
        }
      }
    });
  }

  private async resetRules(): Promise<void> {
    try {
      const cfg: VeilConfig = await CoreClient.get().config();
      cfg.rules = defaultChinaRules();
      await CoreClient.get().setConfig(cfg);
      await this.load();
      toast('已恢复国内分流默认规则');
    } catch (err) {
      toast(errorText(err));
    }
  }

  @Builder
  importSheet() {
    Scroll() {
      Column({ space: 14 }) {
        Text('导入节点与订阅')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)

        Text('支持 vless:// vmess:// trojan:// ss:// hysteria2:// 分享链接（每行一条）、Base64 订阅正文或 Clash YAML 配置。')
          .fontSize(12)
          .lineHeight(18)
          .fontColor($r('app.color.veil_text_faint'))
          .width('100%')
          .textAlign(TextAlign.Start)

        TextArea({ text: $$this.pasteText, placeholder: '粘贴节点链接或 Clash YAML 内容…' })
          .width('100%')
          .height(148)
          .fontSize(13)
          .fontColor($r('app.color.veil_text'))
          .placeholderColor($r('app.color.veil_text_faint'))
          .backgroundColor($r('app.color.veil_surface_alt'))
          .borderRadius(14)
          .padding(12)

        Button(this.importing ? '正在解析导入…' : '导入文本节点')
          .width('100%')
          .height(44)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .backgroundColor($r('app.color.veil_teal'))
          .fontColor('#FFFFFF')
          .borderRadius(14)
          .enabled(!this.importing)
          .onClick(() => {
            this.doImport();
          })

        if (this.resultLine.length > 0) {
          Text(this.resultLine)
            .fontSize(12)
            .fontWeight(FontWeight.Medium)
            .fontColor($r('app.color.veil_ok'))
            .width('100%')
            .textAlign(TextAlign.Start)
        }

        if (this.resultErrors.length > 0) {
          Column({ space: 4 }) {
            ForEach(this.resultErrors, (e: string) => {
              Text(e)
                .fontSize(11)
                .fontColor($r('app.color.veil_err'))
                .width('100%')
                .textAlign(TextAlign.Start)
            }, (e: string, idx: number) => idx.toString() + '|' + e)
          }
          .width('100%')
          .padding(12)
          .borderRadius(12)
          .backgroundColor(themeOf(this.dark).err + '14')
        }

        Hairline()

        Text('添加远程订阅链接')
          .fontSize(15)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)

        TextInput({ text: $$this.subName, placeholder: '订阅名称（可选）' })
          .width('100%')
          .height(42)
          .fontSize(13)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .borderRadius(12)
          .padding({ left: 12, right: 12 })

        TextInput({ text: $$this.subUrl, placeholder: 'https://example.com/sub' })
          .width('100%')
          .height(42)
          .fontSize(13)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .borderRadius(12)
          .padding({ left: 12, right: 12 })

        Button(this.addingSub ? '正在拉取订阅…' : '添加并拉取订阅')
          .width('100%')
          .height(44)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .fontColor($r('app.color.veil_teal'))
          .borderRadius(14)
          .border({ width: 0.5, color: themeOf(this.dark).teal + '66' })
          .enabled(!this.addingSub)
          .onClick(() => {
            this.addSub();
          })

        Column().height(24)
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 10, bottom: 20 })
    }
    .scrollBar(BarState.Off)
    .width('100%')
  }

  @Builder
  addRuleSheet() {
    Scroll() {
      Column({ space: 14 }) {
        Text('添加自定义分流规则')
          .fontSize(18)
          .fontWeight(FontWeight.Bold)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)

        Text('新规则会插入到规则表最上方，优先于内置中国大陆分流规则生效。')
          .fontSize(12)
          .fontColor($r('app.color.veil_text_faint'))
          .width('100%')
          .textAlign(TextAlign.Start)

        Text('匹配类型')
          .fontSize(13)
          .fontColor($r('app.color.veil_text_dim'))
          .width('100%')
          .textAlign(TextAlign.Start)

        Flex({ wrap: FlexWrap.Wrap }) {
          Column() {
            Chip({
              label: '域名后缀',
              active: this.newRuleType === 'domain_suffix',
              tone: themeOf(this.dark).teal,
              onTap: () => {
                this.newRuleType = 'domain_suffix';
              }
            })
          }
          .margin({ right: 8, bottom: 8 })

          Column() {
            Chip({
              label: '完整域名',
              active: this.newRuleType === 'domain',
              tone: themeOf(this.dark).teal,
              onTap: () => {
                this.newRuleType = 'domain';
              }
            })
          }
          .margin({ right: 8, bottom: 8 })

          Column() {
            Chip({
              label: '域名关键词',
              active: this.newRuleType === 'domain_keyword',
              tone: themeOf(this.dark).teal,
              onTap: () => {
                this.newRuleType = 'domain_keyword';
              }
            })
          }
          .margin({ right: 8, bottom: 8 })

          Column() {
            Chip({
              label: 'IP 网段',
              active: this.newRuleType === 'ip_cidr',
              tone: themeOf(this.dark).teal,
              onTap: () => {
                this.newRuleType = 'ip_cidr';
              }
            })
          }
          .margin({ right: 8, bottom: 8 })
        }
        .width('100%')

        TextInput({
          text: $$this.newRuleValue,
          placeholder: this.newRuleType === 'ip_cidr' ? '例如 192.168.1.0/24' : '例如 example.com'
        })
          .width('100%')
          .height(44)
          .fontSize(14)
          .backgroundColor($r('app.color.veil_surface_alt'))
          .borderRadius(12)
          .padding({ left: 12, right: 12 })

        Text('流量动作')
          .fontSize(13)
          .fontColor($r('app.color.veil_text_dim'))
          .width('100%')
          .textAlign(TextAlign.Start)

        Row({ space: 8 }) {
          Chip({
            label: '直连',
            active: this.newRuleAction === 'direct',
            tone: themeOf(this.dark).ok,
            onTap: () => {
              this.newRuleAction = 'direct';
            }
          })
          Chip({
            label: '代理',
            active: this.newRuleAction === 'proxy',
            tone: themeOf(this.dark).teal,
            onTap: () => {
              this.newRuleAction = 'proxy';
            }
          })
          Chip({
            label: '拦截',
            active: this.newRuleAction === 'reject',
            tone: themeOf(this.dark).err,
            onTap: () => {
              this.newRuleAction = 'reject';
            }
          })
        }
        .width('100%')

        Button(this.savingRule ? '保存中…' : '添加到规则表')
          .width('100%')
          .height(44)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .backgroundColor($r('app.color.veil_teal'))
          .fontColor('#FFFFFF')
          .borderRadius(14)
          .enabled(!this.savingRule)
          .onClick(() => {
            this.addCustomRule();
          })

        Column().height(20)
      }
      .width('100%')
      .padding({ left: 20, right: 20, top: 10, bottom: 20 })
    }
    .scrollBar(BarState.Off)
    .width('100%')
  }

  @Builder
  ruleRow(rule: Rule, index: number) {
    Row({ space: 10 }) {
      Text((index + 1).toString())
        .fontSize(11)
        .fontColor($r('app.color.veil_text_faint'))
        .width(22)
        .textAlign(TextAlign.Start)
        .fontFeature('"tnum" 1')

      Column({ space: 3 }) {
        Text(this.ruleTypeLabel(rule.type))
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
        Text(this.ruleDisplayValue(rule))
          .fontSize(13)
          .fontColor($r('app.color.veil_text'))
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
          .width('100%')
          .textAlign(TextAlign.Start)
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)

      Tag({ label: this.actionLabel(rule.action), tone: this.actionTone(rule.action) })

      if (rule.type !== 'final') {
        Text('移除')
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
          .padding({ left: 4, right: 2, top: 4, bottom: 4 })
          .onClick(() => {
            this.removeRuleAt(rule);
          })
      }
    }
    .width('100%')
    .padding({ top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
  }

  @Builder
  subRow(sub: Subscription) {
    Row({ space: 10 }) {
      Column({ space: 3 }) {
        Text(sub.name)
          .fontSize(14)
          .fontWeight(FontWeight.Medium)
          .fontColor($r('app.color.veil_text'))
          .width('100%')
          .textAlign(TextAlign.Start)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text(sub.url)
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
          .width('100%')
          .textAlign(TextAlign.Start)
          .maxLines(1)
          .textOverflow({ overflow: TextOverflow.Ellipsis })
        Text('上次更新：' + formatDateTime(sub.updated === undefined ? 0 : sub.updated))
          .fontSize(11)
          .fontColor($r('app.color.veil_text_faint'))
          .width('100%')
          .textAlign(TextAlign.Start)
      }
      .layoutWeight(1)
      .alignItems(HorizontalAlign.Start)

      Text(this.busyName === sub.name ? '更新中' : '更新')
        .fontSize(12)
        .fontWeight(FontWeight.Medium)
        .fontColor($r('app.color.veil_teal'))
        .padding({ left: 12, right: 12, top: 6, bottom: 6 })
        .borderRadius(10)
        .backgroundColor(themeOf(this.dark).teal + '18')
        .onClick(() => {
          this.updateSub(sub.name);
        })

      Text('删除')
        .fontSize(12)
        .fontColor($r('app.color.veil_err'))
        .padding({ left: 6, right: 4, top: 6, bottom: 6 })
        .onClick(() => {
          this.confirmDeleteSub(sub.name);
        })
    }
    .width('100%')
    .padding({ top: 10, bottom: 10 })
    .alignItems(VerticalAlign.Center)
  }

  build() {
    Column() {
      PageHeader({
        title: '规则与订阅',
        subtitle: '内置中国大陆域名与 IP 双层智能分流',
        action: '+ 导入',
        actionAccent: true,
        onAction: () => {
          this.openImport();
        }
      })

      if (!this.coreReady) {
        EmptyBlock({
          title: '核心不可用',
          subtitle: '规则与订阅保存在后台核心配置中，未连接时无法读取或修改。'
        })
      } else {
        Scroll() {
          Column({ space: 14 }) {
            // ---- routing mode -------------------------------------------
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

            // ---- subscriptions (prominent near top) ---------------------
            Column({ space: 4 }) {
              Row({ space: 8 }) {
                Text('订阅管理 · ' + this.subs.length.toString())
                  .fontSize(14)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.veil_text'))
                Blank()
                if (this.subs.length > 0) {
                  Text(this.updatingAll ? '更新中…' : '全部更新')
                    .fontSize(12)
                    .fontColor($r('app.color.veil_teal'))
                    .padding({ left: 10, right: 10, top: 5, bottom: 5 })
                    .borderRadius(10)
                    .backgroundColor(themeOf(this.dark).teal + '18')
                    .onClick(() => {
                      this.updateAllSubs();
                    })
                }
              }
              .width('100%')
              .padding({ bottom: 4 })

              if (this.subs.length === 0) {
                Text('还没有订阅。点击右上角「+ 导入」粘贴分享链接或添加远程订阅地址。')
                  .fontSize(12)
                  .lineHeight(18)
                  .fontColor($r('app.color.veil_text_faint'))
                  .padding({ top: 8, bottom: 6 })
                  .width('100%')
                  .textAlign(TextAlign.Start)
              } else {
                ForEach(this.subs, (sub: Subscription, idx: number) => {
                  this.subRow(sub)
                  if (idx < this.subs.length - 1) {
                    Hairline()
                  }
                }, (sub: Subscription) => sub.name + '|' + sub.url + '|' +
                  (sub.updated === undefined ? '0' : sub.updated.toString()) + '|' +
                  (this.busyName === sub.name ? '1' : '0'))
              }
            }
            .width('100%')
            .padding(16)
            .borderRadius(20)
            .backgroundColor($r('app.color.veil_surface'))
            .border({ width: 0.5, color: $r('app.color.veil_hairline') })

            // ---- split-routing rules ------------------------------------
            Column({ space: 6 }) {
              Row({ space: 8 }) {
                Text('分流规则 · ' + this.rules.length.toString() + ' 条')
                  .fontSize(14)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.veil_text'))
                Blank()
                Text('恢复默认')
                  .fontSize(12)
                  .fontColor($r('app.color.veil_text_dim'))
                  .padding({ left: 8, right: 8, top: 5, bottom: 5 })
                  .onClick(() => {
                    this.confirmResetRules();
                  })
                Text('+ 添加')
                  .fontSize(12)
                  .fontWeight(FontWeight.Medium)
                  .fontColor($r('app.color.veil_teal'))
                  .padding({ left: 10, right: 10, top: 5, bottom: 5 })
                  .borderRadius(10)
                  .backgroundColor(themeOf(this.dark).teal + '18')
                  .onClick(() => {
                    this.openAddRule();
                  })
              }
              .width('100%')

              if (this.rules.length > 8) {
                TextInput({ text: $$this.ruleQuery, placeholder: '搜索域名、IP 或动作…' })
                  .width('100%')
                  .height(36)
                  .fontSize(13)
                  .backgroundColor($r('app.color.veil_surface_alt'))
                  .borderRadius(10)
                  .margin({ top: 4, bottom: 4 })
              }

              if (this.filteredRules().length === 0) {
                Text(this.rules.length === 0 ? '暂无规则，所有流量将按默认策略处理。' : '没有匹配的规则。')
                  .fontSize(12)
                  .fontColor($r('app.color.veil_text_faint'))
                  .padding({ top: 10, bottom: 10 })
                  .width('100%')
                  .textAlign(TextAlign.Start)
              } else {
                ForEach(this.filteredRules(), (rule: Rule, index: number) => {
                  this.ruleRow(rule, index)
                  if (index < this.filteredRules().length - 1) {
                    Hairline()
                  }
                }, (rule: Rule, index: number) => index.toString() + '|' + rule.type + '|' +
                  rule.value + '|' + rule.action)
              }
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
        .bindSheet($$this.showAddRule, this.addRuleSheet(), {
          height: SheetSize.MEDIUM,
          dragBar: true,
          backgroundColor: $r('app.color.veil_surface')
        })
      }
    }
    .width('100%')
    .height('100%')
    .bindSheet($$this.showImport, this.importSheet(), {
      height: SheetSize.LARGE,
      dragBar: true,
      backgroundColor: $r('app.color.veil_surface')
    })
    .onVisibleAreaChange([0.0, 1.0], (isVisible: boolean, ratio: number) => {
      if (isVisible && ratio > 0 && this.coreReady) {
        this.load();
      }
    })
  }
}
