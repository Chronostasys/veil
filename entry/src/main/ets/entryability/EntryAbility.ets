import { AbilityConstant, Configuration, ConfigurationConstant, UIAbility, Want } from '@kit.AbilityKit';
import { window } from '@kit.ArkUI';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { CoreClient } from '../core/CoreClient';
import { themeOf, ThemeColors } from '../theme/Theme';

const TAG = 'Veil';

export default class EntryAbility extends UIAbility {
  private autoConnect: boolean = false;
  private mainWindow: window.Window | null = null;

  onCreate(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(0x0000, TAG, 'ability created');
    this.extractWant(want);
    const isDark: boolean = this.context.config.colorMode !== ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    AppStorage.setOrCreate('veilDark', isDark);
    CoreClient.get().init(this.context);
  }

  onNewWant(want: Want, _launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(0x0000, TAG, 'onNewWant');
    this.extractWant(want);
    if (this.autoConnect) {
      this.tryAutoConnect();
    }
  }

  private extractWant(want: Want): void {
    const params: Record<string, Object> | undefined = want.parameters;
    if (params !== undefined) {
      const flag: Object | undefined = params['autoConnect'];
      if (flag !== undefined && String(flag) === '1') {
        this.autoConnect = true;
      }
    }
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    windowStage.getMainWindow().then((win: window.Window) => {
      this.mainWindow = win;
      this.applySystemBar(this.context.config.colorMode !== ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT);
    }).catch((_e: Error) => {
    });
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        hilog.error(0x0000, TAG, 'loadContent failed: %{public}s', JSON.stringify(err));
      }
    });
  }

  onConfigurationUpdate(newConfig: Configuration): void {
    const isDark: boolean = newConfig.colorMode !== ConfigurationConstant.ColorMode.COLOR_MODE_LIGHT;
    AppStorage.setOrCreate('veilDark', isDark);
    this.applySystemBar(isDark);
  }

  private applySystemBar(isDark: boolean): void {
    if (this.mainWindow === null) {
      return;
    }
    const c: ThemeColors = themeOf(isDark);
    const props: window.SystemBarProperties = {
      statusBarColor: c.bg,
      navigationBarColor: c.surface,
      statusBarContentColor: c.text,
      navigationBarContentColor: c.text
    };
    this.mainWindow.setWindowSystemBarProperties(props).catch((_e: Error) => {
    });
  }

  onForeground(): void {
    this.tryAutoConnect();
  }

  private tryAutoConnect(): void {
    CoreClient.get().bootstrap().then((ok: boolean) => {
      if (!this.autoConnect || !ok) {
        return;
      }
      this.autoConnect = false;
      hilog.info(0x0000, TAG, 'auto-connect requested by the card');
      CoreClient.get().start().catch((e: Error) => {
        hilog.warn(0x0000, TAG, 'auto-connect failed: %{public}s', e.message);
      });
    }).catch((e: Error) => {
      hilog.warn(0x0000, TAG, 'bootstrap on foreground failed: %{public}s', e.message);
    });
  }

  onDestroy(): void {
    hilog.info(0x0000, TAG, 'ability destroyed');
    this.mainWindow = null;
    CoreClient.get().shutdown();
  }
}
