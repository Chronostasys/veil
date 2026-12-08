import { VpnExtensionAbility, vpnExtension } from '@kit.NetworkKit';
import { Want } from '@kit.AbilityKit';
import { BusinessError } from '@kit.BasicServicesKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import veil from 'libveil.so';
import { LocalRpc, RpcError } from '../core/LocalRpc';
import { HostRequest, ProtectParams, TunUpParams, TunUpResult } from '../model/Types';

const TAG = 'VeilVpn';

/** JSON the shim returns; only `ok` and `error` matter here. */
interface ShimReply {
  ok?: boolean;
  error?: string;
}

const BACKOFF_INITIAL_MS = 250;
const BACKOFF_MAX_MS = 5000;

/**
 * Process-wide VPN host state.
 *
 * HarmonyOS can instantiate VeilVpnAbility more than once in the same process
 * (e.g. desktop card wakeups while the app also calls startVpnExtensionAbility).
 * Keeping ONE shared LocalRpc host channel and ref-counting active instances
 * fixes two critical drop causes:
 *   1) Eliminates the 1-second host ping-pong disconnect loop between instances.
 *   2) Prevents an old/idle instance's onDestroy() from tearing down the live
 *      VpnConnection while another instance is still active.
 */
let sharedConn: vpnExtension.VpnConnection | null = null;
let sharedTunFd: number = -1;
let sharedRpc: LocalRpc = new LocalRpc();
let sharedSocketPath: string = '';
let activeInstances: number = 0;
let currentOwner: VeilVpnAbility | null = null;
let hostConnectInFlight: boolean = false;
let hostReconnectTimer: number = -1;
let hostHookInstalled: boolean = false;

export default class VeilVpnAbility extends VpnExtensionAbility {
  onCreate(_want: Want): void {
    const filesDir: string = this.context.filesDir;
    const configPath: string = filesDir + '/config.json';
    const socketPath: string = filesDir + '/veil.sock';
    activeInstances += 1;
    currentOwner = this;
    sharedSocketPath = socketPath;
    hilog.info(0x0000, TAG, 'onCreate, active=%{public}d filesDir=%{public}s', activeInstances, filesDir);

    if (!hostHookInstalled) {
      hostHookInstalled = true;
      sharedRpc.onHostRequest((req: HostRequest, done: (ok: boolean, result: Object, error: string) => void) => {
        if (currentOwner !== null) {
          currentOwner.handleHostRequest(req, done);
        } else {
          done(false, new EmptyObject(), 'VPN 宿主尚未就绪');
        }
      });
      sharedRpc.onClose((reason: string) => {
        hilog.warn(0x0000, TAG, 'host socket closed: %{public}s', reason);
        if (activeInstances > 0) {
          scheduleHostReconnect();
        }
      });
    }

    const reply: string = veil.start(configPath, socketPath);
    const shim: ShimReply = JSON.parse(reply) as ShimReply;
    if (shim.ok !== true) {
      hilog.error(0x0000, TAG, 'core start failed: %{public}s',
        shim.error === undefined ? 'unknown' : shim.error);
    }

    if (!sharedRpc.isOpen()) {
      ensureHostConnected();
    }
  }

  onDestroy(): void {
    activeInstances = Math.max(0, activeInstances - 1);
    hilog.info(0x0000, TAG, 'onDestroy, remaining active=%{public}d', activeInstances);
    if (currentOwner === this) {
      currentOwner = null;
    }
    // Only tear down the shared VPN tunnel and host socket when the LAST
    // instance in this process is destroyed; otherwise an idle/old instance
    // being reaped by HarmonyOS would drop a live proxy session.
    if (activeInstances > 0) {
      return;
    }
    if (hostReconnectTimer >= 0) {
      clearTimeout(hostReconnectTimer);
      hostReconnectTimer = -1;
    }
    sharedRpc.close();
    if (sharedConn !== null) {
      sharedConn.destroy().catch((_e: Error): void => {
      });
      sharedConn = null;
    }
    sharedTunFd = -1;
  }

  // -- host requests --------------------------------------------------------

  private handleHostRequest(req: HostRequest,
    done: (ok: boolean, result: Object, error: string) => void): void {
    switch (req.method) {
      case 'protect':
        this.doProtect(req, done);
        break;
      case 'tun_up':
        this.doTunUp(req, done);
        break;
      case 'tun_down':
        this.doTunDown(done);
        break;
      default:
        done(false, new EmptyObject(), '未知的 host 请求: ' + req.method);
        break;
    }
  }

  private async doProtect(req: HostRequest,
    done: (ok: boolean, result: Object, error: string) => void): Promise<void> {
    const params: ProtectParams = (req.params === undefined ? new EmptyObject() : req.params) as ProtectParams;
    const fd: number = params.fd === undefined ? -1 : params.fd;
    if (sharedConn === null) {
      try {
        sharedConn = vpnExtension.createVpnConnection(this.context);
        hilog.info(0x0000, TAG, 'lazily created VpnConnection for protect');
      } catch (err) {
        const be: BusinessError = err as BusinessError;
        done(false, new EmptyObject(), '尚未建立 tun 连接，无法 protect fd: ' + be.message);
        return;
      }
    }
    if (fd < 0) {
      done(false, new EmptyObject(), 'protect 需要合法的 fd');
      return;
    }
    try {
      await sharedConn.protect(fd);
      done(true, new EmptyObject(), '');
    } catch (err) {
      const be: BusinessError = err as BusinessError;
      done(false, new EmptyObject(), 'protect 失败: ' + be.message);
    }
  }

  private async doTunUp(req: HostRequest,
    done: (ok: boolean, result: Object, error: string) => void): Promise<void> {
    if (sharedTunFd >= 3 && sharedConn !== null) {
      // Go netstack dups the fd instead of closing our original descriptor, so
      // returning the live fd here is safe across engine restarts.
      const existing: TunUpResult = { fd: sharedTunFd };
      done(true, existing, '');
      return;
    }
    const params: TunUpParams = (req.params === undefined ? new EmptyObject() : req.params) as TunUpParams;
    const mtu: number = params.mtu === undefined || params.mtu <= 0 ? 1280 : Math.min(params.mtu, 1280);
    const ipv4: string = params.ipv4 === undefined || params.ipv4.length === 0 ? '172.19.0.1' : params.ipv4;
    const dns: string = params.dns === undefined || params.dns.length === 0 ? '172.19.0.2' : params.dns;

    try {
      if (sharedConn === null) {
        sharedConn = vpnExtension.createVpnConnection(this.context);
      }
      const conn: vpnExtension.VpnConnection = sharedConn;
      const config: vpnExtension.VpnConfig = buildVpnConfig(mtu, ipv4, dns, params);
      const fd: number = await conn.create(config);
      if (fd < 3) {
        throw new Error('create() returned unusable fd ' + fd.toString());
      }
      sharedTunFd = fd;
      hilog.info(0x0000, TAG, 'tun up, fd=%{public}d mtu=%{public}d', fd, mtu);
      const result: TunUpResult = { fd: fd };
      done(true, result, '');
    } catch (err) {
      const be: BusinessError = err as BusinessError;
      const stale: vpnExtension.VpnConnection | null = sharedConn;
      sharedConn = null;
      sharedTunFd = -1;
      if (stale !== null) {
        stale.destroy().catch((_e: Error): void => {
        });
      }
      hilog.error(0x0000, TAG, 'tun up failed: %{public}s (%{public}d)', be.message, be.code);
      done(false, new EmptyObject(), '建立 tun 失败: ' + be.message + ' (' + be.code.toString() + ')');
    }
  }

  private async doTunDown(done: (ok: boolean, result: Object, error: string) => void): Promise<void> {
    const conn: vpnExtension.VpnConnection | null = sharedConn;
    sharedConn = null;
    sharedTunFd = -1;
    if (conn === null) {
      done(true, new EmptyObject(), '');
      return;
    }
    try {
      await conn.destroy();
      done(true, new EmptyObject(), '');
    } catch (err) {
      const be: BusinessError = err as BusinessError;
      done(false, new EmptyObject(), '销毁 tun 失败: ' + be.message);
    }
  }
}

async function ensureHostConnected(): Promise<void> {
  if (hostConnectInFlight || sharedRpc.isOpen() || activeInstances <= 0) {
    return;
  }
  hostConnectInFlight = true;
  let delayMs: number = BACKOFF_INITIAL_MS;
  let attempt: number = 0;
  try {
    // Keep retrying with bounded exponential backoff while an instance is
    // alive; never permanently give up after 5s.
    while (activeInstances > 0 && !sharedRpc.isOpen()) {
      attempt += 1;
      try {
        await sharedRpc.connect(sharedSocketPath, 1500);
        await sharedRpc.hello();
        hilog.info(0x0000, TAG, 'host connected to core (attempt %{public}d)', attempt);
        return;
      } catch (err) {
        const re: RpcError = err as RpcError;
        if (attempt === 1 || attempt % 10 === 0) {
          hilog.warn(0x0000, TAG, 'host connect attempt %{public}d failed: %{public}s', attempt, re.message);
        }
      }
      await sleep(delayMs);
      delayMs = Math.min(delayMs * 2, BACKOFF_MAX_MS);
    }
  } finally {
    hostConnectInFlight = false;
  }
}

function scheduleHostReconnect(): void {
  if (hostReconnectTimer >= 0 || hostConnectInFlight || activeInstances <= 0) {
    return;
  }
  hostReconnectTimer = setTimeout(() => {
    hostReconnectTimer = -1;
    ensureHostConnected();
  }, 600);
}

/** Placeholder result object; JSON.stringify turns it into {}. */
class EmptyObject {
}

function buildVpnConfig(mtu: number, ipv4: string, dns: string, params: TunUpParams): vpnExtension.VpnConfig {
  const address: vpnExtension.LinkAddress = {
    address: { address: ipv4, family: 1 },
    prefixLength: 30
  };
  const route4: vpnExtension.RouteInfo = {
    interface: 'vpn-tun',
    destination: { address: { address: '0.0.0.0', family: 1 }, prefixLength: 0 },
    gateway: { address: '0.0.0.0', family: 1 },
    hasGateway: false,
    isDefaultRoute: true
  };
  const config: vpnExtension.VpnConfig = {
    addresses: [address],
    routes: [route4],
    dnsAddresses: [dns],
    mtu: mtu,
    isIPv6Accepted: false
  };
  if (params.allow_apps !== undefined && params.allow_apps.length > 0) {
    config.trustedApplications = params.allow_apps;
  } else if (params.bypass_apps !== undefined && params.bypass_apps.length > 0) {
    config.blockedApplications = params.bypass_apps;
  }
  return config;
}

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve: () => void): void => {
    setTimeout(() => {
      resolve();
    }, ms);
  });
}
