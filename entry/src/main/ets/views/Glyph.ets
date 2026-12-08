/**
 * Glyph draws pixel-crisp line icons on a Canvas in a 20x20 design space.
 *
 * Every visual prop has `@Watch('onPropChange')` so tab switches, dark/light
 * theme changes, and state transitions always repaint immediately.
 */

export type GlyphKind =
  'link' | 'nodes' | 'rules' | 'settings' | 'power' |
  'chevron' | 'chevronDown' | 'chevronUp' | 'bolt' | 'sort' |
  'plus' | 'edit' | 'refresh' | 'activity' | 'terminal' | 'shield';

@Component
export struct Glyph {
  @Prop @Watch('onPropChange') kind: string = 'link';
  /** Concrete colour string: Canvas cannot resolve $r() resources. */
  @Prop @Watch('onPropChange') tint: string = '#FFFFFF';
  @Prop @Watch('onPropChange') dim: number = 22;
  @Prop @Watch('onPropChange') weight: number = 1.65;
  @Prop @Watch('onPropChange') active: boolean = false;

  private ready: boolean = false;
  private settings: RenderingContextSettings = new RenderingContextSettings(true);
  private ctx: CanvasRenderingContext2D = new CanvasRenderingContext2D(this.settings);

  onPropChange(): void {
    if (this.ready) {
      this.draw();
    }
  }

  build() {
    Canvas(this.ctx)
      .width(this.dim)
      .height(this.dim)
      .onReady(() => {
        this.ready = true;
        this.draw();
      })
  }

  private draw(): void {
    const px: number = this.ctx.width;
    if (px <= 0) {
      return;
    }
    const s: number = px / 20;
    const ctx: CanvasRenderingContext2D = this.ctx;
    ctx.clearRect(0, 0, px, px);
    ctx.strokeStyle = this.tint;
    ctx.fillStyle = this.tint;
    ctx.lineWidth = (this.active ? this.weight + 0.25 : this.weight) * s;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';

    switch (this.kind) {
      case 'power':
        ctx.beginPath();
        ctx.arc(10 * s, 10.7 * s, 6.3 * s, -Math.PI / 2 + 0.62, -Math.PI / 2 - 0.62 + Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(10 * s, 3.0 * s);
        ctx.lineTo(10 * s, 9.8 * s);
        ctx.stroke();
        break;

      case 'nodes':
        for (let i = 0; i < 3; i++) {
          const y: number = (5.4 + i * 4.6) * s;
          ctx.beginPath();
          ctx.arc(3.8 * s, y, (this.active ? 1.45 : 1.15) * s, 0, Math.PI * 2);
          ctx.fill();
          ctx.beginPath();
          ctx.moveTo(7.4 * s, y);
          ctx.lineTo((16.5 - i * 1.4) * s, y);
          ctx.stroke();
        }
        break;

      case 'rules':
        ctx.beginPath();
        ctx.moveTo(4.4 * s, 3.8 * s);
        ctx.lineTo(4.4 * s, 16.2 * s);
        ctx.stroke();
        for (let i = 0; i < 2; i++) {
          const y: number = (6.6 + i * 6.8) * s;
          ctx.beginPath();
          ctx.moveTo(4.4 * s, y);
          ctx.lineTo(13.2 * s, y);
          ctx.stroke();
          ctx.beginPath();
          ctx.arc(15.6 * s, y, (this.active ? 1.6 : 1.3) * s, 0, Math.PI * 2);
          ctx.fill();
        }
        break;

      case 'settings':
        for (let i = 0; i < 3; i++) {
          const y: number = (5.4 + i * 4.6) * s;
          ctx.beginPath();
          ctx.moveTo(3.2 * s, y);
          ctx.lineTo(16.8 * s, y);
          ctx.stroke();
        }
        ctx.beginPath();
        ctx.arc(12.8 * s, 5.4 * s, 1.8 * s, 0, Math.PI * 2);
        ctx.fill();
        ctx.beginPath();
        ctx.arc(7.2 * s, 10.0 * s, 1.8 * s, 0, Math.PI * 2);
        ctx.fill();
        ctx.beginPath();
        ctx.arc(11.6 * s, 14.6 * s, 1.8 * s, 0, Math.PI * 2);
        ctx.fill();
        break;

      case 'chevron':
        ctx.beginPath();
        ctx.moveTo(7.6 * s, 4.8 * s);
        ctx.lineTo(13.0 * s, 10.0 * s);
        ctx.lineTo(7.6 * s, 15.2 * s);
        ctx.stroke();
        break;

      case 'chevronDown':
        ctx.beginPath();
        ctx.moveTo(5.0 * s, 7.6 * s);
        ctx.lineTo(10.0 * s, 12.8 * s);
        ctx.lineTo(15.0 * s, 7.6 * s);
        ctx.stroke();
        break;

      case 'chevronUp':
        ctx.beginPath();
        ctx.moveTo(5.0 * s, 12.6 * s);
        ctx.lineTo(10.0 * s, 7.4 * s);
        ctx.lineTo(15.0 * s, 12.6 * s);
        ctx.stroke();
        break;

      case 'bolt':
        ctx.beginPath();
        ctx.moveTo(11.2 * s, 2.8 * s);
        ctx.lineTo(5.2 * s, 11.0 * s);
        ctx.lineTo(10.0 * s, 11.0 * s);
        ctx.lineTo(8.8 * s, 17.2 * s);
        ctx.lineTo(14.8 * s, 9.0 * s);
        ctx.lineTo(10.0 * s, 9.0 * s);
        ctx.closePath();
        if (this.active) {
          ctx.fill();
        } else {
          ctx.stroke();
        }
        break;

      case 'sort':
        ctx.beginPath();
        ctx.moveTo(4.0 * s, 6.0 * s);
        ctx.lineTo(16.0 * s, 6.0 * s);
        ctx.moveTo(6.2 * s, 10.2 * s);
        ctx.lineTo(13.8 * s, 10.2 * s);
        ctx.moveTo(8.6 * s, 14.4 * s);
        ctx.lineTo(11.4 * s, 14.4 * s);
        ctx.stroke();
        break;

      case 'plus':
        ctx.beginPath();
        ctx.moveTo(10.0 * s, 4.4 * s);
        ctx.lineTo(10.0 * s, 15.6 * s);
        ctx.moveTo(4.4 * s, 10.0 * s);
        ctx.lineTo(15.6 * s, 10.0 * s);
        ctx.stroke();
        break;

      case 'edit':
        ctx.beginPath();
        ctx.moveTo(4.2 * s, 15.8 * s);
        ctx.lineTo(5.2 * s, 11.8 * s);
        ctx.lineTo(13.4 * s, 3.6 * s);
        ctx.lineTo(16.4 * s, 6.6 * s);
        ctx.lineTo(8.2 * s, 14.8 * s);
        ctx.closePath();
        ctx.stroke();
        break;

      case 'refresh':
        ctx.beginPath();
        ctx.arc(10 * s, 10 * s, 6.0 * s, -0.4, Math.PI * 1.45);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(14.6 * s, 3.8 * s);
        ctx.lineTo(15.6 * s, 7.6 * s);
        ctx.lineTo(11.8 * s, 7.6 * s);
        ctx.stroke();
        break;

      case 'activity':
        ctx.beginPath();
        ctx.moveTo(2.6 * s, 10.4 * s);
        ctx.lineTo(6.2 * s, 10.4 * s);
        ctx.lineTo(8.4 * s, 4.6 * s);
        ctx.lineTo(11.8 * s, 15.4 * s);
        ctx.lineTo(14.0 * s, 10.4 * s);
        ctx.lineTo(17.4 * s, 10.4 * s);
        ctx.stroke();
        break;

      case 'terminal':
        ctx.beginPath();
        ctx.moveTo(4.2 * s, 6.2 * s);
        ctx.lineTo(8.4 * s, 10.0 * s);
        ctx.lineTo(4.2 * s, 13.8 * s);
        ctx.moveTo(10.4 * s, 14.0 * s);
        ctx.lineTo(16.0 * s, 14.0 * s);
        ctx.stroke();
        break;

      case 'shield':
        ctx.beginPath();
        ctx.moveTo(10 * s, 2.8 * s);
        ctx.lineTo(16.2 * s, 5.2 * s);
        ctx.lineTo(16.2 * s, 10.2 * s);
        ctx.quadraticCurveTo(16.2 * s, 14.8 * s, 10 * s, 17.4 * s);
        ctx.quadraticCurveTo(3.8 * s, 14.8 * s, 3.8 * s, 10.2 * s);
        ctx.lineTo(3.8 * s, 5.2 * s);
        ctx.closePath();
        ctx.stroke();
        if (this.active) {
          ctx.beginPath();
          ctx.moveTo(7.4 * s, 10.2 * s);
          ctx.lineTo(9.4 * s, 12.2 * s);
          ctx.lineTo(13.0 * s, 8.2 * s);
          ctx.stroke();
        }
        break;

      case 'link':
      default:
        ctx.beginPath();
        ctx.arc(10 * s, 10 * s, 6.8 * s, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.ellipse(10 * s, 10 * s, 3.2 * s, 6.8 * s, 0, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.moveTo(3.2 * s, 10 * s);
        ctx.lineTo(16.8 * s, 10 * s);
        ctx.stroke();
        break;
    }
  }
}
