import type { BackendTaskStatus, DragSamplePoint, RoleKind } from '../types/api';

export interface ViewportSize {
  width: number;
  height: number;
}

export interface SurfaceRect {
  left: number;
  top: number;
  width: number;
  height: number;
}

/**
 * 物理接管控制前端门禁：与 W08 LiveStreamHub 双重校验完全一致，
 * 仅同租户 OPERATOR 且任务处于 WAITING_HUMAN_TAKEOVER 才允许采集并发送鼠键。
 */
export function canSendTakeoverControl(
  role: RoleKind | null | undefined,
  status: BackendTaskStatus | null | undefined,
): boolean {
  return role === 'OPERATOR' && status === 'WAITING_HUMAN_TAKEOVER';
}

export function clampCoord(value: number, maxInclusive: number): number {
  if (!Number.isFinite(value) || maxInclusive <= 0) {
    return 0;
  }
  const rounded = Math.round(value);
  if (rounded < 0) return 0;
  if (rounded > maxInclusive) return maxInclusive;
  return rounded;
}

/**
 * 将人类指针在渲染元素上的 CSS 坐标按当前帧真实分辨率做等比映射并钳位。
 * 只做几何坐标映射，不做任何页面特征/缺口计算。
 */
export function scaleClientToViewport(
  clientX: number,
  clientY: number,
  rect: SurfaceRect,
  viewport: ViewportSize,
): { x: number; y: number } {
  const safeRectW = rect.width > 0 ? rect.width : 1;
  const safeRectH = rect.height > 0 ? rect.height : 1;
  const targetW = viewport.width > 0 ? viewport.width : 1280;
  const targetH = viewport.height > 0 ? viewport.height : 800;

  const relX = (clientX - rect.left) / safeRectW;
  const relY = (clientY - rect.top) / safeRectH;

  return {
    x: clampCoord(relX * targetW, targetW),
    y: clampCoord(relY * targetH, targetH),
  };
}

/**
 * 严格遵循「只透传、不计算」红线：仅记录真实人类指针触发的原始采样点与时间差，
 * 严禁任何插值生成、路径合成或目标偏移推算。
 */
export class HumanDragCollector {
  private active = false;
  private lastTimestamp = 0;
  private points: DragSamplePoint[] = [];

  get isDragging(): boolean {
    return this.active;
  }

  start(x: number, y: number, timestampMs: number): void {
    this.active = true;
    this.lastTimestamp = timestampMs;
    this.points = [{ x, y, dt_ms: 0 }];
  }

  move(x: number, y: number, timestampMs: number): void {
    if (!this.active) {
      return;
    }
    const prev = this.points[this.points.length - 1];
    const rawDelta = Math.round(timestampMs - this.lastTimestamp);
    const dtMs = Math.max(0, Math.min(10000, rawDelta));
    if (prev && prev.x === x && prev.y === y && dtMs < 8) {
      return;
    }
    this.lastTimestamp = timestampMs;
    this.points.push({ x, y, dt_ms: dtMs });
  }

  finish(x: number, y: number, timestampMs: number): DragSamplePoint[] {
    if (!this.active) {
      return [];
    }
    this.move(x, y, timestampMs);
    this.active = false;
    const result = this.points.slice();
    this.points = [];
    return result;
  }

  cancel(): void {
    this.active = false;
    this.points = [];
  }
}
