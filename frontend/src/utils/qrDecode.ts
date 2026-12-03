import jsQR from 'jsqr';

export const FREE_BROWSE_PROFILE_ID = '__free_browse__';

const IMAGE_EXTENSIONS = ['.png', '.jpg', '.jpeg', '.webp'];

export function isImageFilename(name: string): boolean {
  const lower = String(name || '').trim().toLowerCase();
  return IMAGE_EXTENSIONS.some((ext) => lower.endsWith(ext));
}

export function extractHttpUrlFromQrText(raw: string): string | null {
  const clean = String(raw || '').trim();
  if (!clean) {
    return null;
  }
  try {
    const parsed = new URL(clean);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function decodeQrUrlFromRgba(
  data: Uint8ClampedArray,
  width: number,
  height: number,
): string | null {
  if (!data || width <= 0 || height <= 0 || data.length < width * height * 4) {
    return null;
  }
  try {
    const res = jsQR(data, width, height, { inversionAttempts: 'attemptBoth' });
    if (!res?.data) {
      return null;
    }
    return extractHttpUrlFromQrText(res.data);
  } catch {
    return null;
  }
}

export async function decodeQrUrlFromImageFile(file: File | Blob): Promise<string | null> {
  if (typeof document === 'undefined' || typeof Image === 'undefined') {
    return null;
  }
  const maxLongEdge = 1600;
  let bitmap: ImageBitmap | null = null;
  let objectUrl: string | null = null;
  let imgEl: HTMLImageElement | null = null;
  try {
    let srcW = 0;
    let srcH = 0;
    if (typeof createImageBitmap === 'function') {
      try {
        bitmap = await createImageBitmap(file);
        srcW = bitmap.width;
        srcH = bitmap.height;
      } catch {
        bitmap = null;
      }
    }
    if (!bitmap) {
      if (typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
        return null;
      }
      objectUrl = URL.createObjectURL(file);
      imgEl = await new Promise<HTMLImageElement>((resolve, reject) => {
        const im = new Image();
        im.onload = () => resolve(im);
        im.onerror = () => reject(new Error('Image load failed'));
        im.src = objectUrl as string;
      });
      srcW = imgEl.naturalWidth || imgEl.width;
      srcH = imgEl.naturalHeight || imgEl.height;
    }

    if (srcW <= 0 || srcH <= 0) {
      return null;
    }
    const scale = Math.max(srcW, srcH) > maxLongEdge ? maxLongEdge / Math.max(srcW, srcH) : 1;
    const dstW = Math.max(1, Math.round(srcW * scale));
    const dstH = Math.max(1, Math.round(srcH * scale));
    const canvas = document.createElement('canvas');
    canvas.width = dstW;
    canvas.height = dstH;
    const ctx = canvas.getContext('2d');
    if (!ctx) {
      return null;
    }
    if (bitmap) {
      ctx.drawImage(bitmap, 0, 0, dstW, dstH);
    } else if (imgEl) {
      ctx.drawImage(imgEl, 0, 0, dstW, dstH);
    } else {
      return null;
    }
    const imageData = ctx.getImageData(0, 0, dstW, dstH);
    return decodeQrUrlFromRgba(imageData.data, dstW, dstH);
  } catch {
    return null;
  } finally {
    if (bitmap && typeof bitmap.close === 'function') {
      bitmap.close();
    }
    if (objectUrl && typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') {
      URL.revokeObjectURL(objectUrl);
    }
  }
}
